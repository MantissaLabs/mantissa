use std::rc::Rc;
use std::time::Duration;

use anyhow::Result;
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side, twoparty};
use mantissa_protocol::guest::{guest, session};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use crate::{Supervisor, codec, model::Identity};

struct Bootstrap {
    identity: Identity,
    supervisor: Supervisor,
}

struct Session(Supervisor);

/// Bounds message traversal and nesting for both ends of the guest RPC connection.
pub(crate) fn reader_options() -> capnp::message::ReaderOptions {
    let mut options = capnp::message::ReaderOptions::new();
    options.traversal_limit_in_words(Some(1024 * 1024));
    options.nesting_limit(32);

    options
}

/// Serves one host connection using workload state retained by the guest supervisor.
pub async fn serve<T>(stream: T, identity: Identity, supervisor: Supervisor) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let network = twoparty::VatNetwork::new(
        reader.compat(),
        writer.compat_write(),
        Side::Server,
        reader_options(),
    );
    let bootstrap: guest::Client = capnp_rpc::new_client(Bootstrap {
        identity,
        supervisor,
    });

    RpcSystem::new(Box::new(network), Some(bootstrap.client)).await?;

    Ok(())
}

/// Returns a request failure with its cause without changing RPC connection state.
/// Cap'n Proto remains responsible for detecting a terminated connection.
fn error(error: impl std::fmt::Display) -> capnp::Error {
    capnp::Error::failed(format!("{error:#}"))
}

impl guest::Server for Bootstrap {
    /// Grants workload control only when the expected schema, guest build, and boot match.
    async fn handshake(
        self: Rc<Self>,
        params: guest::HandshakeParams,
        mut results: guest::HandshakeResults,
    ) -> capnp::Result<()> {
        let expected = codec::identity(params.get()?.get_expected()?).map_err(error)?;

        if expected.protocol != self.identity.protocol {
            return Err(error("guest protocol mismatch"));
        }
        if expected.build != self.identity.build {
            return Err(error("guest build mismatch"));
        }
        if expected.launch != self.identity.launch {
            return Err(error("guest launch identity mismatch"));
        }

        let mut out = results.get();
        codec::put_identity(out.reborrow().init_actual(), &self.identity);
        out.set_session(capnp_rpc::new_client::<session::Client, _>(Session(
            self.supervisor.clone(),
        )));

        Ok(())
    }
}

impl session::Server for Session {
    /// Passes the validated workload settings to the supervisor before start is allowed.
    async fn configure(
        self: Rc<Self>,
        params: session::ConfigureParams,
        _results: session::ConfigureResults,
    ) -> capnp::Result<()> {
        let configuration =
            codec::configuration(params.get()?.get_configuration()?).map_err(error)?;

        self.0.configure(configuration).await.map_err(error)
    }

    /// Returns the supervisor's observed status after requesting workload start.
    async fn start(
        self: Rc<Self>,
        _params: session::StartParams,
        mut results: session::StartResults,
    ) -> capnp::Result<()> {
        codec::put_status(
            results.get().init_status(),
            self.0.start().await.map_err(error)?,
        );

        Ok(())
    }

    /// Reads retained workload status without depending on the process still running.
    async fn inspect(
        self: Rc<Self>,
        _params: session::InspectParams,
        mut results: session::InspectResults,
    ) -> capnp::Result<()> {
        codec::put_status(results.get().init_status(), self.0.inspect());

        Ok(())
    }

    /// Requests shutdown that the supervisor completes even if this connection closes.
    async fn stop(
        self: Rc<Self>,
        params: session::StopParams,
        mut results: session::StopResults,
    ) -> capnp::Result<()> {
        let grace = Duration::from_millis(params.get()?.get_grace_millis().into());

        codec::put_status(
            results.get().init_status(),
            self.0.stop(grace).await.map_err(error)?,
        );

        Ok(())
    }

    /// Returns retained logs, waiting on pipe activity when the host requests follow.
    async fn logs(
        self: Rc<Self>,
        params: session::LogsParams,
        mut results: session::LogsResults,
    ) -> capnp::Result<()> {
        let params = params.get()?;
        let batch = self
            .0
            .logs(params.get_cursor(), params.get_follow())
            .await
            .map_err(error)?;

        codec::put_logs(results.get().init_batch(), &batch);

        Ok(())
    }

    /// Runs separate command arguments through the supervisor's exec deadline and limits.
    async fn exec(
        self: Rc<Self>,
        params: session::ExecParams,
        mut results: session::ExecResults,
    ) -> capnp::Result<()> {
        let params = params.get()?;
        let command = codec::command(params.get_command()?).map_err(error)?;
        let timeout = Duration::from_millis(params.get_timeout_millis().into());

        let output = self.0.exec(command, timeout).await.map_err(error)?;

        codec::put_exec(results.get().init_result(), &output);

        Ok(())
    }
}
