use std::rc::Rc;
use std::time::Duration;

use anyhow::Result;
use capnp_rpc::rpc_twoparty_capnp::Side;
use mantissa_protocol::guest::{exec_stream, guest, process_input, session};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::connection::Connection;
use crate::interactive::{ExecSession, ProcessInput};
use crate::model::StreamExecRequest;
use crate::{Supervisor, codec, model::Identity};

struct Bootstrap {
    identity: Identity,
    supervisor: Supervisor,
    disconnected: CancellationToken,
}

struct Session {
    supervisor: Supervisor,
    disconnected: CancellationToken,
}

/// Serves one host connection using workload state retained by the guest supervisor.
pub async fn serve<T>(stream: T, identity: Identity, supervisor: Supervisor) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let disconnected = CancellationToken::new();
    let _cancel_on_close = disconnected.clone().drop_guard();
    let bootstrap: guest::Client = capnp_rpc::new_client(Bootstrap {
        identity,
        supervisor,
        disconnected,
    });

    Connection::new(stream, Side::Server, Some(bootstrap.client))
        .run()
        .await?;

    Ok(())
}

/// Returns a request failure with its cause without changing RPC connection state.
/// Cap'n Proto remains responsible for detecting a terminated connection.
fn error(error: impl std::fmt::Display) -> capnp::Error {
    capnp::Error::failed(format!("{error:#}"))
}

impl guest::Server for Bootstrap {
    /// Grants workload control only when the expected protocol, guest build, and boot match.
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
        out.set_sandbox_ready(self.supervisor.sandbox_ready());
        out.set_session(capnp_rpc::new_client::<session::Client, _>(Session {
            supervisor: self.supervisor.clone(),
            disconnected: self.disconnected.clone(),
        }));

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

        self.supervisor
            .configure(configuration)
            .await
            .map_err(error)
    }

    /// Returns the supervisor's observed status after requesting workload start.
    async fn start(
        self: Rc<Self>,
        _params: session::StartParams,
        mut results: session::StartResults,
    ) -> capnp::Result<()> {
        codec::put_status(
            results.get().init_status(),
            self.supervisor.start().await.map_err(error)?,
        );

        Ok(())
    }

    /// Reads retained workload status without depending on the process still running.
    async fn inspect(
        self: Rc<Self>,
        _params: session::InspectParams,
        mut results: session::InspectResults,
    ) -> capnp::Result<()> {
        codec::put_status(results.get().init_status(), self.supervisor.inspect());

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
            self.supervisor.stop(grace).await.map_err(error)?,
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
            .supervisor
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
        let params = params.get()?.get_request()?;
        let id = uuid::Uuid::from_slice(params.get_id()?).map_err(error)?;
        let command = codec::command(params.get_command()?).map_err(error)?;
        let timeout = Duration::from_millis(params.get_timeout_millis().into());

        let output = self
            .supervisor
            .exec_request(id, command, timeout, self.disconnected.clone())
            .await
            .map_err(error)?;

        codec::put_exec(results.get().init_result(), &output);

        Ok(())
    }

    /// Returns application cgroup counters from the same guest as inspect and logs.
    async fn usage(
        self: Rc<Self>,
        _params: session::UsageParams,
        mut results: session::UsageResults,
    ) -> capnp::Result<()> {
        let usage = self.supervisor.usage().map_err(error)?;
        let mut sample = results.get().init_sample();
        sample.set_sampled_at_unix_ms(usage.sampled_at_unix_ms);
        sample.set_cpu_usage_nanos(usage.cpu_usage_nanos);
        sample.set_memory_current_bytes(usage.memory_current_bytes);

        Ok(())
    }

    /// Starts one command and grants only the streams and terminal belonging to it.
    async fn exec_stream(
        self: Rc<Self>,
        params: session::ExecStreamParams,
        mut results: session::ExecStreamResults,
    ) -> capnp::Result<()> {
        let params = params.get()?.get_request()?;
        let id = uuid::Uuid::from_slice(params.get_id()?).map_err(error)?;
        let terminal = params
            .has_terminal()
            .then(|| codec::terminal_size(params.get_terminal()?).map_err(error))
            .transpose()?;
        let options = StreamExecRequest {
            command: codec::command(params.get_command()?).map_err(error)?,
            stdin: params.get_stdin(),
            stdout: params.get_stdout(),
            stderr: params.get_stderr(),
            terminal,
        };
        let (process, input) = self
            .supervisor
            .exec_stream(id, options, &self.disconnected)
            .map_err(error)?;
        let mut out = results.get();
        out.set_process(capnp_rpc::new_client::<exec_stream::Client, _>(process));
        out.set_input(capnp_rpc::new_client::<process_input::Client, _>(input));

        Ok(())
    }

    /// Returns a writer for the main process when requested, plus the live output cursor.
    async fn attach(
        self: Rc<Self>,
        params: session::AttachParams,
        mut results: session::AttachResults,
    ) -> capnp::Result<()> {
        let stdin = params.get()?.get_stdin();
        let (input, cursor, tty) = self
            .supervisor
            .attach(stdin, self.disconnected.clone())
            .map_err(error)?;

        let mut out = results.get();
        out.set_input(capnp_rpc::new_client::<process_input::Client, _>(input));
        out.set_cursor(cursor);
        out.set_tty(tty);

        Ok(())
    }
}

impl exec_stream::Server for ExecSession {
    /// Pulls one output chunk only when requested, preserving pipe backpressure.
    async fn read(
        self: Rc<Self>,
        _params: exec_stream::ReadParams,
        mut results: exec_stream::ReadResults,
    ) -> capnp::Result<()> {
        let frame = self.as_ref().read().await.map_err(error)?;
        let mut out = results.get().init_frame();
        if let Some(frame) = frame {
            codec::put_exec_chunk(out.init_chunk(), &frame);
        } else {
            out.set_end(());
        }

        Ok(())
    }

    /// Reports the retained command result after its descendants are gone.
    async fn wait(
        self: Rc<Self>,
        _params: exec_stream::WaitParams,
        mut results: exec_stream::WaitResults,
    ) -> capnp::Result<()> {
        let code = self.as_ref().wait().await.map_err(error)?;
        results.get().set_exit_code(code);

        Ok(())
    }
}

impl process_input::Server for ProcessInput {
    /// Forwards input to the command while the separate reader can still make progress.
    async fn write(
        self: Rc<Self>,
        params: process_input::WriteParams,
        _results: process_input::WriteResults,
    ) -> capnp::Result<()> {
        self.as_ref()
            .write(params.get()?.get_bytes()?)
            .await
            .map_err(error)
    }

    /// Lets commands finish consuming input before their final output is read.
    async fn close_input(
        self: Rc<Self>,
        _params: process_input::CloseInputParams,
        _results: process_input::CloseInputResults,
    ) -> capnp::Result<()> {
        self.as_ref().close_input().await.map_err(error)
    }

    /// Updates the terminal owned by the attached process.
    async fn resize(
        self: Rc<Self>,
        params: process_input::ResizeParams,
        _results: process_input::ResizeResults,
    ) -> capnp::Result<()> {
        let size = codec::terminal_size(params.get()?.get_size()?).map_err(error)?;

        self.as_ref().resize(size).map_err(error)
    }
}
