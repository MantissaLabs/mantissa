use std::path::Path;
use std::time::Duration;

use anyhow::{Result, ensure};
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side, twoparty};
use mantissa_protocol::guest::{guest, session};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::{
    compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt},
    task::AbortOnDropHandle,
};

use crate::model::{Configuration, ExecResult, Identity, LogBatch, Status};
use crate::{codec, rpc::reader_options, transport};

/// One validated guest session, driven on the host's Tokio LocalSet.
/// Dropping the client closes its RPC driver while the guest workload keeps running.
pub struct Client {
    session: session::Client,
    _driver: AbortOnDropHandle<()>,
}

impl Client {
    /// Opens the Firecracker vsock connection and verifies the expected guest identity.
    /// The deadline covers both the socket connection and the readiness handshake.
    pub async fn connect(socket: &Path, expected: &Identity, deadline: Duration) -> Result<Self> {
        tokio::time::timeout(deadline, async {
            Self::over_stream(transport::connect(socket).await?, expected).await
        })
        .await?
    }

    /// Starts the RPC driver on the host's LocalSet and validates the guest identity.
    /// No workload capability is returned until the guest matches the expected boot.
    pub async fn over_stream<T>(stream: T, expected: &Identity) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let network = twoparty::VatNetwork::new(
            reader.compat(),
            writer.compat_write(),
            Side::Client,
            reader_options(),
        );
        let mut rpc = RpcSystem::new(Box::new(network), None);
        let guest: guest::Client = rpc.bootstrap(Side::Server);
        let driver = AbortOnDropHandle::new(tokio::task::spawn_local(async move {
            let _ = rpc.await;
        }));

        let mut request = guest.handshake_request();
        codec::put_identity(request.get().init_expected(), expected);
        let response = request.send().promise.await?;

        let response = response.get()?;
        ensure!(
            codec::identity(response.get_actual()?)? == *expected,
            "guest returned an unexpected identity"
        );

        Ok(Self {
            session: response.get_session()?,
            _driver: driver,
        })
    }

    /// Sends the validated workload configuration before the host requests start.
    pub async fn configure(&self, configuration: &Configuration) -> Result<()> {
        crate::linux::validate(configuration)?;

        let mut request = self.session.configure_request();
        codec::put_configuration(request.get().init_configuration(), configuration);

        tokio::time::timeout(Duration::from_secs(30), request.send().promise).await??;

        Ok(())
    }

    /// Requests workload start and returns the phase observed by the guest supervisor.
    /// The phase distinguishes a prepared guest from a started workload process.
    pub async fn start(&self) -> Result<Status> {
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            self.session.start_request().send().promise,
        )
        .await??;

        codec::status(response.get()?.get_status()?)
    }

    /// Reads the supervisor's retained workload status after start, exit, or reconnect.
    pub async fn inspect(&self) -> Result<Status> {
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            self.session.inspect_request().send().promise,
        )
        .await??;

        codec::status(response.get()?.get_status()?)
    }

    /// Requests workload shutdown with enough time for the guest's termination grace.
    pub async fn stop(&self, grace: Duration) -> Result<Status> {
        let mut request = self.session.stop_request();
        request.get().set_grace_millis(milliseconds(grace)?);

        let response =
            tokio::time::timeout(grace + Duration::from_secs(10), request.send().promise).await??;

        codec::status(response.get()?.get_status()?)
    }

    /// Reads logs from a cursor, optionally waiting for new output or closed pipes.
    pub async fn logs(&self, cursor: u64, follow: bool) -> Result<LogBatch> {
        let mut request = self.session.logs_request();
        request.get().set_cursor(cursor);
        request.get().set_follow(follow);

        let response = request.send().promise.await?;

        codec::logs(response.get()?.get_batch()?)
    }

    /// Runs separate command arguments with a deadline enforced inside the guest.
    pub async fn exec(&self, command: &[String], timeout: Duration) -> Result<ExecResult> {
        crate::linux::validate_command(command)?;

        let mut request = self.session.exec_request();
        request.get().set_timeout_millis(milliseconds(timeout)?);
        codec::put_command(request.get().init_command(command.len() as u32), command);

        let response =
            tokio::time::timeout(timeout + Duration::from_secs(10), request.send().promise)
                .await??;

        codec::exec(response.get()?.get_result()?)
    }
}

/// Converts a supported deadline to wire milliseconds without overflowing its field.
fn milliseconds(duration: Duration) -> Result<u32> {
    ensure!(
        duration <= Duration::from_secs(300),
        "guest deadline exceeds five minutes"
    );

    Ok(duration.as_millis().try_into()?)
}
