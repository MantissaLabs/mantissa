use std::path::Path;
use std::time::Duration;

use anyhow::{Result, ensure};
use capnp_rpc::rpc_twoparty_capnp::Side;
use mantissa_protocol::guest::{guest, session};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::task::AbortOnDropHandle;

use crate::connection::Connection;
use crate::model::{Configuration, ExecResult, Identity, LogBatch, Status, Usage};
use crate::{codec, transport};

/// One validated guest session, driven on the host's Tokio LocalSet.
/// Dropping the client closes its RPC driver while the guest workload keeps running.
pub struct Client {
    session: session::Client,
    sandbox_ready: bool,
    _driver: AbortOnDropHandle<()>,
}

impl Client {
    /// Lets connection owners discard terminated RPC clients without treating an
    /// individual rejected request as a transport failure.
    pub fn is_closed(&self) -> bool {
        self._driver.is_finished()
    }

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
        ensure!(
            expected.protocol == crate::PROTOCOL,
            "unsupported guest protocol"
        );

        let mut connection = Connection::new(stream, Side::Client, None);
        let guest: guest::Client = connection.rpc.bootstrap(Side::Server);
        let driver = AbortOnDropHandle::new(tokio::task::spawn_local(async move {
            let _ = connection.run().await;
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
            sandbox_ready: response.get_sandbox_ready(),
            _driver: driver,
        })
    }

    /// Returns the enforcement check reported by the verified guest boot.
    pub fn sandbox_ready(&self) -> bool {
        self.sandbox_ready
    }

    /// Sends the validated workload configuration before the host requests start.
    pub async fn configure(&self, configuration: &Configuration) -> Result<()> {
        configuration.validate()?;

        let mut request = self.session.configure_request();
        codec::put_configuration(request.get().init_configuration(), configuration)?;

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

        let batch = codec::logs(response.get()?.get_batch()?)?;
        ensure!(
            batch.next_cursor >= cursor,
            "guest log cursor moved backwards"
        );

        if let Some(first) = batch.entries.first() {
            ensure!(
                first.cursor >= cursor && (first.cursor == cursor || batch.truncated),
                "guest log cursor gap was not reported"
            );
        }

        Ok(batch)
    }

    /// Runs separate command arguments with a deadline enforced inside the guest.
    pub async fn exec(&self, command: &[String], timeout: Duration) -> Result<ExecResult> {
        crate::linux::validate_command(command)?;

        let mut request = self.session.exec_request();
        let mut input = request.get().init_request();
        input.set_id(uuid::Uuid::new_v4().as_bytes());
        input.set_timeout_millis(milliseconds(timeout)?);
        codec::put_command(input.init_command(command.len() as u32), command);

        let response =
            tokio::time::timeout(timeout + Duration::from_secs(10), request.send().promise)
                .await??;

        codec::exec(response.get()?.get_result()?)
    }

    /// Reads application counters from the verified guest using a bounded request.
    pub async fn usage(&self) -> Result<Usage> {
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            self.session.usage_request().send().promise,
        )
        .await??;
        let sample = response.get()?.get_sample()?;

        Ok(Usage {
            sampled_at_unix_ms: sample.get_sampled_at_unix_ms(),
            cpu_usage_nanos: sample.get_cpu_usage_nanos(),
            memory_current_bytes: sample.get_memory_current_bytes(),
        })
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
