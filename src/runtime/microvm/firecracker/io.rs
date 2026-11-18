use std::path::PathBuf;

use super::*;

pub(super) const IO_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_EXEC_TIMEOUT: Duration = Duration::from_secs(300);

impl FirecrackerRuntimeBackend {
    /// Resolves one live boot before releasing the instance lock for application RPCs.
    pub(super) async fn io_endpoint(&self, runtime_id: &str) -> RuntimeResult<(Endpoint, PathBuf)> {
        let instance = self.instance(runtime_id)?;
        let instance = instance.lock().await;

        if instance.removed {
            return Err(RuntimeError::NotFound(runtime_id.to_owned()));
        }

        if instance.state.stage != Stage::Running
            || self.owned_process(&instance).map_err(failure)?.is_none()
        {
            return Err(failure("guest application I/O is unavailable"));
        }

        let mut endpoint = self.endpoint(&instance);
        endpoint.timeout = endpoint.timeout.min(IO_CONNECT_TIMEOUT);

        Ok((endpoint, instance.paths.cgroup.clone()))
    }

    /// Executes a command once and returns its application exit status to the caller.
    pub(super) async fn exec_guest(
        &self,
        runtime_id: &str,
        command: &[String],
        timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        let timeout = timeout.unwrap_or(MAX_EXEC_TIMEOUT);
        if timeout.is_zero() {
            return Err(RuntimeError::Timeout);
        }

        if timeout > MAX_EXEC_TIMEOUT {
            return Err(failure("exec timeout exceeds five minutes"));
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let (endpoint, _) = tokio::time::timeout_at(deadline, self.io_endpoint(runtime_id))
            .await
            .map_err(|_| RuntimeError::Timeout)??;
        let reply = self
            .inner
            .guests
            .request(
                endpoint,
                Operation::Exec {
                    command: command.to_vec(),
                    deadline,
                },
            )
            .await?;
        let Reply::Exec(result) = reply else {
            return Err(failure("unexpected guest exec reply"));
        };

        if result.timed_out {
            return Err(RuntimeError::Timeout);
        }

        Ok(RuntimeExecResult {
            exit_code: Some(i64::from(result.exit_code)),
        })
    }

    /// Returns guest counters separately from VMM usage, which can disappear during cleanup.
    pub(super) async fn guest_usage(&self, runtime_id: &str) -> RuntimeResult<RuntimeUsageSample> {
        let (endpoint, cgroup) = self.io_endpoint(runtime_id).await?;
        let boot_generation = endpoint.boot_generation;
        let guest = self.inner.guests.request(endpoint, Operation::Usage);
        let host = tokio::task::spawn_blocking(move || mantissa_guest::cgroup_usage(&cgroup));
        let (reply, host) = tokio::join!(guest, host);
        let Reply::Usage(guest) = reply? else {
            return Err(failure("unexpected guest usage reply"));
        };

        Ok(RuntimeUsageSample {
            runtime_id: runtime_id.to_owned(),
            boot_generation: Some(boot_generation),
            sampled_at_unix_ms: guest.sampled_at_unix_ms,
            cpu_usage_nanos: guest.cpu_usage_nanos,
            memory_current_bytes: guest.memory_current_bytes,
            host_vmm: host.ok().and_then(Result::ok).map(|usage| RuntimeVmmUsage {
                sampled_at_unix_ms: usage.sampled_at_unix_ms,
                cpu_usage_nanos: usage.cpu_usage_nanos,
                memory_current_bytes: usage.memory_current_bytes,
            }),
        })
    }
}
