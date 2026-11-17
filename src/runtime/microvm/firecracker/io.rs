use std::path::PathBuf;

use chrono::{DateTime, SecondsFormat, Utc};
use mantissa_guest::model::{LogBatch, LogEntry, MAX_LOG_BYTES, Output};
use tokio::sync::mpsc;

use super::*;

pub(super) const MAX_LOG_READERS: usize = 32;
const LOG_POLL_INTERVAL: Duration = Duration::from_millis(200);
pub(super) const IO_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_EXEC_TIMEOUT: Duration = Duration::from_secs(300);

impl FirecrackerRuntimeBackend {
    /// Resolves one live boot before releasing the instance lock for application RPCs.
    async fn io_endpoint(&self, runtime_id: &str) -> RuntimeResult<(Endpoint, PathBuf)> {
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

    /// Reads one batch without retaining a guest request while waiting for a log consumer.
    async fn guest_log_batch(&self, endpoint: &Endpoint, cursor: u64) -> RuntimeResult<LogBatch> {
        match self
            .inner
            .guests
            .request(endpoint.clone(), Operation::Logs { cursor })
            .await?
        {
            Reply::Logs(batch) => Ok(batch),
            _ => Err(failure("unexpected guest log reply")),
        }
    }

    /// Streams a bounded snapshot and then follows only this boot's cursor.
    pub(super) async fn stream_guest_logs(
        &self,
        runtime_id: &str,
        options: &RuntimeLogsOptions,
        output: mpsc::Sender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        let options = options.normalized();
        let tail = match options.tail.as_str() {
            "all" => None,
            count => Some(count.parse::<usize>().map_err(failure)?),
        };
        let _reader = self
            .inner
            .log_readers
            .try_acquire()
            .map_err(|_| failure("too many Firecracker log readers"))?;

        tokio::select! {
            result = self.read_guest_logs(runtime_id, &options, tail, &output) => result,
            _ = output.closed() => Ok(()),
        }
    }

    /// Uses the first reply's end cursor so a busy guest cannot extend the initial snapshot.
    async fn read_guest_logs(
        &self,
        runtime_id: &str,
        options: &RuntimeLogsOptions,
        tail: Option<usize>,
        output: &mpsc::Sender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        let (endpoint, _) = self.io_endpoint(runtime_id).await?;
        let mut batch = self.guest_log_batch(&endpoint, 0).await?;
        let end = batch.end_cursor;
        let mut snapshot = Vec::new();
        let mut remaining_bytes = MAX_LOG_BYTES;
        let mut truncated = batch.truncated;

        if tail != Some(0) {
            loop {
                truncated |= batch.truncated;
                for entry in batch.entries {
                    if entry.cursor >= end || !selected_output(entry.output, options) {
                        continue;
                    }

                    remaining_bytes = remaining_bytes
                        .checked_sub(entry.bytes.len())
                        .ok_or_else(|| failure("guest log snapshot exceeds its byte limit"))?;
                    snapshot.push(entry);
                }

                if batch.next_cursor >= end {
                    break;
                }

                batch = self.guest_log_batch(&endpoint, batch.next_cursor).await?;
            }
        }

        if truncated && tail != Some(0) {
            tracing::warn!(
                runtime = runtime_id,
                "older Firecracker application logs were evicted"
            );
        }

        let mut line_start = [true; 2];
        trim_log_tail(&mut snapshot, tail);
        for entry in snapshot {
            if output
                .send(log_frame(entry, options.timestamps, &mut line_start))
                .await
                .is_err()
            {
                return Ok(());
            }
        }

        if !options.follow || batch.finished && batch.end_cursor == end {
            return Ok(());
        }

        let mut cursor = end;
        loop {
            let batch = self.guest_log_batch(&endpoint, cursor).await?;
            if batch.truncated {
                return Err(failure(
                    "application logs were evicted while following this guest",
                ));
            }

            let idle = batch.entries.is_empty();
            for entry in batch.entries {
                if selected_output(entry.output, options)
                    && output
                        .send(log_frame(entry, options.timestamps, &mut line_start))
                        .await
                        .is_err()
                {
                    return Ok(());
                }
            }

            if batch.finished {
                return Ok(());
            }

            cursor = batch.next_cursor;
            if idle {
                tokio::time::sleep(LOG_POLL_INTERVAL).await;
            }
        }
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

/// Filters workload pipes before applying the requested log tail.
fn selected_output(output: Output, options: &RuntimeLogsOptions) -> bool {
    match output {
        Output::Stdout => options.stdout,
        Output::Stderr => options.stderr,
    }
}

/// Counts line starts separately for each pipe because their chunks can interleave.
fn count_log_lines(entries: &[LogEntry]) -> usize {
    let mut at_start = [true; 2];
    let mut count = 0;

    for entry in entries {
        let pipe = pipe_index(entry.output);
        for line in entry.bytes.split_inclusive(|byte| *byte == b'\n') {
            count += usize::from(at_start[pipe]);
            at_start[pipe] = line.ends_with(b"\n");
        }
    }

    count
}

/// Keeps complete trailing lines, including fragments read from different guest chunks.
fn trim_log_tail(entries: &mut Vec<LogEntry>, tail: Option<usize>) {
    let Some(lines) = tail else {
        return;
    };
    let mut skip = count_log_lines(entries).saturating_sub(lines);
    if skip == 0 {
        return;
    }

    let mut at_start = [true; 2];
    let mut discard_line = [false; 2];
    for entry in entries.iter_mut() {
        let pipe = pipe_index(entry.output);
        let mut discarded = 0;

        for line in entry.bytes.split_inclusive(|byte| *byte == b'\n') {
            if at_start[pipe] {
                discard_line[pipe] = skip > 0;
                skip = skip.saturating_sub(1);
            }
            if discard_line[pipe] {
                discarded += line.len();
            }
            at_start[pipe] = line.ends_with(b"\n");
        }

        // Once a line starts inside the tail, every new line is also inside it.
        entry.bytes.drain(..discarded);
    }

    entries.retain(|entry| !entry.bytes.is_empty());
}

/// Keeps separate line state for stdout and stderr.
fn pipe_index(output: Output) -> usize {
    match output {
        Output::Stdout => 0,
        Output::Stderr => 1,
    }
}

/// Adds the guest's timestamp only at the beginning of each selected pipe's lines.
fn log_frame(entry: LogEntry, timestamps: bool, line_start: &mut [bool; 2]) -> RuntimeLogFrame {
    let stream = match entry.output {
        Output::Stdout => RuntimeLogStream::StdOut,
        Output::Stderr => RuntimeLogStream::StdErr,
    };
    let mut message = entry.bytes;

    if timestamps {
        let index = pipe_index(entry.output);
        let nanos = i64::try_from(entry.timestamp_nanos).unwrap_or(i64::MAX);
        let mut timestamp = DateTime::<Utc>::from_timestamp_nanos(nanos)
            .to_rfc3339_opts(SecondsFormat::Nanos, true);
        timestamp.push(' ');
        let mut formatted = Vec::new();

        for line in message.split_inclusive(|byte| *byte == b'\n') {
            if line_start[index] {
                formatted.extend_from_slice(timestamp.as_bytes());
            }
            formatted.extend_from_slice(line);
            line_start[index] = line.ends_with(b"\n");
        }

        message = formatted;
    }

    RuntimeLogFrame { stream, message }
}
