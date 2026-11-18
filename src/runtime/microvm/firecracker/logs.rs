use chrono::{DateTime, SecondsFormat, Utc};
use futures::stream::{self, StreamExt};
use mantissa_guest::model::{LogBatch, LogEntry, MAX_LOG_BYTES, Output};
use tokio::sync::{OwnedSemaphorePermit, mpsc};

use super::*;
use crate::store::local::runtime::logs::{LogChunk, LogHistory, MAX_LOG_CHUNKS, RuntimeLogStore};

pub(super) const MAX_LOG_READERS: usize = 32;
const LOG_POLL_INTERVAL: Duration = Duration::from_millis(200);
const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(1);
const CHECKPOINT_CONCURRENCY: usize = 8;

pub(super) struct LogTarget {
    launch: Uuid,
    name: String,
    endpoint: Endpoint,
}

struct Snapshot {
    entries: Vec<LogEntry>,
    cursor: u64,
    truncated: bool,
    finished: bool,
}

impl FirecrackerRuntimeBackend {
    /// Captures the identity of this boot before the instance lock is released.
    pub(super) fn log_target(&self, instance: &Instance) -> LogTarget {
        let mut endpoint = self.endpoint(instance);
        endpoint.timeout = endpoint.timeout.min(io::IO_CONNECT_TIMEOUT);

        LogTarget {
            launch: instance.record.launch_id,
            name: instance.state.name.clone(),
            endpoint,
        }
    }

    /// Copies logs in the background after inventory without holding instance locks.
    pub(super) fn collect_logs(&self, permit: OwnedSemaphorePermit, targets: Vec<LogTarget>) {
        if targets.is_empty() {
            return;
        }

        let guests = self.inner.guests.clone();
        let store = self.inner.logs.clone();
        tokio::spawn(async move {
            let _permit = permit;
            stream::iter(targets)
                .for_each_concurrent(CHECKPOINT_CONCURRENCY, |target| {
                    checkpoint_logs(&guests, &store, target, false)
                })
                .await;
        });
    }

    /// Gives an exiting guest one bounded opportunity to copy its final output.
    pub(super) async fn checkpoint_logs_before_stop(&self, instance: &Instance) {
        checkpoint_logs(
            &self.inner.guests,
            &self.inner.logs,
            self.log_target(instance),
            instance.state.exit_code.is_some(),
        )
        .await;
    }

    /// Streams host history even when only the runtime name remains after cleanup.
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
            result = self.read_logs(runtime_id, &options, tail, &output) => result,
            _ = output.closed() => Ok(()),
        }
    }

    /// Joins the host snapshot to the current boot at its saved cursor before applying tail.
    async fn read_logs(
        &self,
        runtime_id: &str,
        options: &RuntimeLogsOptions,
        tail: Option<usize>,
        output: &mpsc::Sender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        let (handle, endpoint, owned) = match self.instance(runtime_id) {
            Ok(instance) => {
                let instance = instance.lock().await;
                let endpoint = (instance.state.stage == Stage::Running
                    && self.owned_process(&instance).map_err(failure)?.is_some())
                .then(|| self.log_target(&instance).endpoint);

                (
                    instance.record.launch_id.to_string(),
                    endpoint,
                    !instance.removed,
                )
            }
            Err(RuntimeError::NotFound(_)) => (runtime_id.to_owned(), None, false),
            Err(error) => return Err(error),
        };
        let history = self
            .inner
            .logs
            .run(move |store| store.read(&handle))
            .await
            .map_err(failure)?;

        if !owned && history.is_none() {
            return Err(RuntimeError::NotFound(runtime_id.to_owned()));
        }

        let LogHistory {
            mut generation,
            mut cursor,
            mut truncated,
            mut chunks,
        } = history.unwrap_or_default();

        let endpoint = endpoint.filter(|endpoint| endpoint.boot_generation >= generation);
        let mut finished = true;
        let mut live_error = None;
        if let Some(endpoint) = &endpoint {
            if generation != endpoint.boot_generation {
                generation = endpoint.boot_generation;
                cursor = 0;
            }

            match read_snapshot(&self.inner.guests, endpoint, cursor, tail == Some(0)).await {
                Ok(snapshot) => {
                    cursor = snapshot.cursor;
                    truncated |= snapshot.truncated;
                    finished = snapshot.finished;
                    chunks.extend(
                        snapshot
                            .entries
                            .into_iter()
                            .map(|entry| log_chunk(generation, entry)),
                    );
                }
                Err(error) => live_error = Some(error),
            }
        }

        if tail == Some(0) {
            chunks.clear();
        } else {
            truncated |= trim_log_history(&mut chunks);
            if truncated {
                tracing::warn!(
                    runtime = runtime_id,
                    "older Firecracker application logs were lost or evicted"
                );
            }
        }

        chunks.retain(|chunk| selected_output(chunk.output, options));
        trim_log_tail(&mut chunks, tail);

        let mut line_start = [true; 2];
        let mut last_generation = generation;
        for chunk in chunks {
            if last_generation != chunk.generation {
                last_generation = chunk.generation;
                line_start = [true; 2];
            }

            if output
                .send(log_frame(chunk, options.timestamps, &mut line_start))
                .await
                .is_err()
            {
                return Ok(());
            }
        }

        if let Some(error) = live_error {
            return Err(error);
        }
        if !options.follow || finished {
            return Ok(());
        }
        let Some(endpoint) = endpoint else {
            return Ok(());
        };
        if last_generation != endpoint.boot_generation {
            line_start = [true; 2];
        }

        loop {
            let batch = guest_log_batch(&self.inner.guests, &endpoint, cursor).await?;
            if batch.truncated {
                return Err(failure(
                    "application logs were evicted while following this guest",
                ));
            }

            let idle = batch.entries.is_empty();
            for entry in batch.entries {
                if selected_output(entry.output, options)
                    && output
                        .send(log_frame(
                            log_chunk(generation, entry),
                            options.timestamps,
                            &mut line_start,
                        ))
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
}

/// Copies a bounded snapshot even when nobody is reading logs.
/// During daemon downtime, output beyond the guest buffer cannot be recovered.
async fn checkpoint_logs(
    guests: &Guests,
    store: &RuntimeLogStore,
    target: LogTarget,
    wait_for_pipes: bool,
) {
    let launch = target.launch;
    let generation = target.endpoint.boot_generation;
    let result = tokio::time::timeout(CHECKPOINT_TIMEOUT, async move {
        let mut cursor = store
            .run(move |store| store.cursor(launch, generation))
            .await
            .map_err(failure)?;
        loop {
            let snapshot = read_snapshot(guests, &target.endpoint, cursor, false).await?;
            cursor = snapshot.cursor;
            if !snapshot.entries.is_empty() {
                let name = target.name.clone();
                store
                    .run(move |store| store.append(launch, &name, generation, &snapshot.entries))
                    .await
                    .map_err(failure)?;
            }

            // An exit status can arrive before the guest has drained both application pipes.
            if snapshot.finished || !wait_for_pipes {
                return Ok::<_, RuntimeError>(());
            }

            tokio::time::sleep(LOG_POLL_INTERVAL).await;
        }
    })
    .await;

    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::debug!(%launch, generation, "could not retain Firecracker application logs: {error}");
        }
        Err(_) => {
            tracing::debug!(%launch, generation, "Firecracker application log checkpoint timed out");
        }
    }
}

/// Reads a fixed endpoint and end cursor so new output cannot extend a snapshot.
async fn read_snapshot(
    guests: &Guests,
    endpoint: &Endpoint,
    cursor: u64,
    skip: bool,
) -> RuntimeResult<Snapshot> {
    let mut batch = guest_log_batch(guests, endpoint, cursor).await?;
    let end = batch.end_cursor;
    let mut snapshot = Snapshot {
        entries: Vec::new(),
        cursor: end,
        truncated: batch.truncated,
        finished: batch.finished,
    };
    if skip {
        return Ok(snapshot);
    }

    let mut bytes = 0;
    loop {
        snapshot.truncated |= batch.truncated;
        for entry in batch
            .entries
            .into_iter()
            .take_while(|entry| entry.cursor < end)
        {
            bytes += entry.bytes.len();
            if bytes > MAX_LOG_BYTES || snapshot.entries.len() == MAX_LOG_CHUNKS {
                return Err(failure("guest log snapshot exceeds its limits"));
            }

            snapshot.entries.push(entry);
        }

        if batch.next_cursor >= end {
            break;
        }

        batch = guest_log_batch(guests, endpoint, batch.next_cursor).await?;
    }

    snapshot.finished = batch.finished && batch.end_cursor == end;

    Ok(snapshot)
}

/// Reads one batch without sharing an RPC with a client's output channel.
async fn guest_log_batch(
    guests: &Guests,
    endpoint: &Endpoint,
    cursor: u64,
) -> RuntimeResult<LogBatch> {
    match guests
        .request(endpoint.clone(), Operation::Logs { cursor })
        .await?
    {
        Reply::Logs(batch) => Ok(batch),
        _ => Err(failure("unexpected guest log reply")),
    }
}

/// Associates a live chunk with its boot just like output from the host store.
fn log_chunk(generation: u64, entry: LogEntry) -> LogChunk {
    LogChunk {
        generation,
        output: entry.output,
        timestamp_nanos: entry.timestamp_nanos,
        bytes: entry.bytes,
    }
}

/// Keeps joined host and guest snapshots under the same limits as stored history.
fn trim_log_history(chunks: &mut Vec<LogChunk>) -> bool {
    let mut bytes = 0;
    let retained = chunks
        .iter()
        .rev()
        .take(MAX_LOG_CHUNKS)
        .take_while(|chunk| {
            bytes += chunk.bytes.len();
            bytes <= MAX_LOG_BYTES
        })
        .count();
    let removed = chunks.len() - retained;
    chunks.drain(..removed);

    removed != 0
}
/// Filters workload pipes before applying the requested log tail.
fn selected_output(output: Output, options: &RuntimeLogsOptions) -> bool {
    match output {
        Output::Stdout => options.stdout,
        Output::Stderr => options.stderr,
    }
}

/// Counts line starts separately for each pipe because their chunks can interleave.
fn count_log_lines(entries: &[LogChunk]) -> usize {
    let mut at_start = [true; 2];
    let mut generation = None;
    let mut count = 0;

    for entry in entries {
        if generation != Some(entry.generation) {
            generation = Some(entry.generation);
            at_start = [true; 2];
        }

        let pipe = pipe_index(entry.output);
        for line in entry.bytes.split_inclusive(|byte| *byte == b'\n') {
            count += usize::from(at_start[pipe]);
            at_start[pipe] = line.ends_with(b"\n");
        }
    }

    count
}

/// Keeps complete trailing lines, including fragments read from different guest chunks.
fn trim_log_tail(entries: &mut Vec<LogChunk>, tail: Option<usize>) {
    let Some(lines) = tail else {
        return;
    };
    let mut skip = count_log_lines(entries).saturating_sub(lines);
    if skip == 0 {
        return;
    }

    let mut at_start = [true; 2];
    let mut discard_line = [false; 2];
    let mut generation = None;
    for entry in entries.iter_mut() {
        if generation != Some(entry.generation) {
            generation = Some(entry.generation);
            at_start = [true; 2];
        }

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
fn log_frame(entry: LogChunk, timestamps: bool, line_start: &mut [bool; 2]) -> RuntimeLogFrame {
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
