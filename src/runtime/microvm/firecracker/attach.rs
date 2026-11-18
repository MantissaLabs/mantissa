use mantissa_guest::client::{Attachment, Client};
use mantissa_guest::model::{Output, TerminalSize};
use tokio::sync::mpsc;

use super::interactive::{InteractiveIo, forward_input};
use super::*;

pub(super) struct AttachIo {
    pub options: RuntimeAttachOptions,
    pub output: mpsc::Sender<RuntimeLogFrame>,
    pub input: mpsc::Receiver<Vec<u8>>,
}

impl FirecrackerRuntimeBackend {
    /// Pins attachment to one verified boot so retries cannot redirect stdin to another process.
    pub(super) async fn attach_guest(
        &self,
        runtime_id: &str,
        options: &RuntimeAttachOptions,
        output: mpsc::Sender<RuntimeLogFrame>,
        input: mpsc::Receiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        let (endpoint, _) = self.io_endpoint(runtime_id).await?;
        let io = AttachIo {
            options: options.clone(),
            output,
            input,
        };
        let reply = self
            .inner
            .guests
            .request(endpoint, Operation::Stream(InteractiveIo::Attach(io)))
            .await?;
        if !matches!(reply, Reply::Attached) {
            return Err(failure("unexpected guest attach reply"));
        }

        Ok(())
    }
}

/// Closes the connection on detach so the guest can release its stdin writer.
pub(super) async fn run_attach(endpoint: &Endpoint, io: AttachIo) -> RuntimeResult<Reply> {
    let AttachIo {
        options,
        output,
        input,
    } = io;
    tokio::select! {
        biased;
        _ = output.closed() => {}
        result = bridge(endpoint, &options, &output, input) => result.map_err(failure)?,
    }

    Ok(Reply::Attached)
}

/// Shares the main process's output buffer and forwards stdin only while streaming.
async fn bridge(
    endpoint: &Endpoint,
    options: &RuntimeAttachOptions,
    output: &mpsc::Sender<RuntimeLogFrame>,
    input: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let client = Client::connect(&endpoint.socket, &endpoint.identity, endpoint.timeout).await?;
    let stdin = options.stdin && options.stream;
    let attachment = tokio::time::timeout(endpoint.timeout, client.attach(stdin)).await??;

    if stdin
        && attachment.tty
        && let (Some(width), Some(height)) = (options.tty_width, options.tty_height)
    {
        let size = TerminalSize { width, height };
        tokio::time::timeout(endpoint.timeout, attachment.input.resize(size)).await??;
    }

    let drain = read_output(&client, &attachment, options, output);
    if !stdin {
        return drain.await;
    }

    tokio::pin!(drain);
    tokio::select! {
        result = &mut drain => result,
        result = forward_input(&attachment.input, input) => {
            result?;
            if options.stdout || options.stderr {
                drain.await?;
            }

            Ok(())
        }
    }
}

/// Reads a fixed snapshot for logs-only attach or follows the running boot until its streams close.
async fn read_output(
    client: &Client,
    attachment: &Attachment,
    options: &RuntimeAttachOptions,
    output: &mpsc::Sender<RuntimeLogFrame>,
) -> Result<()> {
    let mut cursor = if options.logs { 0 } else { attachment.cursor };
    let end = (!options.stream).then_some(attachment.cursor);

    while end.is_none_or(|end| cursor < end) {
        let batch = client.logs(cursor, options.stream).await?;
        if batch.truncated {
            anyhow::ensure!(
                options.logs && cursor == 0,
                "workload output was evicted while following the guest"
            );
            tracing::warn!("older Firecracker application output was evicted before attach");
        }

        for entry in batch.entries {
            if end.is_some_and(|end| entry.cursor >= end) {
                return Ok(());
            }

            let stream = match entry.output {
                Output::Stdout | Output::Stderr if attachment.tty => {
                    if !options.stdout && !options.stderr {
                        continue;
                    }

                    RuntimeLogStream::Console
                }
                Output::Stdout if options.stdout => RuntimeLogStream::StdOut,
                Output::Stderr if options.stderr => RuntimeLogStream::StdErr,
                _ => continue,
            };
            let frame = RuntimeLogFrame {
                stream,
                message: entry.bytes,
            };

            if output.send(frame).await.is_err() {
                return Ok(());
            }
        }

        if batch.finished {
            return Ok(());
        }

        cursor = batch.next_cursor;
    }

    Ok(())
}
