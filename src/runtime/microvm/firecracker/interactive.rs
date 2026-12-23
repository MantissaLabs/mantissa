use mantissa_guest::client::{Client, ExecStream, InputStream};
use mantissa_guest::model::{EXEC_STREAM_CHUNK_BYTES, ExecOutput, StreamExecRequest, TerminalSize};
use tokio::sync::mpsc;

use super::*;

const INPUT_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct ExecIo {
    pub options: RuntimeExecOptions,
    pub output: mpsc::Sender<RuntimeLogFrame>,
    pub input: mpsc::Receiver<RuntimeExecInput>,
}

pub(super) enum InteractiveIo {
    Exec(ExecIo),
    Attach(super::attach::AttachIo),
}

impl InteractiveIo {
    /// Uses one dedicated connection per stream so disconnect cannot interrupt guest control.
    pub(super) async fn run(self, endpoint: &Endpoint) -> RuntimeResult<Reply> {
        match self {
            Self::Exec(io) => run_exec_stream(endpoint, io).await,
            Self::Attach(io) => super::attach::run_attach(endpoint, io).await,
        }
    }
}

impl FirecrackerRuntimeBackend {
    /// Hands one verified boot and the bounded task channels to the guest RPC executor.
    pub(super) async fn exec_guest_stream(
        &self,
        runtime_id: &str,
        options: &RuntimeExecOptions,
        output: mpsc::Sender<RuntimeLogFrame>,
        input: mpsc::Receiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        let (endpoint, _) = self.io_endpoint(runtime_id).await?;
        let io = ExecIo {
            options: options.clone(),
            output,
            input,
        };
        let reply = self
            .inner
            .guests
            .request(endpoint, Operation::Stream(InteractiveIo::Exec(io)))
            .await?;
        let Reply::ExecStream(exit_code) = reply else {
            return Err(failure("unexpected streamed guest exec reply"));
        };

        Ok(RuntimeExecResult {
            exit_code: exit_code.map(i64::from),
        })
    }
}

/// Keeps the connection dedicated so aborting the bridge cancels exactly one exec.
async fn run_exec_stream(endpoint: &Endpoint, io: ExecIo) -> RuntimeResult<Reply> {
    let ExecIo {
        options,
        output,
        input,
    } = io;
    let terminal = options.tty.then(|| {
        let default = TerminalSize::default();

        TerminalSize {
            width: options
                .tty_width
                .filter(|width| *width > 0)
                .unwrap_or(default.width),
            height: options
                .tty_height
                .filter(|height| *height > 0)
                .unwrap_or(default.height),
        }
    });
    let request = StreamExecRequest {
        command: options.command,
        stdin: options.stdin,
        stdout: options.stdout,
        stderr: options.stderr,
        terminal,
    };

    tokio::select! {
        result = bridge(endpoint, &request, &output, input) => result,
        _ = output.closed() => Ok(Reply::ExecStream(None)),
    }
}

/// Sends one start request with its own ID, then streams input and output independently.
async fn bridge(
    endpoint: &Endpoint,
    request: &StreamExecRequest,
    output: &mpsc::Sender<RuntimeLogFrame>,
    input: mpsc::Receiver<RuntimeExecInput>,
) -> RuntimeResult<Reply> {
    let client = Client::connect(&endpoint.socket, &endpoint.identity, endpoint.timeout)
        .await
        .map_err(failure)?;
    let start = client.exec_stream(Uuid::new_v4(), request);
    let stream = tokio::time::timeout(endpoint.timeout, start)
        .await
        .map_err(uncertain_exec)?
        .map_err(uncertain_exec)?;

    let drain = drain_output(&stream, request, output);
    if !request.stdin {
        return drain.await;
    }

    tokio::pin!(drain);
    tokio::select! {
        result = &mut drain => result,
        result = forward_input(&stream.input, input) => {
            result.map_err(uncertain_exec)?;
            drain.await
        }
    }
}

/// Delivers one frame at a time, leaving further output in the guest under backpressure.
async fn drain_output(
    stream: &ExecStream,
    request: &StreamExecRequest,
    output: &mpsc::Sender<RuntimeLogFrame>,
) -> RuntimeResult<Reply> {
    while let Some(frame) = stream.read().await.map_err(uncertain_exec)? {
        let channel = match frame.output {
            ExecOutput::Stdout if request.stdout => RuntimeLogStream::StdOut,
            ExecOutput::Stderr if request.stderr => RuntimeLogStream::StdErr,
            ExecOutput::Terminal if request.stdout || request.stderr => RuntimeLogStream::Console,
            _ => continue,
        };
        let frame = RuntimeLogFrame {
            stream: channel,
            message: frame.bytes,
        };

        if output.send(frame).await.is_err() {
            return Ok(Reply::ExecStream(None));
        }
    }

    let exit_code = stream.wait().await.map_err(uncertain_exec)?;

    Ok(Reply::ExecStream(Some(exit_code)))
}

/// Applies backpressure until the guest accepts each chunk, then delivers stdin EOF.
pub(super) async fn forward_input(
    stream: &InputStream,
    mut input: mpsc::Receiver<impl Into<RuntimeExecInput>>,
) -> Result<()> {
    while let Some(event) = input.recv().await {
        match event.into() {
            RuntimeExecInput::Data(bytes) => {
                for chunk in bytes.chunks(EXEC_STREAM_CHUNK_BYTES) {
                    tokio::time::timeout(INPUT_TIMEOUT, stream.write(chunk)).await??;
                }
            }
            RuntimeExecInput::Resize { width, height } => {
                let size = TerminalSize { width, height };
                tokio::time::timeout(INPUT_TIMEOUT, stream.resize(size)).await??;
            }
        }
    }

    tokio::time::timeout(INPUT_TIMEOUT, stream.close_input()).await?
}

/// Retains transport failures as indeterminate outcomes instead of replaying the command.
fn uncertain_exec(error: impl std::fmt::Display) -> RuntimeError {
    failure(format_args!(
        "guest exec may have run, but its result could not be confirmed: {error}"
    ))
}
