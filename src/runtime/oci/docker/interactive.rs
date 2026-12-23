//! Interactive attach and exec helpers for the Docker runtime backend.
//!
//! These paths are the highest-churn part of the backend because they bridge
//! Docker's upgraded connections into the runtime-neutral log and stdin
//! channels used by the rest of the system.

use std::time::Duration;

use bollard::container::{AttachContainerResults, LogOutput};
use bollard::errors::Error as BollardError;
use bollard::exec::{CreateExecOptions, ResizeExecOptions, StartExecResults};
use bollard::query_parameters::{
    AttachContainerOptionsBuilder, ResizeContainerTTYOptionsBuilder, WaitContainerOptionsBuilder,
};
use futures::{FutureExt, StreamExt};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender};

use crate::runtime::types::{
    RuntimeAttachOptions, RuntimeBackend, RuntimeError, RuntimeExecInput, RuntimeExecOptions,
    RuntimeExecResult, RuntimeLogFrame, RuntimeLogStream, RuntimeResult,
};

use super::DockerRuntimeBackend;
use super::conversions::{classify_runtime_error, runtime_log_frame_from_output};

/// Runtime-owned channels and initial state used while one attach bridge is
/// active.
pub(super) struct AttachBridgeIo {
    pub(super) output_tx: MpscSender<RuntimeLogFrame>,
    pub(super) input_rx: MpscReceiver<Vec<u8>>,
    pub(super) saw_output: bool,
}

/// Docker leaves its pseudo-terminal open when a client disappears. Give an
/// abandoned sandbox shell a chance to exit without stopping the workspace.
struct ExecStdin<W: AsyncWrite + Unpin> {
    writer: W,
    interrupt_on_drop: bool,
}

impl<W: AsyncWrite + Unpin> Drop for ExecStdin<W> {
    /// Try Ctrl-C to discard a partial line before Ctrl-D signals EOF. A blocked
    /// terminal must never hold up cancellation.
    fn drop(&mut self) {
        if self.interrupt_on_drop {
            let _ = self.writer.write_all(b"\x03\x04").now_or_never();
        }
    }
}

impl DockerRuntimeBackend {
    /// Bridges one Docker attach session across bounded output and stdin
    /// channels.
    pub(super) async fn bridge_attached_io(
        &self,
        container_id: &str,
        output: &mut (impl futures::Stream<Item = Result<LogOutput, BollardError>> + Unpin),
        input: &mut (impl tokio::io::AsyncWrite + Unpin),
        options: &RuntimeAttachOptions,
        io: AttachBridgeIo,
    ) -> RuntimeResult<()> {
        let AttachBridgeIo {
            output_tx,
            mut input_rx,
            mut saw_output,
        } = io;
        let output_open = options.stdout || options.stderr;
        let mut input_open = options.stdin;
        let mut saw_input = false;
        let mut wait = self.docker.wait_container(
            container_id,
            Some(
                WaitContainerOptionsBuilder::new()
                    .condition("not-running")
                    .build(),
            ),
        );
        loop {
            tokio::select! {
                maybe_frame = output.next(), if output_open => {
                    let Some(frame) = maybe_frame else {
                        if !saw_output && !saw_input {
                            return Err(RuntimeError::OperationFailed(format!(
                                "attach stream closed before container {container_id} produced output or accepted input"
                            )));
                        }
                        break;
                    };
                    let frame = frame.map_err(|err| classify_runtime_error(container_id, err))?;
                    saw_output = true;
                    if output_tx.send(runtime_log_frame_from_output(frame)).await.is_err() {
                        return Ok(());
                    }
                }
                maybe_chunk = input_rx.recv(), if input_open => {
                    match maybe_chunk {
                        Some(chunk) => {
                            saw_input = true;
                            input.write_all(&chunk).await.map_err(|err| {
                                RuntimeError::OperationFailed(format!(
                                    "attach stdin write failed for {container_id}: {err}"
                                ))
                            })?;
                            input.flush().await.map_err(|err| {
                                RuntimeError::OperationFailed(format!(
                                    "attach stdin flush failed for {container_id}: {err}"
                                ))
                            })?;
                        }
                        None => {
                            input.shutdown().await.map_err(|err| {
                                RuntimeError::OperationFailed(format!(
                                    "attach stdin shutdown failed for {container_id}: {err}"
                                ))
                            })?;
                            input_open = false;
                            if !output_open {
                                return Ok(());
                            }
                        }
                    }
                }
                maybe_exit = wait.next() => {
                    match maybe_exit {
                        Some(Ok(_)) | None => {
                            if !saw_output && !saw_input {
                                return Err(RuntimeError::OperationFailed(format!(
                                    "container {container_id} is not running"
                                )));
                            }
                            if input_open {
                                input.shutdown().await.map_err(|err| {
                                    RuntimeError::OperationFailed(format!(
                                        "attach stdin shutdown failed for {container_id}: {err}"
                                    ))
                                })?;
                            }

                            if output_open {
                                let _ = tokio::time::timeout(Duration::from_millis(100), async {
                                    while let Some(frame) = output.next().await {
                                        let frame = frame.map_err(|err| classify_runtime_error(container_id, err))?;
                                        if output_tx.send(runtime_log_frame_from_output(frame)).await.is_err() {
                                            return Ok::<(), RuntimeError>(());
                                        }
                                    }
                                    Ok::<(), RuntimeError>(())
                                }).await;
                            }
                            return Ok(());
                        }
                        Some(Err(err)) => {
                            return Err(classify_runtime_error(container_id, err));
                        }
                    }
                }
                else => break,
            }

            if !output_open && !input_open {
                break;
            }
        }

        Ok(())
    }

    /// Verifies that the target container is currently running before opening
    /// an interactive attach or exec session against it.
    pub(super) async fn ensure_container_running_for_stream(
        &self,
        container_id: &str,
    ) -> RuntimeResult<()> {
        let info = self.inspect_instance(container_id).await?;
        let running = info.state.running.unwrap_or(false);
        if running {
            return Ok(());
        }

        Err(RuntimeError::OperationFailed(format!(
            "container {container_id} is not running"
        )))
    }

    /// Applies the caller's terminal dimensions so Docker TTY attach sessions
    /// render a prompt immediately instead of waiting for the first
    /// interactive input.
    async fn resize_attached_tty(
        &self,
        container_id: &str,
        options: &RuntimeAttachOptions,
    ) -> RuntimeResult<()> {
        let (Some(width), Some(height)) = (options.tty_width, options.tty_height) else {
            return Ok(());
        };

        if width == 0 || height == 0 {
            return Ok(());
        }

        self.run_runtime_call(
            container_id,
            self.docker.resize_container_tty(
                container_id,
                ResizeContainerTTYOptionsBuilder::new()
                    .w(i32::from(width))
                    .h(i32::from(height))
                    .build(),
            ),
        )
        .await?;
        Ok(())
    }

    /// Forces one visible prompt refresh for attached TTY shells by delivering
    /// a resize event even when the caller's current terminal size already
    /// matches the container's active TTY size.
    async fn refresh_attached_tty_prompt(
        &self,
        container_id: &str,
        options: &RuntimeAttachOptions,
    ) -> RuntimeResult<()> {
        let (Some(width), Some(height)) = (options.tty_width, options.tty_height) else {
            return Ok(());
        };
        if width == 0 || height == 0 {
            return Ok(());
        }

        let mut jiggled = options.clone();
        if width > 1 {
            jiggled.tty_width = Some(width - 1);
        } else if height > 1 {
            jiggled.tty_height = Some(height - 1);
        } else {
            return self.resize_attached_tty(container_id, options).await;
        }

        self.resize_attached_tty(container_id, &jiggled).await?;
        self.resize_attached_tty(container_id, options).await
    }

    /// Waits briefly for natural TTY output before forcing a terminal resize.
    ///
    /// Interactive shells may already have a prompt queued as soon as attach
    /// starts. Resizing the TTY in that case redraws the prompt and makes the
    /// initial output look duplicated. A short grace window lets the prompt
    /// arrive naturally when possible and falls back to a resize only when
    /// Docker withholds prompt output until the terminal has a concrete size.
    async fn flush_initial_tty_output(
        &self,
        container_id: &str,
        output: &mut (impl futures::Stream<Item = Result<LogOutput, BollardError>> + Unpin),
        output_tx: &MpscSender<RuntimeLogFrame>,
        options: &RuntimeAttachOptions,
    ) -> RuntimeResult<bool> {
        match tokio::time::timeout(Duration::from_millis(100), output.next()).await {
            Ok(Some(frame)) => {
                let frame = frame.map_err(|err| classify_runtime_error(container_id, err))?;
                let frame = runtime_log_frame_from_output(frame);
                if output_tx.send(frame).await.is_err() {
                    return Ok(true);
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(_) => {
                self.refresh_attached_tty_prompt(container_id, options)
                    .await?;
                Ok(false)
            }
        }
    }

    /// Attaches to one TTY-enabled Docker container through Bollard's upgraded
    /// connection path.
    pub(super) async fn attach_tty_container_raw(
        &self,
        container_id: &str,
        options: &RuntimeAttachOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        let mut builder = AttachContainerOptionsBuilder::new()
            .logs(options.logs)
            .stream(options.stream)
            .stdin(options.stdin)
            .stdout(options.stdout)
            .stderr(options.stderr);
        if let Some(detach_keys) = options.detach_keys.as_deref() {
            builder = builder.detach_keys(detach_keys);
        }

        self.ensure_container_running_for_stream(container_id)
            .await?;
        let AttachContainerResults {
            mut output,
            mut input,
        } = self
            .run_runtime_call(
                container_id,
                self.docker
                    .attach_container(container_id, Some(builder.build())),
            )
            .await?;

        let saw_output = self
            .flush_initial_tty_output(container_id, &mut output, &output_tx, options)
            .await?;
        self.bridge_attached_io(
            container_id,
            &mut output,
            &mut input,
            options,
            AttachBridgeIo {
                output_tx,
                input_rx,
                saw_output,
            },
        )
        .await
    }

    /// Polls Docker's exec metadata until the started command has terminated.
    async fn wait_for_exec_completion(
        &self,
        exec_id: &str,
    ) -> RuntimeResult<bollard::models::ExecInspectResponse> {
        loop {
            let inspect = self
                .docker
                .inspect_exec(exec_id)
                .await
                .map_err(|err| RuntimeError::backend(None, err.to_string()))?;
            if inspect.running != Some(true) {
                return Ok(inspect);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Deliver input and resizes in order, independently of terminal output.
    async fn forward_exec_input(
        &self,
        exec_id: &str,
        tty: bool,
        input: &mut ExecStdin<impl AsyncWrite + Unpin>,
        mut events: MpscReceiver<RuntimeExecInput>,
    ) -> RuntimeResult<()> {
        let input_error = |error| RuntimeError::OperationFailed(format!("exec stdin: {error}"));

        while let Some(event) = events.recv().await {
            match event {
                RuntimeExecInput::Data(bytes) => {
                    input.writer.write_all(&bytes).await.map_err(input_error)?;
                    input.writer.flush().await.map_err(input_error)?;
                }
                RuntimeExecInput::Resize { width, height } => {
                    self.docker
                        .resize_exec(exec_id, ResizeExecOptions { width, height })
                        .await
                        .map_err(|error| RuntimeError::backend(None, error.to_string()))?;
                }
            }
        }

        if tty {
            // Docker can stop forwarding terminal output on socket shutdown.
            // Send Ctrl-D twice to finish a partial line and signal EOF instead.
            input.interrupt_on_drop = false;
            input
                .writer
                .write_all(b"\x04\x04")
                .await
                .map_err(input_error)?;
            return input.writer.flush().await.map_err(input_error);
        }

        input.writer.shutdown().await.map_err(input_error)
    }

    /// Starts one interactive exec session inside a running Docker container.
    pub(super) async fn exec_container_interactive(
        &self,
        container_id: &str,
        options: &RuntimeExecOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        if options.command.is_empty() {
            return Err(RuntimeError::OperationFailed(
                "exec command must contain at least one argument".to_string(),
            ));
        }

        self.ensure_container_running_for_stream(container_id)
            .await?;
        let prepared_exec = self
            .prepare_sandboxed_exec(container_id, &options.command)
            .await?;

        // Docker expects rows first. Set the size before the command draws its first frame.
        let console_size = match (options.tty, options.tty_width, options.tty_height) {
            (true, Some(width), Some(height)) if width > 0 && height > 0 => {
                Some(vec![usize::from(height), usize::from(width)])
            }
            _ => None,
        };

        let exec_id = self
            .run_runtime_call(
                container_id,
                self.docker.create_exec(
                    container_id,
                    bollard::models::ExecConfig {
                        console_size,
                        attach_stdin: Some(options.stdin),
                        attach_stdout: Some(options.stdout),
                        attach_stderr: Some(options.stderr),
                        tty: Some(options.tty),
                        detach_keys: options.detach_keys.clone(),
                        env: prepared_exec.env_vars,
                        cmd: Some(prepared_exec.command),
                        working_dir: prepared_exec.working_dir,
                        ..Default::default()
                    },
                ),
            )
            .await?
            .id;

        // Creation allocates the PTY. Keep Docker's framing at start so Bollard
        // cannot mistake leading terminal control bytes for a stream header.
        let StartExecResults::Attached { mut output, input } = self
            .run_runtime_call(container_id, self.docker.start_exec(&exec_id, None))
            .await?
        else {
            return Err(RuntimeError::OperationFailed(format!(
                "exec unexpectedly detached for container {container_id}"
            )));
        };

        let mut input = ExecStdin {
            writer: input,
            interrupt_on_drop: options.interrupt_on_disconnect && options.tty && options.stdin,
        };

        // Drain the upgraded stream before inspecting the exit code. This keeps
        // slow readers from losing output and avoids polling Docker while idle.
        let drain = async {
            while let Some(frame) = output.next().await {
                let frame = frame.map_err(|error| classify_runtime_error(container_id, error))?;
                let mut frame = runtime_log_frame_from_output(frame);

                // Docker labels the combined terminal stream as stdout.
                if options.tty {
                    frame.stream = RuntimeLogStream::Console;
                }

                if output_tx.send(frame).await.is_err() {
                    return Ok(RuntimeExecResult { exit_code: None });
                }
            }

            let inspect = self.wait_for_exec_completion(&exec_id).await?;
            Ok(RuntimeExecResult {
                exit_code: inspect.exit_code,
            })
        };

        tokio::pin!(drain);
        let result = tokio::select! {
            result = &mut drain => result,
            result = self.forward_exec_input(&exec_id, options.tty, &mut input, input_rx), if options.stdin => {
                result?;
                drain.await
            }
        };

        // Losing the output reader can end the stream while the shell is still running.
        if let Ok(exec) = &result
            && exec.exit_code.is_some()
        {
            input.interrupt_on_drop = false;
        }

        result
    }

    /// Runs a non-interactive command inside a running container and waits for
    /// its exit status.
    pub(super) async fn run_exec(
        &self,
        container_id: &str,
        command: &[String],
    ) -> RuntimeResult<RuntimeExecResult> {
        let prepared_exec = self.prepare_sandboxed_exec(container_id, command).await?;
        let exec_id = self
            .run_runtime_call(
                container_id,
                self.docker.create_exec(
                    container_id,
                    CreateExecOptions::<String> {
                        attach_stdout: Some(true),
                        attach_stderr: Some(true),
                        env: prepared_exec.env_vars,
                        cmd: Some(prepared_exec.command),
                        working_dir: prepared_exec.working_dir,
                        ..Default::default()
                    },
                ),
            )
            .await?
            .id;

        match self
            .run_runtime_call(container_id, self.docker.start_exec(&exec_id, None))
            .await?
        {
            StartExecResults::Attached { mut output, .. } => {
                while let Some(frame) = output.next().await {
                    frame.map_err(|err| RuntimeError::backend(None, err.to_string()))?;
                }
            }
            StartExecResults::Detached => {
                return Err(RuntimeError::OperationFailed(format!(
                    "exec unexpectedly detached for container {container_id}"
                )));
            }
        }

        let inspect = self
            .run_runtime_call(container_id, self.docker.inspect_exec(&exec_id))
            .await?;

        Ok(RuntimeExecResult {
            exit_code: inspect.exit_code,
        })
    }
}
