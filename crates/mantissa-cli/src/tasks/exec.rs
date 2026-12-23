use crate::tasks::attach::{
    CliTaskAttachSink, DEFAULT_DETACH_KEYS, DetachSequence, DetachSequenceMatcher,
    InputPumpOutcome, RawModeGuard, StdinEvent, consume_detach_input, sanitize_terminal_size,
    spawn_stdin_reader, write_detach_newline,
};
use anyhow::{Result, anyhow};
use capnp_rpc::new_client;
use crossterm::terminal::size as terminal_size;
use mantissa_client::config::ClientConfig;
use mantissa_client::{sandboxes, tasks};
use mantissa_protocol::sandboxes_capnp::sandboxes::Client as SandboxClient;
use mantissa_protocol::task::task_exec_session;
use std::io::{self, IsTerminal};

/// Rendering and transport options for `mantissa tasks exec`.
pub struct TaskExecOptions<'a> {
    pub command: &'a [String],
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub tty: bool,
    pub detach_keys: Option<&'a str>,
}

impl TaskExecOptions<'_> {
    /// Normalizes CLI flags into one explicit request payload for the task exec RPC.
    fn normalized(&self) -> Result<tasks::TaskExecOptions> {
        if self.command.is_empty() {
            return Err(anyhow!("exec requires at least one command argument"));
        }

        let stdout = self.stdout || !self.stderr;
        let stderr = self.stderr || !self.stdout;
        if !self.stdin && !stdout && !stderr {
            return Err(anyhow!(
                "exec requires at least one of stdin, stdout, or stderr"
            ));
        }

        let detach_keys = self
            .detach_keys
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);

        Ok(tasks::TaskExecOptions {
            command: self.command.to_vec(),
            stdin: self.stdin,
            stdout,
            stderr,
            tty: self.tty,
            detach_keys,
            tty_width: None,
            tty_height: None,
        })
    }
}

/// Relay window changes and keystrokes until the user disconnects or stdin ends.
async fn pump_exec_input(
    session: &task_exec_session::Client,
    detach_sequence: Option<DetachSequence>,
    allow_fallback_detach: bool,
    #[cfg(unix)] mut resizes: Option<tokio::signal::unix::Signal>,
) -> Result<InputPumpOutcome> {
    let mut stdin = spawn_stdin_reader()?;
    let mut matcher = detach_sequence.map(DetachSequenceMatcher::new);

    loop {
        #[cfg(unix)]
        let event = match &mut resizes {
            Some(signal) => tokio::select! {
                biased;
                Some(()) = signal.recv() => {
                    if let Ok((width, height)) = terminal_size()
                        && width > 0 && height > 0
                    {
                        tasks::exec::resize(session, width, height).await?;
                    }

                    continue;
                }
                event = stdin.recv() => event,
            },
            None => stdin.recv().await,
        };
        #[cfg(not(unix))]
        let event = stdin.recv().await;

        let event =
            event.ok_or_else(|| anyhow!("stdin reader stopped unexpectedly during exec"))?;

        let chunk = match event {
            StdinEvent::Data(chunk) => chunk,
            StdinEvent::Eof => {
                if let Some(matcher) = matcher.as_mut() {
                    tasks::exec::push_input(session, &matcher.finish()).await?;
                }

                session.close_input_request().send().promise.await?;
                return Ok(InputPumpOutcome::Eof);
            }
            StdinEvent::Error(err) => return Err(anyhow!("failed to read stdin for exec: {err}")),
        };

        let (forwarded, detached) =
            consume_detach_input(matcher.as_mut(), &chunk, allow_fallback_detach);
        tasks::exec::push_input(session, &forwarded).await?;

        if detached {
            return Ok(InputPumpOutcome::Detached);
        }
    }
}

/// Maps the sink completion future into a stable exec result.
fn map_exec_output(
    result: std::result::Result<
        std::result::Result<(), String>,
        tokio::sync::oneshot::error::RecvError,
    >,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(message)) => Err(anyhow!(message)),
        Err(_) => Err(anyhow!("task exec output stream closed unexpectedly")),
    }
}

/// Waits for the remote exec session to finish and returns an error for non-zero exit status.
async fn wait_exec_result(session: &task_exec_session::Client, operation: &str) -> Result<()> {
    let result = tasks::wait_exec_result(session)
        .await
        .map_err(|error| anyhow!("command outcome unknown: {error}"))?;
    if let Some(exit_code) = result.exit_code
        && exit_code != 0
    {
        return Err(anyhow!("{operation} exited with status {exit_code}"));
    }

    Ok(())
}

/// Executes one command inside a task's container via the local node or the current remote owner.
pub async fn exec(cfg: &ClientConfig, id: &str, options: &TaskExecOptions<'_>) -> Result<()> {
    run(Target::Task(cfg, id), options.normalized()?).await
}

/// Stream a standalone command with the same bounded input and output as task exec.
pub(crate) async fn sandbox(
    client: &SandboxClient,
    id: uuid::Uuid,
    command: Vec<String>,
    tty: bool,
) -> Result<()> {
    let options = tasks::TaskExecOptions {
        command,
        stdin: true,
        stdout: true,
        stderr: true,
        tty,
        detach_keys: None,
        tty_width: None,
        tty_height: None,
    };

    run(Target::Sandbox(client, id), options).await
}

enum Target<'a> {
    Task(&'a ClientConfig, &'a str),
    Sandbox(&'a SandboxClient, uuid::Uuid),
}

/// Keep terminal handling independent of the capability that opened the session.
async fn run(target: Target<'_>, mut options: tasks::TaskExecOptions) -> Result<()> {
    let raw_terminal = options.stdin && options.tty && io::stdin().is_terminal();
    let _raw_mode = RawModeGuard::maybe_enable(raw_terminal)?;

    // Subscribe before measuring so a resize during remote admission is retained.
    #[cfg(unix)]
    let resizes = raw_terminal
        .then(|| tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()))
        .transpose()?;

    let terminal_size = options
        .tty
        .then(|| sanitize_terminal_size(terminal_size().ok()));
    let detach_sequence = if raw_terminal {
        DetachSequence::parse(
            options
                .detach_keys
                .as_deref()
                .unwrap_or(DEFAULT_DETACH_KEYS),
        )
        .ok()
    } else {
        None
    };
    let allow_fallback_detach = raw_terminal
        && options
            .detach_keys
            .as_deref()
            .map(|value| value.eq_ignore_ascii_case(DEFAULT_DETACH_KEYS))
            .unwrap_or(true);

    let (done_tx, done_rx) = tokio::sync::oneshot::channel();

    // The remote PTY controls line endings. Adding carriage returns here
    // would move the cursor in programs that disable newline translation.
    let sink = new_client(CliTaskAttachSink::new(done_tx, false));
    let (session, operation) = match target {
        Target::Task(cfg, id) => {
            options.tty_width = terminal_size.map(|size| size.0);
            options.tty_height = terminal_size.map(|size| size.1);
            (
                tasks::exec_with_sink(cfg, id, &options, sink).await?,
                "task exec",
            )
        }
        Target::Sandbox(client, id) => {
            let input = match terminal_size {
                Some((width, height)) => sandboxes::ExecInput::Terminal { width, height },
                None => sandboxes::ExecInput::Stdin,
            };

            (
                sandboxes::exec(client, id, &options.command, input, sink).await?,
                "sandbox exec",
            )
        }
    };

    let completion = async {
        let output = if options.stdout || options.stderr {
            map_exec_output(done_rx.await)
        } else {
            Ok(())
        };
        let exec = wait_exec_result(&session, operation).await;
        output.and(exec)
    };
    tokio::pin!(completion);

    if !options.stdin {
        return completion.await;
    }

    let input = pump_exec_input(
        &session,
        detach_sequence,
        allow_fallback_detach,
        #[cfg(unix)]
        resizes,
    );

    tokio::select! {
        result = &mut completion => result,
        outcome = input => match outcome? {
            InputPumpOutcome::Eof => completion.await,
            InputPumpOutcome::Detached => write_detach_newline(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_requires_command() {
        let options = TaskExecOptions {
            command: &[],
            stdin: true,
            stdout: false,
            stderr: false,
            tty: false,
            detach_keys: None,
        };

        let err = options
            .normalized()
            .expect_err("exec should require a command");
        assert!(err.to_string().contains("at least one command"));
    }

    #[test]
    fn normalized_defaults_enable_stdout_and_stderr() {
        let command = vec!["sh".to_string()];
        let options = TaskExecOptions {
            command: &command,
            stdin: true,
            stdout: false,
            stderr: false,
            tty: false,
            detach_keys: None,
        };

        let normalized = options.normalized().expect("normalize exec options");
        assert_eq!(normalized.command, command);
        assert!(normalized.stdout);
        assert!(normalized.stderr);
        assert!(normalized.stdin);
    }

    #[test]
    fn normalized_trims_detach_keys() {
        let command = vec!["sh".to_string()];
        let options = TaskExecOptions {
            command: &command,
            stdin: true,
            stdout: true,
            stderr: true,
            tty: true,
            detach_keys: Some(" ctrl-p,ctrl-q "),
        };

        let normalized = options.normalized().expect("normalize exec options");
        assert_eq!(normalized.detach_keys.as_deref(), Some("ctrl-p,ctrl-q"));
    }
}
