use std::io;
use std::os::fd::OwnedFd;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, open};
use rustix::pty::{OpenptFlags, ioctl_tiocgptpeer, unlockpt};
use rustix::termios::{LocalModes, SpecialCodeIndex, Winsize, tcgetattr, tcsetwinsize};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::unix::pipe::{Receiver, Sender, pipe};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::model::{EXEC_STREAM_CHUNK_BYTES, ExecChunk, ExecOutput, TerminalSize};

/// Keeps only supervisor-owned pipe ends or a pseudoterminal master after spawn.
pub(crate) struct ProcessIo {
    pub(crate) input: Option<Input>,
    pub(crate) output: Output,
    pub(crate) terminal: Option<Rc<Terminal>>,
}

pub(crate) struct IoOptions {
    pub(crate) stdin: bool,
    pub(crate) stdout: bool,
    pub(crate) stderr: bool,
    pub(crate) terminal: Option<TerminalSize>,
}

pub(crate) enum Input {
    Pipe(Sender),
    Terminal(Rc<Terminal>),
}

pub(crate) enum Output {
    Pipes {
        stdout: Option<Receiver>,
        stderr: Option<Receiver>,
    },
    Terminal(Rc<Terminal>),
}

/// One nonblocking master, shared by reads, writes, and terminal resize.
pub(crate) struct Terminal(AsyncFd<OwnedFd>);

/// The capability holds the command open while the supervisor owns its exit and cleanup.
pub(crate) struct ExecSession {
    exited: Mutex<ExecExit>,
    _cancel: DropGuard,
    _permit: Rc<OwnedSemaphorePermit>,
    output: Mutex<Output>,
}

type SharedInput = Rc<Mutex<Option<Input>>>;

/// Owns the workload's input independently of clients that attach to it.
pub(crate) struct WorkloadIo {
    input: SharedInput,
    terminal: Option<Rc<Terminal>>,
    writer: Arc<Semaphore>,
}

/// Controls one process's stdin or terminal until its guest connection closes.
pub(crate) struct ProcessInput {
    input: Option<SharedInput>,
    terminal: Option<Rc<Terminal>>,
    disconnected: CancellationToken,
    _permit: Option<Rc<OwnedSemaphorePermit>>,
}

type ExecExit = watch::Receiver<Option<Result<i32, String>>>;

impl ExecSession {
    /// Keeps input and output independent so a blocked read cannot prevent stdin or resize.
    pub(crate) fn new(
        output: Output,
        exited: ExecExit,
        cancel: DropGuard,
        permit: Rc<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            output: Mutex::new(output),
            exited: Mutex::new(exited),
            _cancel: cancel,
            _permit: permit,
        }
    }

    /// Rejects concurrent readers instead of accumulating pending reads on an idle command.
    pub(crate) async fn read(&self) -> Result<Option<ExecChunk>> {
        self.output
            .try_lock()
            .context("exec already has a pending read")?
            .read()
            .await
    }

    /// Returns the result after the reaper and cgroup cleanup finish, even on a later call.
    pub(crate) async fn wait(&self) -> Result<i32> {
        let mut exited = self
            .exited
            .try_lock()
            .context("exec already has a pending exit wait")?;
        loop {
            if let Some(result) = exited.borrow_and_update().clone() {
                return result.map_err(anyhow::Error::msg);
            }

            exited
                .changed()
                .await
                .context("guest exec finished without an exit result")?;
        }
    }
}

impl WorkloadIo {
    /// Retains the main process's stdin for later attachments to the same boot.
    pub(crate) fn new(input: Option<Input>, terminal: Option<Rc<Terminal>>) -> Self {
        Self {
            input: Rc::new(Mutex::new(input)),
            terminal,
            writer: Arc::new(Semaphore::new(1)),
        }
    }

    /// Grants an exclusive writer while read-only connections leave stdin available.
    pub(crate) fn attach(
        &self,
        stdin: bool,
        disconnected: CancellationToken,
    ) -> Result<ProcessInput> {
        ensure!(!disconnected.is_cancelled(), "attachment disconnected");

        let writer = if stdin {
            let writer = self
                .writer
                .clone()
                .try_acquire_owned()
                .context("another attachment owns workload stdin")?;
            let input = self.input.try_lock().context("workload stdin is busy")?;
            ensure!(input.is_some(), "workload stdin is closed");

            Some(writer)
        } else {
            None
        };

        Ok(ProcessInput {
            input: stdin.then(|| self.input.clone()),
            terminal: self.terminal.clone().filter(|_| stdin),
            disconnected,
            _permit: writer.map(Rc::new),
        })
    }
}

impl ProcessInput {
    /// Keeps exec capacity reserved while the input capability owns its descriptors.
    pub(crate) fn exec(
        input: Option<Input>,
        terminal: Option<Rc<Terminal>>,
        disconnected: CancellationToken,
        permit: Rc<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            input: input.map(|input| Rc::new(Mutex::new(Some(input)))),
            terminal,
            disconnected,
            _permit: Some(permit),
        }
    }

    /// Bounds each write and releases a blocked write when the connection disappears.
    pub(crate) async fn write(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= EXEC_STREAM_CHUNK_BYTES,
            "process input exceeds the chunk limit"
        );

        let mut input = self
            .input
            .as_ref()
            .context("stdin was not attached")?
            .try_lock()
            .context("stdin already has a pending write")?;
        let input = input.as_mut().context("stdin is closed")?;

        tokio::select! {
            biased;
            _ = self.disconnected.cancelled() => anyhow::bail!("process input disconnected"),
            result = input.write(bytes) => result,
        }
    }

    /// Delivers explicit EOF while retaining the terminal for output and resize.
    pub(crate) async fn close_input(&self) -> Result<()> {
        ensure!(
            !self.disconnected.is_cancelled(),
            "process input disconnected"
        );

        let mut input = self
            .input
            .as_ref()
            .context("stdin was not attached")?
            .try_lock()
            .context("stdin already has a pending write")?;
        if let Some(Input::Terminal(terminal)) = input.as_ref() {
            // Keep the input available if the connection closes before EOF can be sent.
            tokio::select! {
                biased;
                _ = self.disconnected.cancelled() => anyhow::bail!("process input disconnected"),
                result = terminal.send_eof() => result?,
            }
        }

        *input = None;

        Ok(())
    }

    /// Applies new dimensions to the terminal that belongs to this process.
    pub(crate) fn resize(&self, size: TerminalSize) -> Result<()> {
        self.terminal
            .as_ref()
            .context("process has no terminal")?
            .resize(size)
    }
}

impl ProcessIo {
    /// Prepares descriptors before spawn so only the supervisor reaper waits for children.
    pub(crate) fn prepare(command: &mut Command, options: IoOptions, guest: bool) -> Result<Self> {
        if let Some(size) = options.terminal {
            let terminal = Rc::new(Terminal::prepare(command, size, options.stdin, guest)?);

            return Ok(Self {
                input: options.stdin.then(|| Input::Terminal(terminal.clone())),
                output: Output::Terminal(terminal.clone()),
                terminal: Some(terminal),
            });
        }

        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let input = if options.stdin {
            let (writer, reader) = pipe()?;
            command.stdin(reader.into_blocking_fd()?);
            Some(Input::Pipe(writer))
        } else {
            None
        };

        let mut stdout = None;
        let mut stderr = None;

        if options.stdout {
            let (writer, reader) = output_pipe()?;
            command.stdout(writer);
            stdout = Some(reader);
        }
        if options.stderr {
            let (writer, reader) = output_pipe()?;
            command.stderr(writer);
            stderr = Some(reader);
        }

        Ok(Self {
            input,
            output: Output::Pipes { stdout, stderr },
            terminal: None,
        })
    }
}

impl Input {
    /// Applies backpressure to stdin while the process is unable to read more bytes.
    pub(crate) async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Pipe(pipe) => match pipe.write_all(bytes).await {
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                result => result?,
            },
            Self::Terminal(terminal) => terminal.write(bytes).await?,
        }

        Ok(())
    }
}

impl Output {
    /// Pulls at most one chunk, so a slow caller cannot queue output in guest memory.
    pub(crate) async fn read(&mut self) -> Result<Option<ExecChunk>> {
        match self {
            Self::Terminal(terminal) => Ok(terminal.read().await?.map(|bytes| ExecChunk {
                output: ExecOutput::Terminal,
                bytes,
            })),
            Self::Pipes { stdout, stderr } => {
                while stdout.is_some() || stderr.is_some() {
                    let (output, bytes) = tokio::select! {
                        bytes = read_pipe(stdout), if stdout.is_some() => (ExecOutput::Stdout, bytes?),
                        bytes = read_pipe(stderr), if stderr.is_some() => (ExecOutput::Stderr, bytes?),
                    };

                    if let Some(bytes) = bytes {
                        return Ok(Some(ExecChunk { output, bytes }));
                    }
                }

                Ok(None)
            }
        }
    }
}

impl Terminal {
    /// Uses the workload's devpts mount so the sandbox sees the same terminal as its child.
    fn prepare(
        command: &mut Command,
        size: TerminalSize,
        input: bool,
        guest: bool,
    ) -> Result<Self> {
        size.validate()?;
        let device = if guest {
            "/workload/dev/pts/ptmx"
        } else {
            "/dev/ptmx"
        };
        let master = open(
            device,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .context("open guest pseudoterminal master")?;
        unlockpt(&master)?;
        let slave = ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )
        .context("open guest pseudoterminal slave")?;

        // SAFETY: The owned master keeps the same open descriptor until AsyncFd drops it.
        let terminal = Self(unsafe { AsyncFd::register(master) }.map_err(io::Error::from)?);
        terminal.resize(size)?;

        // Editors and interactive shells need a terminal type. Keep the image's
        // choice when present and use Docker's default for other terminals.
        if !command.get_envs().any(|(name, _)| name == "TERM") {
            command.env("TERM", "xterm");
        }

        if input {
            command.stdin(slave.try_clone()?);
        } else {
            command.stdin(Stdio::null());
        }
        command.stdout(slave.try_clone()?).stderr(slave);

        Ok(terminal)
    }

    /// Applies dimensions to the master so the kernel can notify the foreground process group.
    pub(crate) fn resize(&self, size: TerminalSize) -> Result<()> {
        size.validate()?;
        tcsetwinsize(
            self.0.get_ref(),
            Winsize {
                ws_row: size.height,
                ws_col: size.width,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )?;

        Ok(())
    }

    /// Treats the Linux master hangup as EOF after the last slave descriptor closes.
    pub(crate) async fn read(&self) -> Result<Option<Vec<u8>>> {
        let mut bytes = vec![0; EXEC_STREAM_CHUNK_BYTES];
        let result = self
            .0
            .async_io(Interest::READABLE, |fd| {
                rustix::io::read(fd, bytes.as_mut_slice()).map_err(io::Error::from)
            })
            .await;

        match result {
            Ok(0) => Ok(None),
            Ok(count) => {
                bytes.truncate(count);
                Ok(Some(bytes))
            }
            Err(error) if error.raw_os_error() == Some(libc::EIO) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Uses the terminal's configured EOF character without hanging up the process.
    async fn send_eof(&self) -> Result<()> {
        let settings = tcgetattr(self.0.get_ref())?;
        let eof = settings.special_codes[SpecialCodeIndex::VEOF];
        ensure!(
            settings.local_modes.contains(LocalModes::ICANON) && eof != 0,
            "terminal stdin EOF requires canonical mode with an EOF character"
        );

        // The first EOF can finish an unterminated line. The next read then sees EOF.
        self.write(&[eof, eof]).await
    }

    /// Writes to the terminal without blocking the supervisor's RPC executor.
    async fn write(&self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let count = self
                .0
                .async_io(Interest::WRITABLE, |fd| {
                    rustix::io::write(fd, bytes).map_err(io::Error::from)
                })
                .await?;
            ensure!(count != 0, "terminal stopped accepting input");
            bytes = &bytes[count..];
        }

        Ok(())
    }
}

/// Gives the child a blocking writer while keeping the supervisor's reader nonblocking.
pub(crate) fn output_pipe() -> Result<(Stdio, Receiver)> {
    let (writer, reader) = pipe()?;

    Ok((Stdio::from(writer.into_blocking_fd()?), reader))
}

/// Retires a closed pipe so it cannot repeatedly win a read against the other pipe.
async fn read_pipe(pipe: &mut Option<Receiver>) -> Result<Option<Vec<u8>>> {
    let reader = pipe.as_mut().context("exec output pipe unavailable")?;
    let mut bytes = vec![0; EXEC_STREAM_CHUNK_BYTES];
    let count = reader.read(&mut bytes).await?;

    if count == 0 {
        *pipe = None;

        return Ok(None);
    }

    bytes.truncate(count);

    Ok(Some(bytes))
}
