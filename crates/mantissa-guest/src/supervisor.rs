use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::{
    io::AsyncReadExt,
    net::unix::pipe::Receiver,
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

use crate::cgroup::ExecGroup;
use crate::interactive::{
    ExecSession, IoOptions, Output as ProcessOutput, ProcessInput, ProcessIo, WorkloadIo,
    output_pipe,
};
use crate::linux;
use crate::logs::{CHUNK, Logs};
use crate::model::{Configuration, ExecResult, LogBatch, Output, Phase, Status, StreamExecRequest};

pub(crate) const MAX_EXECS: usize = 16;
const RECENT_EXECS: usize = 128;
const EXEC_OUTPUT: usize = 1024 * 1024;

/// Retains one workload's configuration, child processes, and logs across
/// host connections.
#[derive(Clone)]
pub struct Supervisor(Rc<Core>);

struct Core {
    state: RefCell<State>,
    lifecycle: Mutex<()>,
    logs: Logs,
    guest: bool,
    sandbox_ready: bool,
    children_changed: Notify,
    exec_slots: Arc<Semaphore>,
}

struct State {
    configuration: Option<Configuration>,
    workload_io: Option<WorkloadIo>,
    status: Status,
    children: HashMap<i32, Child>,
    // PID 1 must also wait for adopted descendants before flushing the workload disk.
    reaped_all: bool,
    next_exec: u64,
    exec_requests: VecDeque<Uuid>,
}

struct Child {
    exited: watch::Sender<Option<i32>>,
    workload: bool,
}

struct Process {
    pid: i32,
    exited: watch::Receiver<Option<i32>>,
    group: Option<ExecGroup>,
}

struct Capture {
    output: Rc<RefCell<CapturedOutput>>,
    task: AbortOnDropHandle<()>,
}

#[derive(Default)]
struct CapturedOutput {
    bytes: Vec<u8>,
    truncated: bool,
    timed_out: bool,
}

impl Supervisor {
    /// Exercises child ownership in tests without mounting filesystems or entering chroot.
    #[cfg(test)]
    pub(crate) fn for_test() -> Result<Self> {
        Self::create(false, false)
    }

    /// Requires guest PID 1 so the supervisor owns all workload descendants it must reap.
    pub fn new(sandbox_ready: bool) -> Result<Self> {
        ensure!(unsafe { libc::getpid() } == 1, "supervisor must own PID 1");

        Self::create(true, sandbox_ready)
    }

    /// Creates one exit collector for workload, exec, and adopted children so no competing
    /// wait call can consume another operation's exit status.
    fn create(guest: bool, sandbox_ready: bool) -> Result<Self> {
        let mut children = signal(SignalKind::child())?;

        let core = Rc::new(Core {
            state: RefCell::new(State {
                configuration: None,
                workload_io: None,
                status: Status {
                    phase: Phase::AwaitingConfiguration,
                    pid: 0,
                    exit_code: 0,
                },
                children: HashMap::new(),
                reaped_all: true,
                next_exec: 0,
                exec_requests: VecDeque::new(),
            }),
            lifecycle: Mutex::new(()),
            logs: Logs::default(),
            guest,
            sandbox_ready,
            children_changed: Notify::new(),
            exec_slots: Arc::new(Semaphore::new(MAX_EXECS)),
        });

        let weak = Rc::downgrade(&core);
        tokio::task::spawn_local(async move {
            while children.recv().await.is_some() {
                let Some(core) = weak.upgrade() else {
                    break;
                };
                core.reap();
            }
        });

        Ok(Self(core))
    }

    /// Reports whether the helper proved that this guest kernel can enforce sandbox policy.
    pub(crate) fn sandbox_ready(&self) -> bool {
        self.0.sandbox_ready
    }

    /// Applies one immutable workload configuration before start is allowed.
    /// Retrying the same configuration completes any interrupted guest setup.
    pub async fn configure(&self, mut configuration: Configuration) -> Result<()> {
        let gpu_devices = linux::assigned_devices(configuration.gpu_count)?;

        // Check the final policy against the guest limits and compare that
        // same policy on retries so device changes cannot go unnoticed.
        if let Some(policy) = &mut configuration.sandbox {
            linux::grant_gpu_access(policy, &gpu_devices);
        }

        linux::validate(&configuration)?;
        ensure!(
            configuration.sandbox.is_none() || self.sandbox_ready(),
            "guest sandbox enforcement is unavailable"
        );

        let _guard = self.0.lifecycle.lock().await;

        {
            let state = self.0.state.borrow();
            if let Some(existing) = &state.configuration {
                ensure!(
                    existing == &configuration,
                    "guest already has a different configuration"
                );
                if state.status.phase != Phase::AwaitingConfiguration {
                    if self.0.guest {
                        linux::verify(&configuration)?;
                    }

                    return Ok(());
                }
            } else {
                ensure!(
                    state.status.phase != Phase::Exited,
                    "guest has already stopped"
                );
            }
        }

        if self.0.guest {
            linux::preflight(&configuration).await?;
        }

        self.0.state.borrow_mut().configuration = Some(configuration.clone());

        if self.0.guest {
            linux::configure(&configuration, &gpu_devices).await?;
        }
        self.0.state.borrow_mut().status.phase = Phase::Configured;

        Ok(())
    }

    /// Starts at most one workload for this boot and keeps its output readable
    /// after exit. Repeated start calls report the existing workload state.
    pub async fn start(&self) -> Result<Status> {
        let _guard = self.0.lifecycle.lock().await;
        let status = self.inspect();
        if matches!(status.phase, Phase::Running | Phase::Exited) {
            return Ok(status);
        }
        ensure!(status.phase == Phase::Configured, "guest is not configured");

        let configuration = self
            .0
            .state
            .borrow()
            .configuration
            .clone()
            .context("missing guest configuration")?;
        let mut command = linux::command(&configuration.command, &configuration, self.0.guest)?;
        let stdio = IoOptions {
            stdin: configuration.open_stdin,
            stdout: true,
            stderr: true,
            terminal: configuration.tty.then(Default::default),
        };
        let io = ProcessIo::prepare(&mut command, stdio, self.0.guest)?;
        let process = self
            .0
            .spawn(command, &configuration, true, configuration.tty)?;

        {
            let mut state = self.0.state.borrow_mut();
            state.workload_io = Some(WorkloadIo::new(io.input, io.terminal));
            state.status = Status {
                phase: Phase::Running,
                pid: process.pid as u32,
                exit_code: 0,
            };
        }
        record_workload_output(io.output, self.0.logs.clone());

        Ok(self.inspect())
    }

    /// Reports the retained workload status without probing a PID that could be reused.
    pub fn inspect(&self) -> Status {
        self.0.state.borrow().status
    }

    /// Completes descendant termination and disk flushing even if the host disconnects.
    pub async fn stop(&self, grace: Duration) -> Result<Status> {
        ensure!(
            grace <= Duration::from_secs(300),
            "stop grace exceeds five minutes"
        );

        let supervisor = self.clone();
        tokio::task::spawn_local(async move {
            let _guard = supervisor.0.lifecycle.lock().await;
            let status = supervisor.inspect();

            if status.phase == Phase::Running {
                supervisor.0.state.borrow_mut().status.phase = Phase::Stopping;
                let mut exited = supervisor
                    .0
                    .state
                    .borrow()
                    .children
                    .get(&(status.pid as i32))
                    .context("running workload is missing from reaper")?
                    .exited
                    .subscribe();

                let stop_signal = supervisor
                    .0
                    .state
                    .borrow()
                    .configuration
                    .as_ref()
                    .context("running workload is missing its configuration")?
                    .stop_signal;

                supervisor.0.signal_workload(stop_signal);
                if tokio::time::timeout(grace, wait_exit(&mut exited))
                    .await
                    .is_err()
                {
                    supervisor.0.signal_workload(libc::SIGKILL);
                    wait_exit(&mut exited).await?;
                }
            } else if status.phase != Phase::Exited {
                supervisor.0.state.borrow_mut().status.phase = Phase::Exited;

                supervisor.0.logs.finish();
            }

            supervisor.0.wait_for_children().await;
            if supervisor.0.guest {
                tokio::task::spawn_blocking(linux::sync_workload).await??;
            }

            Ok(supervisor.inspect())
        })
        .await?
    }

    /// Reads retained output across host reconnects without repeating earlier chunks.
    pub async fn logs(&self, cursor: u64, follow: bool) -> Result<LogBatch> {
        self.0.logs.read(cursor, follow).await
    }

    /// Grants access to the running workload and captures its output position on this boot.
    pub(crate) fn attach(
        &self,
        stdin: bool,
        disconnected: CancellationToken,
    ) -> Result<(ProcessInput, u64, bool)> {
        let state = self.0.state.borrow();
        ensure!(
            state.status.phase == Phase::Running,
            "workload is not running"
        );

        let io = state
            .workload_io
            .as_ref()
            .context("workload has no process streams")?;
        let configuration = state
            .configuration
            .as_ref()
            .context("missing workload configuration")?;
        let input = io.attach(stdin, disconnected)?;

        Ok((input, self.0.logs.end_cursor(), configuration.tty))
    }

    /// Runs a local exec through the same child ownership and deadline as the guest RPC.
    pub async fn exec(&self, command: Vec<String>, timeout: Duration) -> Result<ExecResult> {
        self.exec_request(Uuid::new_v4(), command, timeout, CancellationToken::new())
            .await
    }

    /// Holds exec capacity until its descendants are gone, including on cancellation.
    pub(crate) async fn exec_request(
        &self,
        id: Uuid,
        command: Vec<String>,
        timeout: Duration,
        disconnected: CancellationToken,
    ) -> Result<ExecResult> {
        linux::validate_command(&command)?;
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(300),
            "exec timeout must be between 1ms and five minutes"
        );
        let cancelled = disconnected.child_token();
        let _cancel_on_drop = cancelled.clone().drop_guard();
        let deadline = Instant::now() + timeout;
        let supervisor = self.clone();
        tokio::task::spawn_local(async move {
            ensure!(
                !cancelled.is_cancelled(),
                "guest exec was cancelled before start"
            );
            ensure!(
                Instant::now() < deadline,
                "guest exec deadline elapsed before start"
            );

            let (_permit, configuration) = supervisor.0.accept_exec(id)?;
            let (process, stdout, stderr) =
                supervisor.0.spawn_captured(&command, &configuration)?;
            let stdout = Capture::start(stdout);
            let stderr = Capture::start(stderr);

            let interrupt = async {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {}
                    _ = cancelled.cancelled() => {}
                }
            };
            let (exit_code, interrupted) = supervisor.0.finish_exec(process, interrupt).await?;
            let (stdout, stderr) = futures::join!(stdout.finish(deadline), stderr.finish(deadline));

            Ok(ExecResult {
                exit_code,
                timed_out: interrupted || stdout.timed_out || stderr.timed_out,
                truncated: stdout.truncated || stderr.truncated,
                stdout: stdout.bytes,
                stderr: stderr.bytes,
            })
        })
        .await?
    }

    /// Starts a streamed command with the same policy, child reaper, and cgroup as captured exec.
    pub(crate) fn exec_stream(
        &self,
        id: Uuid,
        options: StreamExecRequest,
        disconnected: &CancellationToken,
    ) -> Result<(ExecSession, ProcessInput)> {
        linux::validate_command(&options.command)?;
        ensure!(
            !disconnected.is_cancelled(),
            "guest exec was cancelled before start"
        );

        let (permit, configuration) = self.0.accept_exec(id)?;
        let mut command = linux::command(&options.command, &configuration, self.0.guest)?;
        let stdio = IoOptions {
            stdin: options.stdin,
            stdout: options.stdout,
            stderr: options.stderr,
            terminal: options.terminal,
        };
        let io = ProcessIo::prepare(&mut command, stdio, self.0.guest)?;
        let process = self
            .0
            .spawn(command, &configuration, false, options.terminal.is_some())?;

        let cancelled = disconnected.child_token();
        let session_cancel = cancelled.clone().drop_guard();
        let (exit, exited) = watch::channel(None);
        let supervisor = self.clone();
        // Capacity stays reserved until both cleanup and the stream's descriptor ownership end.
        let permit = Rc::new(permit);
        let process_permit = permit.clone();
        let input = ProcessInput::exec(io.input, io.terminal, cancelled.clone(), permit.clone());

        tokio::task::spawn_local(async move {
            let _permit = process_permit;
            let result = supervisor
                .0
                .finish_exec(process, cancelled.cancelled())
                .await;
            let result = result
                .map(|(code, _)| code)
                .map_err(|error| format!("{error:#}"));
            let _ = exit.send(Some(result));
        });

        let session = ExecSession::new(io.output, exited, session_cancel, permit);

        Ok((session, input))
    }

    /// Reports real application counters even when exec children share its memory budget.
    pub(crate) fn usage(&self) -> Result<crate::model::Usage> {
        ensure!(
            self.0.guest && self.inspect().phase == Phase::Running,
            "guest application usage is unavailable"
        );

        crate::cgroup::application_usage()
    }
}

impl Core {
    /// Holds shared capacity and records the request ID before any command can run.
    fn accept_exec(&self, id: Uuid) -> Result<(OwnedSemaphorePermit, Configuration)> {
        ensure!(!id.is_nil(), "invalid guest exec request ID");
        let permit = self
            .exec_slots
            .clone()
            .try_acquire_owned()
            .context("too many guest exec requests")?;

        let mut state = self.state.borrow_mut();
        ensure!(
            state.status.phase == Phase::Running,
            "workload is not running"
        );
        ensure!(
            !state.exec_requests.contains(&id),
            "guest exec request already accepted"
        );

        if state.exec_requests.len() == RECENT_EXECS {
            state.exec_requests.pop_front();
        }
        state.exec_requests.push_back(id);
        let configuration = state
            .configuration
            .clone()
            .context("missing workload configuration")?;

        Ok((permit, configuration))
    }

    /// Gives captured exec separate output pipes while returning EOF on stdin.
    fn spawn_captured(
        &self,
        command: &[String],
        configuration: &Configuration,
    ) -> Result<(Process, Receiver, Receiver)> {
        let mut child = linux::command(command, configuration, self.guest)?;
        let (stdout_writer, stdout) = output_pipe()?;
        let (stderr_writer, stderr) = output_pipe()?;
        child
            .stdin(Stdio::null())
            .stdout(stdout_writer)
            .stderr(stderr_writer);

        let process = self.spawn(child, configuration, false, false)?;

        Ok((process, stdout, stderr))
    }

    /// Registers the child before another LocalSet task can collect its exit status.
    fn spawn(
        &self,
        mut child: Command,
        configuration: &Configuration,
        workload: bool,
        terminal: bool,
    ) -> Result<Process> {
        if self.guest && workload {
            crate::cgroup::prepare_main(&mut child)?;
        }

        let group = if self.guest && !workload {
            let mut state = self.state.borrow_mut();
            let id = state.next_exec;
            state.next_exec = id
                .checked_add(1)
                .context("guest exec cgroup IDs exhausted")?;

            let group = ExecGroup::create(id)?;
            group.prepare(&mut child)?;

            Some(group)
        } else {
            None
        };

        linux::prepare_child(&mut child, configuration, self.guest, terminal)?;
        let pid = child.spawn().context("spawn guest command")?.id() as i32;

        let (exited, receiver) = watch::channel(None);
        let mut state = self.state.borrow_mut();
        state.children.insert(pid, Child { exited, workload });
        state.reaped_all = false;

        Ok(Process {
            pid,
            exited: receiver,
            group,
        })
    }

    /// Reaps the exec and empties its cgroup after exit, cancellation, or a deadline.
    async fn finish_exec(
        &self,
        mut process: Process,
        interrupt: impl std::future::Future<Output = ()>,
    ) -> Result<(i32, bool)> {
        let completed = tokio::select! {
            result = wait_exit(&mut process.exited) => Some(result?),
            _ = interrupt => None,
        };
        let code = match completed {
            Some(code) => code,
            None => {
                self.kill_exec(process.pid, process.group.as_ref())?;
                wait_exit(&mut process.exited).await?
            }
        };

        if let Some(group) = &process.group {
            group.kill()?;
            group.wait_empty().await?;
        }

        Ok((code, completed.is_none()))
    }

    /// Uses cgroup ownership in the guest. Host tests only signal a process
    /// group while its tracked child still reserves the leader's PID.
    fn kill_exec(&self, pid: i32, group: Option<&ExecGroup>) -> Result<()> {
        if let Some(group) = group {
            group.kill()?;
        } else if self.state.borrow().children.contains_key(&pid) {
            signal_group(pid, libc::SIGKILL);
        }

        Ok(())
    }

    /// Collects pending exits, including descendants adopted by guest PID 1.
    fn reap(&self) {
        if !self.guest {
            let pids: Vec<_> = self.state.borrow().children.keys().copied().collect();
            for pid in pids {
                self.reap_pid(pid);
            }
            return;
        }
        self.reap_pid(-1);
    }

    /// Records child results for PID 1 or a test's selected PID without competing waits.
    fn reap_pid(&self, selected: i32) {
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(selected, &mut status, libc::WNOHANG) };
            if pid < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if pid <= 0 {
                if selected == -1 {
                    self.state.borrow_mut().reaped_all = pid < 0
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
                }
                break;
            }

            let exit_code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            };

            let child = self.state.borrow_mut().children.remove(&pid);
            if let Some(child) = child {
                if child.workload {
                    let mut state = self.state.borrow_mut();
                    state.workload_io = None;
                    state.status = Status {
                        phase: Phase::Exited,
                        pid: pid as u32,
                        exit_code,
                    };
                    drop(state);
                    self.signal_workload(libc::SIGKILL);
                }
                let _ = child.exited.send(Some(exit_code));
            }
            if selected != -1 {
                break;
            }
        }

        self.children_changed.notify_waiters();
    }

    /// Waits for all descendants to exit before shutdown flushes their filesystem writes.
    async fn wait_for_children(&self) {
        loop {
            let changed = self.children_changed.notified();
            let empty = {
                let state = self.state.borrow();
                if self.guest {
                    state.reaped_all
                } else {
                    state.children.is_empty()
                }
            };

            if empty {
                break;
            }

            changed.await;
        }
    }

    /// Signals all guest descendants, including processes that detached
    /// from their original process group. Tests only signal their own groups.
    fn signal_workload(&self, signal: i32) {
        if self.guest {
            unsafe {
                libc::kill(-1, signal);
            }
        } else {
            signal_group(self.state.borrow().status.pid as i32, signal);
            for pid in self.state.borrow().children.keys() {
                signal_group(*pid, signal);
            }
        }
    }
}

impl Drop for Core {
    /// Terminates and reaps tracked children when their supervisor is dropped.
    fn drop(&mut self) {
        for pid in self.state.get_mut().children.keys() {
            signal_group(*pid, libc::SIGKILL);
            unsafe {
                libc::waitpid(*pid, std::ptr::null_mut(), 0);
            }
        }
    }
}

/// Drains the main process even when all attachments and log readers are stalled.
fn record_workload_output(output: ProcessOutput, logs: Logs) {
    match output {
        ProcessOutput::Pipes { stdout, stderr } => {
            for (pipe, stream) in [(stdout, Output::Stdout), (stderr, Output::Stderr)] {
                let Some(mut pipe) = pipe else {
                    logs.close();
                    continue;
                };
                let logs = logs.clone();
                tokio::task::spawn_local(async move {
                    let mut bytes = vec![0; CHUNK];
                    while let Ok(count) = pipe.read(&mut bytes).await {
                        if count == 0 {
                            break;
                        }

                        logs.append(stream, &bytes[..count]);
                    }

                    logs.close();
                });
            }
        }
        ProcessOutput::Terminal(terminal) => {
            tokio::task::spawn_local(async move {
                // Terminal output is already combined by the kernel and retained as stdout.
                while let Ok(Some(bytes)) = terminal.read().await {
                    logs.append(Output::Stdout, &bytes);
                }

                logs.finish();
            });
        }
    }
}

/// Reads retained exit data so a caller cannot miss an already completed child.
async fn wait_exit(exited: &mut watch::Receiver<Option<i32>>) -> Result<i32> {
    loop {
        if let Some(code) = *exited.borrow() {
            return Ok(code);
        }

        exited
            .changed()
            .await
            .context("guest reaper stopped before child exit")?;
    }
}

/// Signals a child's process group so its shell grandchildren share the same deadline.
fn signal_group(pid: i32, signal: i32) {
    if pid > 0 {
        unsafe {
            libc::kill(-pid, signal);
        }
    }
}

impl Capture {
    /// Drains an exec pipe after its retention limit so output cannot block the command.
    fn start(mut pipe: Receiver) -> Self {
        let output = Rc::new(RefCell::new(CapturedOutput::default()));
        let captured = output.clone();

        let task = tokio::task::spawn_local(async move {
            let mut bytes = vec![0; CHUNK];

            loop {
                let count = match pipe.read(&mut bytes).await {
                    Ok(0) => break,
                    Ok(count) => count,
                    Err(_) => {
                        captured.borrow_mut().truncated = true;
                        break;
                    }
                };
                let mut output = captured.borrow_mut();
                let keep = count.min(EXEC_OUTPUT - output.bytes.len());
                output.bytes.extend_from_slice(&bytes[..keep]);
                output.truncated |= keep < count;
            }
        });

        Self {
            output,
            task: AbortOnDropHandle::new(task),
        }
    }

    /// Returns partial exec output if descendants keep its pipe open past the deadline.
    async fn finish(mut self, deadline: Instant) -> CapturedOutput {
        let result = tokio::time::timeout_at(deadline, &mut self.task).await;
        self.task.abort();

        let mut output = std::mem::take(&mut *self.output.borrow_mut());
        output.timed_out = result.is_err();
        output.truncated |= !matches!(result, Ok(Ok(())));

        output
    }
}
