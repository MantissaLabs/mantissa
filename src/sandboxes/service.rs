//! Route commands to the worker that owns the workspace. Peers can ask only
//! about their target's local assignments, so stale views cannot cause a loop.

use super::SandboxManager;
use super::standalone::{Submission, failure};
use crate::runtime::types::RuntimeExecOptions;
use crate::store::local::sandboxes::{self as receipts, Claim};
use crate::topology::Topology;
use crate::workload::manager::WorkloadManager;
use crate::workload::model::{WorkloadPhase, WorkloadSpec};
use capnp::Error;
use mantissa_client::sandboxes::{self as client, Code, ExecInput, SandboxError};
use mantissa_protocol::sandboxes_capnp::{self as wire, State, sandbox_result, sandboxes};
use mantissa_protocol::task::{task_exec_session, task_log_sink};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

type Admission = Result<(), SandboxError>;
const WORKER_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct SandboxesRpc {
    manager: SandboxManager,
    topology: Topology,
    peer: bool,
    pending: RefCell<HashMap<Uuid, watch::Receiver<Option<Admission>>>>,
}

enum Action {
    Create(Uuid),
    Inspect,
    Terminate,
}

enum Route {
    Local(Box<WorkloadSpec>),
    Worker(sandboxes::Client),
}

impl SandboxesRpc {
    /// Share the workload manager while limiting peer calls to worker operations.
    pub(crate) fn new(workloads: WorkloadManager, topology: Topology, peer: bool) -> Self {
        Self {
            manager: SandboxManager::new(workloads),
            topology,
            peer,
            pending: RefCell::default(),
        }
    }

    /// Keep a submission alive across client disconnects. Identical concurrent
    /// calls wait on the first attempt instead of reserving capacity twice.
    async fn submit(self: &Rc<Self>, submission: Submission) -> Result<(Uuid, bool), SandboxError> {
        let request_id = submission.request_id;
        let (id, replayed, receiver) = match submission.claim(&self.manager)? {
            Claim::Conflict => {
                return Err(failure(
                    Code::RequestConflict,
                    "request_id already used with different parameters",
                ));
            }
            Claim::Retry(id) => (id, true, self.pending.borrow().get(&id).cloned()),
            Claim::New { id, expires_at } => {
                let (sender, receiver) = watch::channel(None);
                self.pending.borrow_mut().insert(id, receiver.clone());

                let service = self.clone();
                tokio::task::spawn_local(async move {
                    let mut outcome = service.manager.admit(submission, id, expires_at).await;
                    if outcome.is_err()
                        && let Err(error) =
                            receipts::reject(service.manager.workloads.database(), request_id, id)
                    {
                        outcome = Err(failure(Code::AdmissionUnknown, error));
                    }

                    service.pending.borrow_mut().remove(&id);
                    let _ = sender.send(Some(outcome));
                });

                (id, false, Some(receiver))
            }
        };

        if let Some(mut receiver) = receiver {
            receiver
                .changed()
                .await
                .map_err(|_| failure(Code::AdmissionUnknown, request_id))?;
            receiver
                .borrow()
                .clone()
                .ok_or_else(|| failure(Code::AdmissionUnknown, request_id))??;
        }

        Ok((id, replayed))
    }

    /// Require a standalone owner and the original worker before exposing any
    /// workload operation. A missing replica alone never proves removal.
    async fn route(&self, id: Uuid) -> Result<Route, SandboxError> {
        let manager = &self.manager;
        let saved = receipts::assignment(manager.workloads.database(), id).map_err(internal)?;
        let observed = manager.inspect(id).await.map_err(internal)?;
        let missing = || failure(Code::NotFound, format!("sandbox {id} not found"));

        let worker = if let Some(spec) = observed.as_ref() {
            let expiry = spec.sandbox_expiry().ok_or_else(missing)?;
            if saved.is_some_and(|identity| identity != (spec.node_id, spec.task_epoch, expiry))
                || spec.launch_attempt > 1
            {
                return Err(failure(Code::NotReady, "sandbox assignment changed"));
            }

            spec.node_id
        } else {
            let (worker, _, _) = saved.ok_or_else(missing)?;
            if manager.removed(id).await.map_err(internal)? {
                return Err(failure(Code::Gone, format!("sandbox {id} was removed")));
            }

            worker
        };

        if worker == manager.workloads.local_node_id() {
            return observed
                .map(|spec| Route::Local(Box::new(spec)))
                .ok_or_else(missing);
        }
        if self.peer {
            return Err(unavailable("worker does not own this sandbox"));
        }

        let session = manager
            .workloads
            .remote_session(worker)
            .await
            .map_err(unavailable)?;
        Ok(Route::Worker(
            session
                .get_sandboxes_request()
                .send()
                .pipeline
                .get_sandboxes(),
        ))
    }

    /// Report worker state or record a stop before returning the updated state.
    async fn status(
        &self,
        id: Uuid,
        stop: bool,
        result: sandbox_result::Builder<'_>,
    ) -> Result<(), SandboxError> {
        match self.route(id).await? {
            Route::Local(mut spec) => {
                if stop {
                    *spec = self
                        .manager
                        .workloads
                        .stop_owned_launch(
                            id,
                            spec.owner.as_ref(),
                            spec.task_epoch,
                            spec.launch_attempt,
                        )
                        .await
                        .map_err(internal)?;
                } else if let Some(reason) =
                    self.manager.workloads.local_startup_reason(&spec).await
                {
                    spec.phase_reason = Some(reason);
                }

                write_sandbox(result.init_sandbox(), &spec);
            }
            Route::Worker(worker) => {
                if stop {
                    let mut request = worker.terminate_request();
                    request.get().set_id(id.as_bytes());

                    let reply = request.send().promise.await.map_err(unavailable)?;
                    let response = reply.get().map_err(unavailable)?;
                    forward_status(result, response.get_result().map_err(unavailable)?)?;
                } else {
                    let mut request = worker.inspect_request();
                    request.get().set_id(id.as_bytes());

                    let reply = request.send().promise.await.map_err(unavailable)?;
                    let response = reply.get().map_err(unavailable)?;
                    forward_status(result, response.get_result().map_err(unavailable)?)?;
                }
            }
        }

        Ok(())
    }

    /// Bound routing independently of the sandbox lifetime. Only confirmed
    /// removal makes a repeated stop successful without a workload.
    async fn respond(&self, id: Uuid, action: Action, mut result: sandbox_result::Builder<'_>) {
        let stop = matches!(action, Action::Terminate);
        let status = self.status(id, stop, result.reborrow());
        let response = tokio::time::timeout(WORKER_TIMEOUT, status)
            .await
            .unwrap_or_else(|_| Err(unavailable("worker response timed out")));

        let Err(mut error) = response else {
            return;
        };
        if stop && error.code == Code::Gone {
            result.set_removed(());
            return;
        }

        // Assignment delivery can lag the submitting daemon's durable write.
        // Preserve the request key until the worker confirms its own record.
        if let Action::Create(request_id) = action
            && matches!(error.code, Code::WorkerUnavailable | Code::NotFound)
        {
            error = failure(
                Code::AdmissionUnknown,
                format!("retry request {request_id} on this daemon to confirm assignment"),
            );
        }

        write_failure(result.init_failure(), error);
    }

    /// Admit one command on the owning worker. Streaming happens after admission
    /// so a blocked reader cannot keep the sandbox alive past its deadline.
    async fn open(
        &self,
        id: Uuid,
        command: Vec<String>,
        input: ExecInput,
        sink: task_log_sink::Client,
    ) -> Result<task_exec_session::Client, SandboxError> {
        if command.first().is_none_or(String::is_empty)
            || command.iter().any(|arg| arg.contains('\0'))
        {
            return Err(failure(
                Code::InvalidRequest,
                "expected a command without NUL bytes",
            ));
        }

        if command[0] == mantissa_sandbox_policy::MANTISSA_SANDBOX_HELPER_PATH {
            return Err(failure(
                Code::InvalidRequest,
                "the sandbox helper is reserved for startup",
            ));
        }

        let terminal = match input {
            ExecInput::Terminal { width, height } => {
                if width == 0 || height == 0 {
                    return Err(failure(
                        Code::InvalidRequest,
                        "terminal dimensions must be positive",
                    ));
                }

                Some((width, height))
            }
            _ => None,
        };

        match self.route(id).await? {
            Route::Local(spec) => {
                if state(&spec) != State::Ready {
                    return Err(failure(Code::NotReady, "sandbox is not ready"));
                }

                let options = RuntimeExecOptions {
                    command,
                    stdin: input != ExecInput::Closed,
                    tty: terminal.is_some(),
                    interrupt_on_disconnect: terminal.is_some(),
                    tty_width: terminal.map(|(width, _)| width),
                    tty_height: terminal.map(|(_, height)| height),
                    ..Default::default()
                };
                crate::task::service::open_exec(&self.manager.workloads, id, options, sink)
                    .await
                    .map_err(|error| failure(Code::NotReady, error))
            }
            Route::Worker(worker) => client::exec(&worker, id, &command, input, sink)
                .await
                .map_err(|error| error.downcast::<SandboxError>().unwrap_or_else(unavailable)),
        }
    }
}

impl sandboxes::Server for SandboxesRpc {
    /// Accept a local submission only after the selected worker can confirm it.
    async fn create(
        self: Rc<Self>,
        params: sandboxes::CreateParams,
        mut results: sandboxes::CreateResults,
    ) -> Result<(), Error> {
        if self.peer {
            return Err(Error::failed(
                "sandbox create requires local admin access".into(),
            ));
        }
        self.topology
            .ensure_no_active_cluster_operation("create sandboxes")?;

        let mut result = results.get().init_result();
        let submission = match Submission::read(params.get()?.get_request()?) {
            Ok(submission) => submission,
            Err(error) => {
                write_failure(result.init_failure(), failure(Code::InvalidRequest, error));
                return Ok(());
            }
        };

        let request_id = submission.request_id;
        match self.submit(submission).await {
            Ok((id, replayed)) => {
                self.respond(id, Action::Create(request_id), result.reborrow())
                    .await;
                result.set_replayed(replayed);
            }
            Err(error) => write_failure(result.init_failure(), error),
        }

        Ok(())
    }

    /// Return a bounded page of the local view without issuing per-worker RPCs.
    async fn list(
        self: Rc<Self>,
        params: sandboxes::ListParams,
        mut results: sandboxes::ListResults,
    ) -> Result<(), Error> {
        if self.peer {
            return Err(Error::failed(
                "sandbox list requires local admin access".into(),
            ));
        }

        let input = params.get()?;
        let cursor = input.get_after()?;
        let after = (!cursor.is_empty()).then(|| read_id(cursor)).transpose()?;
        let limit = usize::from(input.get_limit().clamp(1, 500));
        let mut specs = self
            .manager
            .workloads
            .sandbox_page(after, limit + 1)
            .await
            .map_err(|error| Error::failed(error.to_string()))?;

        if specs.len() > limit {
            specs.truncate(limit);
            results.get().set_next(specs[limit - 1].id.as_bytes());
        }

        let mut items = results.get().init_items(specs.len() as u32);
        for (index, spec) in specs.iter().enumerate() {
            write_sandbox(items.reborrow().get(index as u32), spec);
        }
        Ok(())
    }

    /// Consult the worker even when a local replica already reports readiness.
    async fn inspect(
        self: Rc<Self>,
        params: sandboxes::InspectParams,
        mut results: sandboxes::InspectResults,
    ) -> Result<(), Error> {
        let id = read_id(params.get()?.get_id()?)?;
        self.respond(id, Action::Inspect, results.get().init_result())
            .await;
        Ok(())
    }

    /// Stop the sandbox and all processes that share its private workspace.
    async fn terminate(
        self: Rc<Self>,
        params: sandboxes::TerminateParams,
        mut results: sandboxes::TerminateResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("terminate sandboxes")?;

        let id = read_id(params.get()?.get_id()?)?;
        self.respond(id, Action::Terminate, results.get().init_result())
            .await;
        Ok(())
    }

    /// Return the task stream capability without retrying an ambiguous dispatch.
    async fn exec(
        self: Rc<Self>,
        params: sandboxes::ExecParams,
        mut results: sandboxes::ExecResults,
    ) -> Result<(), Error> {
        let input = params.get()?;
        let id = read_id(input.get_id()?)?;
        let command = input
            .get_command()?
            .iter()
            .map(|arg| Ok(arg?.to_str()?.to_owned()))
            .collect::<Result<Vec<_>, Error>>()?;

        let mode = if input.has_terminal() {
            if !input.get_stdin() {
                write_failure(
                    results.get().init_failure(),
                    failure(Code::InvalidRequest, "terminal requires stdin"),
                );
                return Ok(());
            }

            let size = input.get_terminal()?;
            ExecInput::Terminal {
                width: size.get_width(),
                height: size.get_height(),
            }
        } else if input.get_stdin() {
            ExecInput::Stdin
        } else {
            ExecInput::Closed
        };

        let open = self.open(id, command, mode, input.get_sink()?);
        match tokio::time::timeout(WORKER_TIMEOUT, open).await {
            Ok(Ok(session)) => results.get().set_session(session),
            Ok(Err(error)) => write_failure(results.get().init_failure(), error),
            Err(_) => write_failure(
                results.get().init_failure(),
                unavailable("sandbox command outcome unknown"),
            ),
        }

        Ok(())
    }
}

/// Relay successful worker replies directly. Keep failures typed so a
/// missing assignment during create can be distinguished from an unknown ID.
fn forward_status(
    mut out: sandbox_result::Builder<'_>,
    reply: sandbox_result::Reader<'_>,
) -> Result<(), SandboxError> {
    match reply.which().map_err(unavailable)? {
        sandbox_result::Sandbox(spec) => out
            .set_sandbox(spec.map_err(unavailable)?)
            .map_err(internal)?,
        sandbox_result::Failure(error) => {
            return Err(SandboxError::read(error.map_err(unavailable)?).map_err(unavailable)?);
        }
        sandbox_result::Removed(()) => out.set_removed(()),
    }
    Ok(())
}

/// Sandbox operations always address a complete UUID.
fn read_id(bytes: &[u8]) -> Result<Uuid, Error> {
    Uuid::from_slice(bytes).map_err(|error| Error::failed(error.to_string()))
}

/// Expose only the states that affect a client's ability to run commands.
fn state(spec: &WorkloadSpec) -> State {
    if spec.sandbox_expired() {
        return State::Stopping;
    }

    match spec.state {
        WorkloadPhase::Pending | WorkloadPhase::Pulling | WorkloadPhase::Creating => {
            State::Starting
        }
        WorkloadPhase::Running => State::Ready,
        WorkloadPhase::Stopping | WorkloadPhase::Stopped => State::Stopping,
        _ => State::Failed,
    }
}

/// Project the workload without sending private execution details to clients.
fn write_sandbox(mut out: wire::sandbox::Builder<'_>, spec: &WorkloadSpec) {
    out.set_id(spec.id.as_bytes());
    out.set_node_id(spec.node_id.as_bytes());
    out.set_image(&spec.image);
    out.set_execution_platform(spec.execution_platform.as_str());
    out.set_expires_at(spec.sandbox_expiry().unwrap_or_default());
    out.set_state(state(spec));
    out.set_reason(spec.phase_reason.as_deref().unwrap_or_default());

    if !spec.gpu_device_ids.is_empty() {
        let mut devices = out
            .reborrow()
            .init_gpu_device_ids(spec.gpu_device_ids.len() as u32);
        for (index, id) in spec.gpu_device_ids.iter().enumerate() {
            devices.set(index as u32, id);
        }
    }

    let mut resources = out.init_resources();
    resources.set_cpu_millis(spec.cpu_millis);
    resources.set_memory_mb(spec.memory_bytes / (1024 * 1024));
    spec.gpu.write(|| resources.reborrow().init_gpu());
}

/// Keep storage failures separate from unavailable worker sessions.
fn internal(error: impl ToString) -> SandboxError {
    failure(Code::Internal, error)
}

/// A failed worker request cannot establish that a sandbox has disappeared.
fn unavailable(error: impl ToString) -> SandboxError {
    failure(Code::WorkerUnavailable, error)
}

/// Preserve typed failures so clients can decide whether a retry is safe.
fn write_failure(mut out: wire::failure::Builder<'_>, error: SandboxError) {
    out.set_code(error.code);
    out.set_message(&error.message);
}
