use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use mantissa_guest::client::Client;
use mantissa_guest::model::{Configuration, ExecResult, Identity, LogBatch, Status, Usage};
use tokio::sync::{mpsc, oneshot};

use crate::runtime::types::{RuntimeError, RuntimeResult};

use super::interactive::InteractiveIo;

const MAX_PENDING_REQUESTS: usize = 64;
const MAX_PENDING_IO: usize = 32;
// The guest accepts 16 connections. Dedicated exec sockets leave room for
// shared control even when all requests target one guest.
const MAX_PENDING_EXECS: usize = 8;
const MAX_INTERACTIVE_STREAMS: usize = 4;
const INSPECT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub(super) struct Endpoint {
    pub socket: PathBuf,
    pub identity: Identity,
    pub timeout: Duration,
    pub boot_generation: u64,
}

pub(super) enum Operation {
    Disconnect,
    Inspect,
    Configure(Box<Configuration>),
    Start,
    Stop(Duration),
    CheckSandbox,
    Exec {
        command: Vec<String>,
        deadline: tokio::time::Instant,
    },
    Stream(InteractiveIo),
    Logs {
        cursor: u64,
    },
    Usage,
}

pub(super) enum Reply {
    Disconnected,
    Status(Status),
    Configured,
    SandboxReady(bool),
    Exec(ExecResult),
    ExecStream(Option<i32>),
    Attached,
    Logs(LogBatch),
    Usage(Usage),
}

struct Request {
    endpoint: Endpoint,
    operation: Operation,
    response: oneshot::Sender<RuntimeResult<Reply>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _io_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// One local executor owns all non-Send guest clients for this backend.
/// Runtime callers share only the bounded, thread-safe request channel.
#[derive(Clone)]
pub(super) struct Guests {
    sender: mpsc::Sender<Request>,
    admission: Arc<tokio::sync::Semaphore>,
    io_admission: Arc<tokio::sync::Semaphore>,
    exec_admission: Arc<tokio::sync::Semaphore>,
    stream_admission: Arc<tokio::sync::Semaphore>,
}

impl Guests {
    /// Starts one executor for the node instead of creating an OS thread for each VM.
    pub(super) async fn new() -> RuntimeResult<Self> {
        let (sender, mut receiver) = mpsc::channel::<Request>(MAX_PENDING_REQUESTS);
        let (ready, readiness) = oneshot::channel();

        std::thread::Builder::new()
            .name("firecracker-guests".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(failure(error)));
                        return;
                    }
                };
                let _ = ready.send(Ok(()));

                runtime.block_on(tokio::task::LocalSet::new().run_until(async move {
                    let clients = Rc::new(RefCell::new(BTreeMap::new()));
                    let mut pending = FuturesUnordered::new();

                    loop {
                        tokio::select! {
                            request = receiver.recv(), if pending.len() < MAX_PENDING_REQUESTS => {
                                let Some(request) = request else {
                                    break;
                                };
                                pending.push(run(request, clients.clone()));
                            }
                            _ = pending.next(), if !pending.is_empty() => {}
                        }
                    }
                }));
            })
            .map_err(failure)?;

        readiness.await.map_err(failure)??;

        Ok(Self {
            sender,
            admission: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_REQUESTS)),
            io_admission: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_IO)),
            exec_admission: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_EXECS)),
            stream_admission: Arc::new(tokio::sync::Semaphore::new(MAX_INTERACTIVE_STREAMS)),
        })
    }

    /// Bounds queued and active requests together so slow guests cannot grow host memory without limit.
    pub(super) async fn request(
        &self,
        endpoint: Endpoint,
        operation: Operation,
    ) -> RuntimeResult<Reply> {
        let admission = match operation {
            Operation::Exec { .. } => Some(&self.exec_admission),
            // Open terminal sessions must leave capacity for probes and pre-stop commands.
            Operation::Stream(_) => Some(&self.stream_admission),
            Operation::Logs { .. } | Operation::Usage => Some(&self.io_admission),
            _ => None,
        };
        let io_permit = admission
            .map(|admission| admission.clone().try_acquire_owned())
            .transpose()
            .map_err(|_| failure("guest I/O queue is full"))?;
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| failure("guest control queue is full"))?;
        let (response, receiver) = oneshot::channel();
        self.sender
            .send(Request {
                endpoint,
                operation,
                response,
                _permit: permit,
                _io_permit: io_permit,
            })
            .await
            .map_err(failure)?;

        receiver.await.map_err(failure)?
    }
}

/// Reuses a live Cap'n Proto connection while letting its driver decide when it is closed.
/// A rejected request never causes unrelated pending work to lose its connection.
type ConnectionSlot = Rc<tokio::sync::OnceCell<Rc<Client>>>;

/// Connects once per boot and retains request admission until the actual RPC finishes.
async fn run(mut request: Request, clients: Rc<RefCell<BTreeMap<String, ConnectionSlot>>>) {
    if request.response.is_closed() {
        return;
    }

    match request.operation {
        Operation::Exec { command, deadline } => {
            let result = tokio::select! {
                result = run_exec(&request.endpoint, &command, deadline) => result,
                _ = request.response.closed() => return,
            };
            let _ = request.response.send(result);
            return;
        }
        Operation::Stream(io) => {
            let result = tokio::select! {
                biased;
                _ = request.response.closed() => return,
                result = io.run(&request.endpoint) => result,
            };
            let _ = request.response.send(result);
            return;
        }
        operation => request.operation = operation,
    }

    let key = request.endpoint.identity.launch.clone();

    if matches!(request.operation, Operation::Disconnect) {
        clients.borrow_mut().remove(&key);
        let _ = request.response.send(Ok(Reply::Disconnected));
        return;
    }

    let health_check = matches!(request.operation, Operation::Inspect);
    // Only a failed connection or guest RPC counts against the guest health budget.
    let report_failure = |error: RuntimeError| {
        if health_check {
            RuntimeError::GuestControlUnavailable(error.to_string())
        } else {
            error
        }
    };
    let slot = {
        let mut clients = clients.borrow_mut();

        if clients
            .get(&key)
            .and_then(|slot| slot.get())
            .is_some_and(|client| client.is_closed())
        {
            clients.remove(&key);
        }

        clients.entry(key.clone()).or_default().clone()
    };
    let connect = slot.get_or_try_init(|| async {
        Client::connect(
            &request.endpoint.socket,
            &request.endpoint.identity,
            request.endpoint.timeout,
        )
        .await
        .map(Rc::new)
        .map_err(failure)
    });
    let connection = tokio::select! {
        connection = connect => Some(connection),
        _ = request.response.closed() => None,
    };
    let client = match connection {
        Some(Ok(client)) => client.clone(),
        abandoned => {
            // A reader can race with VM removal. Do not retain an empty slot
            // once every caller attempting to connect has finished.
            if Rc::strong_count(&slot) == 2 && slot.get().is_none() {
                remove_slot(&mut clients.borrow_mut(), &key, &slot);
            }
            if let Some(Err(error)) = abandoned {
                let _ = request.response.send(Err(report_failure(error)));
            }
            return;
        }
    };

    let result = tokio::select! {
        result = call(&client, request.operation) => result,
        _ = request.response.closed() => return,
    };

    // A health timeout permits the next inspect to reconnect even if the
    // socket stayed open. In-flight requests retain their client.
    if client.is_closed() || health_check && matches!(result, Err(RuntimeError::Timeout)) {
        remove_slot(&mut clients.borrow_mut(), &key, &slot);
    }

    let _ = request.response.send(result.map_err(report_failure));
}

/// Retires only the observed slot because another request may already have reconnected.
fn remove_slot(clients: &mut BTreeMap<String, ConnectionSlot>, key: &str, slot: &ConnectionSlot) {
    if clients
        .get(key)
        .is_some_and(|current| Rc::ptr_eq(current, slot))
    {
        clients.remove(key);
    }
}

/// Gives each exec a cancellable connection so dropping it kills only that command.
async fn run_exec(
    endpoint: &Endpoint,
    command: &[String],
    deadline: tokio::time::Instant,
) -> RuntimeResult<Reply> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let client = Client::connect(
        &endpoint.socket,
        &endpoint.identity,
        endpoint.timeout.min(remaining),
    )
    .await
    .map_err(|error| {
        if error.is::<tokio::time::error::Elapsed>() {
            RuntimeError::Timeout
        } else {
            failure(error)
        }
    })?;

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining < Duration::from_millis(1) {
        return Err(RuntimeError::Timeout);
    }

    // Give the guest a bounded interval to confirm descendant cleanup after the deadline.
    let result = tokio::time::timeout_at(
        deadline + Duration::from_secs(1),
        client.exec(command, remaining),
    )
    .await;
    match result {
        Ok(Ok(result)) => Ok(Reply::Exec(result)),
        Ok(Err(error)) if !client.is_closed() => Err(failure(format_args!(
            "exec result could not be confirmed: {error}"
        ))),
        _ => Err(failure(
            "exec result is unavailable and the command may have run",
        )),
    }
}

/// Runs one RPC without tying retries for inspect and logs to exec side effects.
async fn call(client: &Client, operation: Operation) -> RuntimeResult<Reply> {
    match operation {
        Operation::Inspect => tokio::time::timeout(INSPECT_TIMEOUT, client.inspect())
            .await
            .map_err(|_| RuntimeError::Timeout)?
            .map(Reply::Status),
        Operation::Configure(configuration) => client
            .configure(&configuration)
            .await
            .map(|()| Reply::Configured),
        Operation::Start => client.start().await.map(Reply::Status),
        Operation::Stop(grace) => client.stop(grace).await.map(Reply::Status),
        Operation::CheckSandbox => Ok(Reply::SandboxReady(client.sandbox_ready())),
        Operation::Logs { cursor } => {
            tokio::time::timeout(Duration::from_secs(2), client.logs(cursor, false))
                .await
                .map_err(|_| RuntimeError::Timeout)?
                .map(Reply::Logs)
        }
        Operation::Usage => client.usage().await.map(Reply::Usage),
        Operation::Disconnect | Operation::Exec { .. } | Operation::Stream(_) => {
            return Err(failure("invalid shared guest RPC operation"));
        }
    }
    .map_err(failure)
}

/// Reports guest-control failures without including request bodies or sensitive configuration.
fn failure(error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::OperationFailed(format!("Firecracker guest control: {error}"))
}
