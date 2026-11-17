use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use mantissa_guest::client::Client;
use mantissa_guest::model::{Configuration, Identity, Status};
use tokio::sync::{mpsc, oneshot};

use crate::runtime::types::{RuntimeError, RuntimeResult};

const MAX_PENDING_REQUESTS: usize = 64;

#[derive(Clone)]
pub(super) struct Endpoint {
    pub socket: PathBuf,
    pub identity: Identity,
    pub timeout: Duration,
}

pub(super) enum Operation {
    Disconnect,
    Inspect,
    Configure(Box<Configuration>),
    Start,
    Stop(Duration),
}

pub(super) enum Reply {
    Disconnected,
    Status(Status),
    Configured,
}

struct Request {
    endpoint: Endpoint,
    operation: Operation,
    response: oneshot::Sender<RuntimeResult<Reply>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// One local executor owns all non-Send guest clients for this backend.
/// Runtime callers share only the bounded, thread-safe request channel.
#[derive(Clone)]
pub(super) struct Guests {
    sender: mpsc::Sender<Request>,
    admission: Arc<tokio::sync::Semaphore>,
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
        })
    }

    /// Bounds queued and active requests together so slow guests cannot grow host memory without limit.
    pub(super) async fn request(
        &self,
        endpoint: Endpoint,
        operation: Operation,
    ) -> RuntimeResult<Reply> {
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
async fn run(request: Request, clients: Rc<RefCell<BTreeMap<String, ConnectionSlot>>>) {
    if request.response.is_closed() {
        return;
    }

    let key = request.endpoint.identity.launch.clone();

    if matches!(request.operation, Operation::Disconnect) {
        clients.borrow_mut().remove(&key);
        let _ = request.response.send(Ok(Reply::Disconnected));
        return;
    }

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
    let connection = slot
        .get_or_try_init(|| async {
            Client::connect(
                &request.endpoint.socket,
                &request.endpoint.identity,
                request.endpoint.timeout,
            )
            .await
            .map(Rc::new)
            .map_err(failure)
        })
        .await;
    let client = match connection {
        Ok(client) => client.clone(),
        Err(error) => {
            let _ = request.response.send(Err(error));
            return;
        }
    };

    let result = match request.operation {
        Operation::Inspect => client.inspect().await.map(Reply::Status),
        Operation::Configure(configuration) => client
            .configure(&configuration)
            .await
            .map(|()| Reply::Configured),
        Operation::Start => client.start().await.map(Reply::Status),
        Operation::Stop(grace) => client.stop(grace).await.map(Reply::Status),
        Operation::Disconnect => return,
    }
    .map_err(failure);

    if client.is_closed() {
        let mut clients = clients.borrow_mut();

        if clients
            .get(&key)
            .is_some_and(|current| Rc::ptr_eq(current, &slot))
        {
            clients.remove(&key);
        }
    }

    let _ = request.response.send(result);
}

/// Reports guest-control failures without including request bodies or sensitive configuration.
fn failure(error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::OperationFailed(format!("Firecracker guest control: {error}"))
}
