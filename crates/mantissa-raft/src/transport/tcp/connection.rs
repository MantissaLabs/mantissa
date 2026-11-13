//! Owns one Cap'n Proto connection, its shutdown signal, and request deadlines.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use capnp::capability::Promise;
use capnp::message::ReaderOptions;
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side, twoparty};
use futures::future::{LocalBoxFuture, Shared};
use futures::{AsyncRead, AsyncWrite, FutureExt};
use mantissa_protocol::raft::{raft, raft_transport};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

use crate::transport::TransportError;
use crate::transport::metrics::MetricState;

#[cfg(test)]
mod tests;

/// Keeps capabilities tied to the exact driver that owns their socket and writes.
pub(super) struct RpcConnection {
    state: Rc<ConnectionState>,
    _driver: AbortOnDropHandle<()>,
}

#[derive(Clone)]
pub(super) struct RpcClients {
    pub(super) raft: raft::Client,
    pub(super) transport: raft_transport::Client,
}

impl RpcConnection {
    /// Starts the authenticated RPC driver and resolves Raft before caching its capabilities.
    pub(super) async fn open<R, W>(
        reader: R,
        writer: W,
        options: ReaderOptions,
        timeout: Duration,
        permit: OwnedSemaphorePermit,
        metrics: Arc<MetricState>,
    ) -> Result<Rc<Self>, TransportError>
    where
        R: AsyncRead + Unpin + 'static,
        W: AsyncWrite + Unpin + 'static,
    {
        let state = ConnectionState::new();
        let network = observed_network(reader, writer, Side::Client, options, Rc::clone(&state));
        let mut rpc = RpcSystem::new(network, None);
        let transport: raft_transport::Client = rpc.bootstrap(Side::Server);
        let lifetime = DriverLifetime {
            state: Rc::clone(&state),
            _permit: permit,
            _metrics: ConnectionMetricGuard::new(metrics),
        };
        let driver = AbortOnDropHandle::new(tokio::task::spawn_local(async move {
            let _ = drive(rpc, Rc::clone(&lifetime.state)).await;
            drop(lifetime);
        }));

        let response = run_request(
            &state,
            Instant::now() + timeout,
            timeout,
            "Raft service request",
            async {
                transport
                    .get_raft_request()
                    .send()
                    .promise
                    .await
                    .map_err(TransportError::Rpc)
            },
        )
        .await?;
        let raft = response.get()?.get_service()?;
        state.clients.replace(Some(RpcClients { raft, transport }));

        Ok(Rc::new(Self {
            state,
            _driver: driver,
        }))
    }

    /// Prevents cache reuse once shutdown starts, even if the RPC driver has not exited.
    pub(super) fn is_closed(&self) -> bool {
        self.state.disconnect.borrow().is_none()
    }

    /// Clones capabilities for a started RPC without retaining them in a closed cache.
    pub(super) fn clients(&self) -> Result<RpcClients, TransportError> {
        self.state
            .clients
            .borrow()
            .clone()
            .ok_or_else(|| TransportError::Rpc(driver_stopped()))
    }

    /// Retains a started request until completion, disconnection, or its original deadline.
    /// Caller cancellation cannot remove the deadline or release capacity for queued writes.
    pub(super) async fn run<T>(
        &self,
        deadline: Instant,
        timeout: Duration,
        operation: &'static str,
        request: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        run_request(&self.state, deadline, timeout, operation, request).await
    }
}

/// Ends inbound RPC work when Cap'n Proto disconnects instead of waiting for blocked writes.
pub(super) async fn serve<R, W>(
    reader: R,
    writer: W,
    options: ReaderOptions,
    bootstrap: capnp::capability::Client,
) -> Result<(), capnp::Error>
where
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
{
    let state = ConnectionState::new();
    let network = observed_network(reader, writer, Side::Server, options, Rc::clone(&state));
    match drive(RpcSystem::new(network, Some(bootstrap)), state).await {
        Err(error) if error.kind == capnp::ErrorKind::Disconnected => Ok(()),
        result => result,
    }
}

/// Applies one deadline to the exact connection used by this request.
async fn run_request<T>(
    state: &ConnectionState,
    deadline: Instant,
    timeout: Duration,
    operation: &'static str,
    request: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    tokio::select! {
        biased;
        error = state.disconnected.clone() => Err(TransportError::Rpc(error)),
        result = tokio::time::timeout_at(deadline, request) => {
            result.unwrap_or_else(|_| {
                state.close(capnp::Error::disconnected(format!("{operation} deadline expired")));
                Err(TransportError::OperationTimeout { operation, timeout })
            })
        }
    }
}

struct ConnectionState {
    clients: RefCell<Option<RpcClients>>,
    disconnect: RefCell<Option<oneshot::Sender<capnp::Error>>>,
    disconnected: Shared<LocalBoxFuture<'static, capnp::Error>>,
}

impl ConnectionState {
    /// Shares Cap'n Proto's first disconnect reason with the driver and all pending requests.
    fn new() -> Rc<Self> {
        let (disconnect, disconnected) = oneshot::channel();
        Rc::new(Self {
            clients: RefCell::new(None),
            disconnect: RefCell::new(Some(disconnect)),
            disconnected: disconnected
                .map(|result| result.unwrap_or_else(|_| driver_stopped()))
                .boxed_local()
                .shared(),
        })
    }

    /// Publishes disconnection once so an old request cannot affect a replacement connection.
    fn close(&self, error: capnp::Error) {
        let disconnect = self.disconnect.borrow_mut().take();
        if let Some(disconnect) = disconnect {
            // Cached capabilities can retain Cap'n Proto's input stream after shutdown.
            // Release them before waking callers so closed cache entries cannot keep sockets.
            let clients = self.clients.borrow_mut().take();
            drop(clients);

            let _ = disconnect.send(error);
        }
    }
}

/// Stops RPC work when shutdown begins so blocked writes cannot delay cleanup.
async fn drive(rpc: RpcSystem<Side>, state: Rc<ConnectionState>) -> Result<(), capnp::Error> {
    let result = tokio::select! {
        biased;
        error = state.disconnected.clone() => Err(error),
        result = rpc => result,
    };
    state.close(
        result
            .as_ref()
            .err()
            .cloned()
            .unwrap_or_else(driver_stopped),
    );
    result
}

struct DriverLifetime {
    state: Rc<ConnectionState>,
    _permit: OwnedSemaphorePermit,
    _metrics: ConnectionMetricGuard,
}

impl Drop for DriverLifetime {
    /// Wakes pending requests and releases socket capacity even if driver setup is cancelled.
    fn drop(&mut self) {
        self.state.close(driver_stopped());
    }
}

/// Supplies a disconnect reason when a driver exits without Cap'n Proto initiating shutdown.
fn driver_stopped() -> capnp::Error {
    capnp::Error::disconnected("peer RPC driver stopped".to_string())
}

pub(super) struct ConnectionMetricGuard {
    metrics: Arc<MetricState>,
}

impl ConnectionMetricGuard {
    /// Counts the live socket while its driver owns connection capacity.
    pub(super) fn new(metrics: Arc<MetricState>) -> Self {
        metrics.connection_started();
        Self { metrics }
    }
}

impl Drop for ConnectionMetricGuard {
    /// Removes the live socket count together with the driver's connection permit.
    fn drop(&mut self) {
        self.metrics.connection_stopped();
    }
}

struct ObservedNetwork {
    inner: Box<dyn capnp_rpc::VatNetwork<Side>>,
    state: Rc<ConnectionState>,
}

/// Adds shutdown observation without changing Cap'n Proto message or connection handling.
fn observed_network<R, W>(
    reader: R,
    writer: W,
    side: Side,
    options: ReaderOptions,
    state: Rc<ConnectionState>,
) -> Box<dyn capnp_rpc::VatNetwork<Side>>
where
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
{
    Box::new(ObservedNetwork {
        inner: Box::new(twoparty::VatNetwork::new(reader, writer, side, options)),
        state,
    })
}

impl capnp_rpc::VatNetwork<Side> for ObservedNetwork {
    /// Observes the outgoing connection selected by Cap'n Proto's bootstrap lookup.
    fn connect(&mut self, side: Side) -> Option<Box<dyn capnp_rpc::Connection<Side>>> {
        self.inner.connect(side).map(|inner| {
            Box::new(ObservedConnection {
                inner,
                state: Rc::clone(&self.state),
            }) as Box<dyn capnp_rpc::Connection<Side>>
        })
    }

    /// Observes accepted connections through the same shutdown signal as outgoing connections.
    fn accept(&mut self) -> Promise<Box<dyn capnp_rpc::Connection<Side>>, capnp::Error> {
        let accept = self.inner.accept();
        let state = Rc::clone(&self.state);
        Promise::from_future(async move {
            Ok(Box::new(ObservedConnection {
                inner: accept.await?,
                state,
            }) as Box<dyn capnp_rpc::Connection<Side>>)
        })
    }

    /// Leaves wire I/O and protocol failure detection to Cap'n Proto's network driver.
    fn drive_until_shutdown(&mut self) -> Promise<(), capnp::Error> {
        self.inner.drive_until_shutdown()
    }
}

struct ObservedConnection {
    inner: Box<dyn capnp_rpc::Connection<Side>>,
    state: Rc<ConnectionState>,
}

impl capnp_rpc::Connection<Side> for ObservedConnection {
    /// Preserves the peer identity already established by the authenticated network.
    fn get_peer_vat_id(&self) -> Side {
        self.inner.get_peer_vat_id()
    }

    /// Keeps message allocation and serialization inside Cap'n Proto.
    fn new_outgoing_message(&mut self, size: u32) -> Box<dyn capnp_rpc::OutgoingMessage> {
        self.inner.new_outgoing_message(size)
    }

    /// Lets Cap'n Proto interpret incoming messages and decide when the connection fails.
    fn receive_incoming_message(
        &mut self,
    ) -> Promise<Option<Box<dyn capnp_rpc::IncomingMessage>>, capnp::Error> {
        self.inner.receive_incoming_message()
    }

    /// Preserves Cap'n Proto's flow control for streaming calls.
    fn new_stream(
        &mut self,
    ) -> (
        Box<dyn capnp_rpc::FlowController>,
        Promise<(), capnp::Error>,
    ) {
        self.inner.new_stream()
    }

    /// Signals disconnection before Cap'n Proto waits for its outgoing queue to drain.
    fn shutdown(&mut self, result: Result<(), capnp::Error>) -> Promise<(), capnp::Error> {
        self.state.close(
            result
                .as_ref()
                .err()
                .cloned()
                .unwrap_or_else(driver_stopped),
        );
        self.inner.shutdown(result)
    }
}
