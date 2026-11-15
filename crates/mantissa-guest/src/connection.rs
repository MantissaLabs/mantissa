use std::cell::RefCell;
use std::rc::Rc;

use capnp::capability::Promise;
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp::Side, twoparty};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

type Shutdown = Rc<RefCell<Option<oneshot::Sender<capnp::Result<()>>>>>;

#[cfg(test)]
mod tests;

/// Owns the RPC driver until Cap'n Proto ends the connection, including when
/// its outgoing queue cannot finish writing the disconnect message.
pub(crate) struct Connection {
    pub(crate) rpc: RpcSystem<Side>,
    closed: oneshot::Receiver<capnp::Result<()>>,
}

impl Connection {
    /// Observes Cap'n Proto shutdown without interpreting individual request errors.
    pub(crate) fn new<T>(
        stream: T,
        side: Side,
        bootstrap: Option<capnp::capability::Client>,
    ) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let mut options = capnp::message::ReaderOptions::new();
        options.traversal_limit_in_words(Some(1024 * 1024));
        options.nesting_limit(32);

        let (shutdown, closed) = oneshot::channel();
        let network = Network {
            inner: Box::new(twoparty::VatNetwork::new(
                reader.compat(),
                writer.compat_write(),
                side,
                options,
            )),
            shutdown: Rc::new(RefCell::new(Some(shutdown))),
        };

        Self {
            rpc: RpcSystem::new(Box::new(network), bootstrap),
            closed,
        }
    }

    /// Drops the socket and pending writes as soon as Cap'n Proto starts shutdown.
    pub(crate) async fn run(self) -> capnp::Result<()> {
        tokio::select! {
            biased;
            result = self.closed => result.unwrap_or_else(|_| {
                Err(capnp::Error::disconnected("guest RPC driver stopped".into()))
            }),
            result = self.rpc => result,
        }
    }
}

struct Network {
    inner: Box<dyn capnp_rpc::VatNetwork<Side>>,
    shutdown: Shutdown,
}

impl capnp_rpc::VatNetwork<Side> for Network {
    /// Observes the connection selected by the host's bootstrap request.
    fn connect(&mut self, side: Side) -> Option<Box<dyn capnp_rpc::Connection<Side>>> {
        self.inner.connect(side).map(|inner| {
            Box::new(ObservedConnection {
                inner,
                shutdown: self.shutdown.clone(),
            }) as Box<dyn capnp_rpc::Connection<Side>>
        })
    }

    /// Attaches the same shutdown notification to an accepted guest connection.
    fn accept(&mut self) -> Promise<Box<dyn capnp_rpc::Connection<Side>>, capnp::Error> {
        let accepted = self.inner.accept();
        let shutdown = self.shutdown.clone();

        Promise::from_future(async move {
            Ok(Box::new(ObservedConnection {
                inner: accepted.await?,
                shutdown,
            }) as Box<dyn capnp_rpc::Connection<Side>>)
        })
    }

    /// Leaves message I/O and protocol failure detection with Cap'n Proto.
    fn drive_until_shutdown(&mut self) -> Promise<(), capnp::Error> {
        self.inner.drive_until_shutdown()
    }
}

struct ObservedConnection {
    inner: Box<dyn capnp_rpc::Connection<Side>>,
    shutdown: Shutdown,
}

impl capnp_rpc::Connection<Side> for ObservedConnection {
    /// Preserves the peer identity supplied by the two-party network.
    fn get_peer_vat_id(&self) -> Side {
        self.inner.get_peer_vat_id()
    }

    /// Keeps outgoing message allocation inside Cap'n Proto.
    fn new_outgoing_message(&mut self, size: u32) -> Box<dyn capnp_rpc::OutgoingMessage> {
        self.inner.new_outgoing_message(size)
    }

    /// Lets Cap'n Proto distinguish request failures from connection termination.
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

    /// Wakes the owner before Cap'n Proto waits for queued writes to finish.
    fn shutdown(&mut self, result: capnp::Result<()>) -> Promise<(), capnp::Error> {
        if let Some(shutdown) = self.shutdown.borrow_mut().take() {
            let _ = shutdown.send(result.clone());
        }

        self.inner.shutdown(result)
    }
}
