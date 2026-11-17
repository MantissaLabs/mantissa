use std::cell::Cell;
use std::pin::Pin;
use std::task::{Context, Poll};

use capnp_rpc::VatNetwork;
use tokio::sync::{Notify, Semaphore};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use super::*;
use crate::transport::tcp::worker::run_call;

#[derive(Default)]
struct WriteGate {
    blocked: Cell<bool>,
    attempted: Notify,
}

impl WriteGate {
    /// Makes outgoing writes stay pending while incoming RPC messages continue to arrive.
    fn block(&self) {
        self.blocked.set(true);
    }
}

struct GatedWriter<W> {
    inner: W,
    gate: Rc<WriteGate>,
}

struct TrackedReader<R> {
    inner: R,
    dropped: Rc<Cell<bool>>,
}

impl<R: AsyncRead + Unpin> AsyncRead for TrackedReader<R> {
    /// Uses real RPC reads while recording when the driver releases its input stream.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, bytes)
    }
}

impl<R> Drop for TrackedReader<R> {
    /// Detects input streams retained by cached capabilities after their driver has stopped.
    fn drop(&mut self) {
        self.dropped.set(true);
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for GatedWriter<W> {
    /// Holds the write queue at a known boundary without depending on kernel buffer sizes.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.gate.blocked.get() {
            self.gate.attempted.notify_one();
            return Poll::Pending;
        }

        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    /// Leaves flush behavior unchanged so only the selected write boundary is blocked.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// Allows normal peer cleanup after each connection test.
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

struct EmptyRaft;

impl raft::Server for EmptyRaft {}

struct TestPeer;

impl raft_transport::Server for TestPeer {
    /// Supplies a real RPC capability before the test blocks outgoing transport writes.
    async fn get_raft(
        self: Rc<Self>,
        _params: raft_transport::GetRaftParams,
        mut results: raft_transport::GetRaftResults,
    ) -> Result<(), capnp::Error> {
        results
            .get()
            .set_service(capnp_rpc::new_client::<raft::Client, _>(EmptyRaft));
        Ok(())
    }
}

struct Fixture {
    connection: Rc<RpcConnection>,
    gate: Rc<WriteGate>,
    capacity: Arc<Semaphore>,
    metrics: Arc<MetricState>,
    reader_dropped: Rc<Cell<bool>>,
    remote: Box<dyn capnp_rpc::Connection<Side>>,
    _server: AbortOnDropHandle<Result<(), capnp::Error>>,
}

impl Fixture {
    /// Establishes Cap'n Proto over memory I/O so blocked writes can be tested deterministically.
    async fn open() -> Self {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client_reader, client_writer) = tokio::io::split(client);
        let (server_reader, server_writer) = tokio::io::split(server);
        let mut network = twoparty::VatNetwork::new(
            server_reader.compat(),
            server_writer.compat_write(),
            Side::Server,
            ReaderOptions::new(),
        );
        let remote = network.connect(Side::Client).expect("connected client");
        let bootstrap: raft_transport::Client = capnp_rpc::new_client(TestPeer);
        let server = AbortOnDropHandle::new(tokio::task::spawn_local(RpcSystem::new(
            Box::new(network),
            Some(bootstrap.client),
        )));
        let gate = Rc::new(WriteGate::default());
        let capacity = Arc::new(Semaphore::new(1));
        let metrics = MetricState::new();
        let reader_dropped = Rc::new(Cell::new(false));
        let connection = RpcConnection::open(
            TrackedReader {
                inner: client_reader.compat(),
                dropped: Rc::clone(&reader_dropped),
            },
            GatedWriter {
                inner: client_writer.compat_write(),
                gate: Rc::clone(&gate),
            },
            ReaderOptions::new(),
            Duration::from_secs(10),
            Arc::clone(&capacity)
                .acquire_owned()
                .await
                .expect("one connection permit"),
            Arc::clone(&metrics),
        )
        .await
        .expect("open RPC connection");

        Self {
            connection,
            gate,
            capacity,
            metrics,
            reader_dropped,
            remote,
            _server: server,
        }
    }

    /// Verifies that cached capabilities do not retain socket capacity after disconnection.
    async fn assert_closed(&self) {
        let permit = tokio::time::timeout(
            Duration::from_secs(1),
            Arc::clone(&self.capacity).acquire_owned(),
        )
        .await
        .expect("driver must stop without flushing blocked writes")
        .expect("connection capacity should remain open");

        assert!(self.connection.is_closed());
        assert_eq!(self.metrics.snapshot().active_connections, 0);
        assert!(
            self.reader_dropped.get(),
            "cached capabilities must release the disconnected input stream"
        );

        drop(permit);

        assert_eq!(self.capacity.available_permits(), 1);
        assert!(self.gate.blocked.get());
    }
}

/// Sends a connection failure while leaving the peer's transport and its blocked writer alive.
async fn abort_connection(remote: &mut dyn capnp_rpc::Connection<Side>) {
    let mut message = remote.new_outgoing_message(32);
    {
        let mut abort = message
            .get_body()
            .expect("abort body")
            .init_as::<capnp_rpc::rpc_capnp::message::Builder<'_>>()
            .init_abort();
        abort.set_type(capnp_rpc::rpc_capnp::exception::Type::Failed);
        abort.set_reason("test peer aborted the connection");
    }
    let (sent, _) = message.send();
    sent.await
        .expect("send abort while the peer writer is blocked");
}

/// Enqueues a request whose physical write is controlled by the fixture's gate.
async fn blocked_request(connection: Rc<RpcConnection>) -> Result<(), TransportError> {
    connection
        .clients()?
        .raft
        .start_group_request()
        .send()
        .promise
        .await?;
    Ok(())
}

/// Cap'n Proto disconnection must retire the driver even when shutdown cannot flush its queue.
#[tokio::test]
async fn terminal_rpc_failure_closes_a_blocked_writer() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut fixture = Fixture::open().await;
            fixture.gate.block();
            let connection = Rc::clone(&fixture.connection);
            let request = tokio::task::spawn_local(async move {
                connection
                    .run(
                        Instant::now() + Duration::from_secs(10),
                        Duration::from_secs(10),
                        "test RPC",
                        blocked_request(Rc::clone(&connection)),
                    )
                    .await
            });
            fixture.gate.attempted.notified().await;

            abort_connection(fixture.remote.as_mut()).await;

            let result = tokio::time::timeout(Duration::from_secs(1), request)
                .await
                .expect("terminal failure must finish pending calls")
                .expect("request task should finish");

            let error = result.expect_err("terminal RPC failure must reject the blocked request");
            assert!(
                matches!(error, TransportError::Rpc(ref rpc) if rpc.kind == capnp::ErrorKind::Failed),
                "blocked request did not receive the injected Failed exception: {error}"
            );
            fixture.assert_closed().await;
        })
        .await;
}

/// Caller cancellation cannot remove the deadline that bounds a request's queued write.
#[tokio::test(start_paused = true)]
async fn cancelled_rpc_keeps_its_deadline_until_blocked_writes_are_discarded() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let fixture = Fixture::open().await;
            fixture.gate.block();
            let (response, receiver) = oneshot::channel::<Result<(), TransportError>>();
            let connection = Rc::clone(&fixture.connection);
            let timeout = Duration::from_secs(10);
            let request = tokio::task::spawn_local(run_call(
                response,
                async move { Ok(connection) },
                timeout,
                "test RPC",
                blocked_request,
            ));
            fixture.gate.attempted.notified().await;

            drop(receiver);
            tokio::task::yield_now().await;
            assert!(
                !request.is_finished(),
                "queued RPC work must keep its deadline after the caller leaves"
            );
            assert!(!fixture.connection.is_closed());
            tokio::time::advance(timeout).await;

            request
                .await
                .expect("deadline should retire the abandoned request");
            fixture.assert_closed().await;
        })
        .await;
}

/// An aborted RPC driver must also wake callers and release connection capacity.
#[tokio::test]
async fn aborted_rpc_driver_closes_cached_capabilities() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let fixture = Fixture::open().await;
            fixture.gate.block();

            fixture.connection._driver.abort();

            fixture.assert_closed().await;
        })
        .await;
}

/// An inbound connection must also stop without flushing a reply to a disconnected peer.
#[tokio::test]
async fn inbound_rpc_failure_closes_a_blocked_reply() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let (client_reader, client_writer) = tokio::io::split(client);
            let (server_reader, server_writer) = tokio::io::split(server);
            let gate = Rc::new(WriteGate::default());
            let bootstrap: raft_transport::Client = capnp_rpc::new_client(TestPeer);
            let server = AbortOnDropHandle::new(tokio::task::spawn_local(serve(
                server_reader.compat(),
                GatedWriter {
                    inner: server_writer.compat_write(),
                    gate: Rc::clone(&gate),
                },
                ReaderOptions::new(),
                bootstrap.client,
            )));
            let mut network = twoparty::VatNetwork::new(
                client_reader.compat(),
                client_writer.compat_write(),
                Side::Client,
                ReaderOptions::new(),
            );
            let mut remote = network.connect(Side::Server).expect("connected server");
            let mut rpc = RpcSystem::new(Box::new(network), None);
            let transport: raft_transport::Client = rpc.bootstrap(Side::Server);
            let _client = AbortOnDropHandle::new(tokio::task::spawn_local(rpc));
            let response = transport
                .get_raft_request()
                .send()
                .promise
                .await
                .expect("Raft service");
            let raft = response
                .get()
                .expect("service result")
                .get_service()
                .expect("Raft capability");
            gate.block();
            let _request = AbortOnDropHandle::new(tokio::task::spawn_local(
                raft.start_group_request().send().promise,
            ));
            gate.attempted.notified().await;

            abort_connection(remote.as_mut()).await;

            let result = tokio::time::timeout(Duration::from_secs(1), server)
                .await
                .expect("server shutdown must not wait for the blocked reply")
                .expect("server task should finish");
            assert!(matches!(result, Err(error) if error.kind == capnp::ErrorKind::Failed));
            assert!(gate.blocked.get());
        })
        .await;
}
