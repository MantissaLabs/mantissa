use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::Supervisor;
use crate::client::Client;
use crate::model::{Identity, Phase};

#[derive(Clone)]
struct HostStream(Rc<RefCell<DuplexStream>>);

struct GuestStream {
    stream: DuplexStream,
    blocked: Rc<Cell<bool>>,
    attempted: Rc<Notify>,
    dropped: Option<oneshot::Sender<()>>,
}

impl AsyncRead for HostStream {
    /// Lets the host driver read while the test controls its write-side shutdown.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_read(cx, bytes)
    }
}

impl AsyncWrite for HostStream {
    /// Shares host writes with the test's explicit half-close operation.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_write(cx, bytes)
    }

    /// Preserves the duplex stream's flush behavior for the RPC write queue.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_flush(cx)
    }

    /// Produces guest reader EOF without unblocking the guest's outgoing writes.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_shutdown(cx)
    }
}

impl AsyncRead for GuestStream {
    /// Preserves incoming EOF so Cap'n Proto makes the disconnect decision.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, bytes)
    }
}

impl AsyncWrite for GuestStream {
    /// Reports when the guest has reached a write that will never finish.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.blocked.get() {
            self.attempted.notify_one();
            return Poll::Pending;
        }

        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    /// Leaves flush unchanged so only the selected write causes backpressure.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Preserves transport shutdown independently of the stalled write.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for GuestStream {
    /// Proves that completing the driver also releases the actual guest socket.
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(());
        }
    }
}

/// A half-closed host must release the guest's socket and admission permit even
/// when a queued response cannot be written. A replacement host can reconnect.
#[tokio::test]
async fn disconnected_guest_releases_capacity_with_a_blocked_writer() -> anyhow::Result<()> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test()?;
            let identity = Identity::for_build("a".repeat(64), "blocked-write".into());
            let slots = Rc::new(Semaphore::new(1));
            let (host, guest) = tokio::io::duplex(4096);
            let host = HostStream(Rc::new(RefCell::new(host)));
            let blocked = Rc::new(Cell::new(false));
            let attempted = Rc::new(Notify::new());
            let (dropped, socket_dropped) = oneshot::channel();
            let stream = GuestStream {
                stream: guest,
                blocked: blocked.clone(),
                attempted: attempted.clone(),
                dropped: Some(dropped),
            };
            let serving_supervisor = supervisor.clone();
            let serving_identity = identity.clone();
            let serving_slots = slots.clone();
            let server = tokio::task::spawn_local(async move {
                let _permit = serving_slots.try_acquire()?;
                crate::serve(stream, serving_identity, serving_supervisor).await
            });
            let client = Client::over_stream(host.clone(), &identity).await?;

            assert_eq!(client.inspect().await?.phase, Phase::AwaitingConfiguration);
            assert_eq!(slots.available_permits(), 0);

            blocked.set(true);
            let pending = client.inspect();
            tokio::pin!(pending);
            assert!(futures::poll!(pending.as_mut()).is_pending());
            tokio::time::timeout(Duration::from_secs(2), attempted.notified()).await?;

            futures::future::poll_fn(|cx| Pin::new(&mut host.clone()).poll_shutdown(cx)).await?;
            let result = tokio::time::timeout(Duration::from_secs(2), server).await??;

            assert!(result.is_err());
            assert_eq!(slots.available_permits(), 1);
            tokio::time::timeout(Duration::from_secs(2), socket_dropped).await??;

            let (host, guest) = tokio::io::duplex(4096);
            let serving_identity = identity.clone();
            let _server =
                tokio_util::task::AbortOnDropHandle::new(tokio::task::spawn_local(async move {
                    let _permit = slots.try_acquire()?;
                    crate::serve(guest, serving_identity, supervisor).await
                }));
            let replacement = Client::over_stream(host, &identity).await?;

            assert_eq!(
                replacement.inspect().await?.phase,
                Phase::AwaitingConfiguration
            );

            Ok(())
        })
        .await
}
