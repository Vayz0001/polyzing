//! The web component: binds `POLYZING_BIND`, builds the `AppCtx` and serves
//! `polyzing_web::server::app` until its stop trigger fires; started last.
//!
//! Connections are served by `axum::serve` over a listener whose sockets give up a write that
//! makes no progress for [`WRITE_STALL`]: hyper stops polling a response body while the socket is
//! blocked, so without it a peer that never reads would hold its connection, and a live stream's
//! slot, for ever, and graceful shutdown would wait on it. The web's per-process state (login
//! lockout, ingest buckets, the stream limiter) lives in the routes themselves.
//!
//! Frozen by U00b3: the signature of `start`.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::serve::{Listener, ListenerExt as _};
use metrics_exporter_prometheus::PrometheusHandle;
use polyzing_core::clock::{Clock, Sleep};
use polyzing_core::ids::Seq;
use polyzing_core::seams::{NotConfigured, StopSignal};
use polyzing_delivery::kinds::KindOpsRegistry;
use polyzing_web::api::reader::CommittedReader;
use polyzing_web::ctx::{AppCtx, StorageStatus, StorageView, WebSettings, WriterState};
use polyzing_web::server;
use secrecy::{ExposeSecret as _, SecretBox};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::{CompleteWebParts, Component, ComponentName, StartCtx, StartError, Task, TaskError};
use crate::config::core::CoreConfig;

/// How long a write may make no progress before the connection is closed.
pub const WRITE_STALL: Duration = Duration::from_secs(30);

/// How often the Prometheus recorder's histograms are rolled over.
const METRICS_UPKEEP: Duration = Duration::from_secs(5);

/// The started web component and the address it listens on.
pub struct WebStarted {
    /// The component.
    pub component: Component,
    /// The bound address, which differs from the configured one when its port is 0.
    pub local_addr: SocketAddr,
}

/// Starts the web server with every merged web part and destination kind.
///
/// # Errors
///
/// [`StartError`] when the address cannot be bound.
pub async fn start(
    ctx: &StartCtx,
    cfg: &CoreConfig,
    parts: CompleteWebParts,
    kinds: KindOpsRegistry,
    metrics: PrometheusHandle,
) -> Result<WebStarted, StartError> {
    let listener = TcpListener::bind(cfg.bind)
        .await
        .map_err(|source| StartError::Io {
            what: "binding POLYZING_BIND",
            source,
        })?;
    let local_addr = listener.local_addr().map_err(|source| StartError::Io {
        what: "reading the bound address",
        source,
    })?;
    let store = Arc::new(ctx.store.clone());
    let commits = ctx.store.writer().high_water();
    let app = server::app(AppCtx {
        store: Arc::clone(&store),
        clock: Arc::clone(&ctx.clock),
        entitlements: Arc::clone(&ctx.entitlements),
        ingest: Arc::new(ctx.engine.clone()),
        engine: Arc::new(ctx.engine.clone()),
        committed: Arc::new(CommittedReader::new(store, commits.clone())),
        storage: Arc::new(WriterWatch(commits)),
        enrich: parts.enrich,
        discord_setup: parts.discord_setup,
        health: parts.health,
        market_search: parts.market_search,
        wallet_status: parts.wallet_status,
        public_replay: Arc::new(NotConfigured),
        destination_kinds: Arc::new(kinds),
        api_key_pepper: Arc::new(SecretBox::new(Box::new(
            *ctx.keys.api_key_pepper.expose_secret(),
        ))),
        settings: Arc::new(WebSettings {
            public_url: cfg.public_url.clone(),
            setup_token_path: cfg.setup_token_path(),
        }),
        metrics: metrics.clone(),
    });
    let (mut component, stop) = Component::new(ComponentName::Web);
    let listener = StallGuarded {
        inner: listener,
        clock: Arc::clone(&ctx.clock),
    }
    // A tapped listener gets axum's `ConnectInfo<SocketAddr>`, which /login and /metrics read.
    .tap_io(|_| {});
    let serving = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stop.stopped());
    component.tasks.push(Task {
        name: "server",
        handle: tokio::spawn(async move {
            serving
                .await
                .map_err(|error| TaskError::Failed(Box::new(error)))
        }),
    });
    component.tasks.push(Task {
        name: "metrics_upkeep",
        handle: tokio::spawn(upkeep(metrics, Arc::clone(&ctx.clock), stop)),
    });
    tracing::info!(address = %local_addr, "web: listening");
    Ok(WebStarted {
        component,
        local_addr,
    })
}

/// Rolls the recorder's histograms over every [`METRICS_UPKEEP`] until `stop`; the recorder was
/// not installed with an exporter of its own, which would do it.
async fn upkeep(
    metrics: PrometheusHandle,
    clock: Arc<dyn Clock>,
    stop: StopSignal,
) -> Result<(), TaskError> {
    let mut every = clock.interval(METRICS_UPKEEP);
    let stopped = stop.stopped();
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            () = &mut stopped => return Ok(()),
            _ = every.tick() => metrics.run_upkeep(),
        }
    }
}

/// The writer's state as the web sees it: stopped once its high-water mark closes.
struct WriterWatch(watch::Receiver<Seq>);

impl StorageView for WriterWatch {
    fn status(&self) -> StorageStatus {
        let writer = if self.0.has_changed().is_err() {
            WriterState::Stopped
        } else {
            WriterState::Accepting
        };
        StorageStatus {
            writer,
            database_bytes: None,
            last_backup: None,
        }
    }
}

/// A TCP listener whose connections close a write stalled for [`WRITE_STALL`].
struct StallGuarded {
    inner: TcpListener,
    clock: Arc<dyn Clock>,
}

impl Listener for StallGuarded {
    type Io = StallGuard<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // axum's accept, which retries failed accepts, not the inherent one.
        let (stream, peer) = Listener::accept(&mut self.inner).await;
        (StallGuard::new(stream, Arc::clone(&self.clock)), peer)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Listener::local_addr(&self.inner)
    }
}

/// A connection whose writes fail with `TimedOut` once one has waited [`WRITE_STALL`] without
/// progress. Reads pass through.
pub struct StallGuard<T> {
    io: T,
    clock: Arc<dyn Clock>,
    /// Running while a write waits; reset by any progress.
    stalled: Option<Sleep>,
}

impl<T> StallGuard<T> {
    /// Guards `io`, timing stalls on `clock`.
    pub fn new(io: T, clock: Arc<dyn Clock>) -> Self {
        Self {
            io,
            clock,
            stalled: None,
        }
    }

    /// Passes a ready write through and resets the stall; times a pending one.
    fn guard<R>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if poll.is_ready() {
            self.stalled = None;
            return poll;
        }
        let Self { clock, stalled, .. } = self;
        let timer = stalled
            .get_or_insert_with(|| clock.sleep_until(clock.now().saturating_add(WRITE_STALL)));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.stalled = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the peer stopped reading",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StallGuard<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallGuard<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_write(cx, buf);
        this.guard(cx, poll)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.guard(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_flush(cx);
        this.guard(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_shutdown(cx);
        this.guard(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt as _;
    use polyzing_core::clock::UtcMillis;
    use polyzing_testkit::clock::ManualClock;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    const BUFFER: usize = 16;

    fn guarded() -> (
        StallGuard<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        ManualClock,
    ) {
        let clock = ManualClock::new(UtcMillis::UNIX_EPOCH);
        let (ours, peer) = tokio::io::duplex(BUFFER);
        (StallGuard::new(ours, Arc::new(clock.clone())), peer, clock)
    }

    #[tokio::test]
    async fn a_write_stalled_past_the_limit_fails() {
        let (mut guard, _peer, clock) = guarded();
        guard.write_all(&[0; BUFFER]).await.unwrap();
        let mut write = Box::pin(guard.write(&[1]));
        assert!(write.as_mut().now_or_never().is_none());
        clock.advance(WRITE_STALL - Duration::from_millis(1));
        assert!(write.as_mut().now_or_never().is_none());
        clock.advance(Duration::from_millis(1));
        let error = write.await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn progress_restarts_the_limit() {
        let (mut guard, mut peer, clock) = guarded();
        guard.write_all(&[0; BUFFER]).await.unwrap();
        assert!(guard.write(&[1]).now_or_never().is_none());
        clock.advance(WRITE_STALL - Duration::from_millis(1));
        let mut read = [0; 4];
        peer.read_exact(&mut read).await.unwrap();
        assert_eq!(guard.write(&[1]).await.unwrap(), 1);
        guard.write_all(&[2; 3]).await.unwrap();
        assert!(guard.write(&[3]).now_or_never().is_none());
        clock.advance(WRITE_STALL - Duration::from_millis(1));
        assert!(guard.write(&[3]).now_or_never().is_none());
        clock.advance(Duration::from_millis(1));
        assert_eq!(
            guard.write(&[3]).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn reads_and_idle_connections_never_time_out() {
        let (mut guard, mut peer, clock) = guarded();
        clock.advance(WRITE_STALL * 10);
        peer.write_all(b"hello").await.unwrap();
        let mut read = [0; 5];
        guard.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"hello");
        guard.write_all(b"ok").await.unwrap();
        guard.flush().await.unwrap();
    }
}
