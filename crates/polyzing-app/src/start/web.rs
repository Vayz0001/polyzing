//! The web component: binds `POLYZING_BIND`, builds the `AppCtx` and serves
//! `polyzing_web::server::app` until its stop trigger fires; started last.
//!
//! Connections are served by `axum::serve` over a listener that guards every socket ([`StallGuard`]),
//! as axum gives no access to hyper's connection builder and its header-read timeout:
//! - a write that makes no progress for [`WRITE_STALL`] fails: hyper stops polling a response
//!   body while the socket is blocked, so a peer that never reads would otherwise hold its
//!   connection, and a live stream's slot, for ever;
//! - a read that waits [`IDLE_LIMIT`] while nothing moved either way fails: a request head that
//!   never ends, or a connection that never sends one, is closed like hyper's 30 s header-read
//!   timeout would, while a live stream, whose keepalives write every 15 s, is not;
//! - on shutdown, once the writer has published its last commit and [`CLOSE_GRACE`] passed,
//!   every connection left fails at once, so graceful shutdown never waits on one.
//!
//! The web's per-process state (login lockout, ingest buckets, the stream limiter) lives in the
//! routes themselves.
//!
//! Frozen by U00b3: the signature of `start`.

use std::future::IntoFuture as _;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::serve::{Listener, ListenerExt as _};
use metrics_exporter_prometheus::PrometheusHandle;
use polyzing_core::clock::{Clock, Sleep, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_core::seams::{StopSignal, StopTrigger, stop_signal};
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
use crate::public_replay::StoredPublicReplay;

/// How long a write may make no progress before the connection is closed.
pub const WRITE_STALL: Duration = Duration::from_secs(30);

/// How long a read may wait while nothing moves in either direction before the connection is
/// closed: hyper's default header-read timeout.
pub const IDLE_LIMIT: Duration = Duration::from_secs(30);

/// How long connections left after the store closed get before they are cut.
pub const CLOSE_GRACE: Duration = Duration::from_secs(1);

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
        public_replay: Arc::new(StoredPublicReplay::new(ctx.store.clone())),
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
    let (close_now, closing) = stop_signal();
    let listener = StallGuarded {
        inner: listener,
        clock: Arc::clone(&ctx.clock),
        closing,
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
        handle: tokio::spawn(serve_until_closed(
            serving.into_future(),
            stop.clone(),
            ctx.store.writer().high_water(),
            Arc::clone(&ctx.clock),
            close_now,
        )),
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

/// Serves until `serving` ends. Once `stop` has fired, the writer's high-water mark has closed
/// (its last commit is published, while its WAL checkpoint on stop may still run) and
/// [`CLOSE_GRACE`] has passed, it cuts the connections still open, which the graceful shutdown
/// would otherwise wait for.
async fn serve_until_closed(
    serving: impl Future<Output = io::Result<()>>,
    stop: StopSignal,
    mut commits: watch::Receiver<Seq>,
    clock: Arc<dyn Clock>,
    close_now: StopTrigger,
) -> Result<(), TaskError> {
    tokio::pin!(serving);
    let leftovers = async {
        stop.stopped().await;
        // Every change until the sender goes; the writer drops it after its last commit.
        while commits.changed().await.is_ok() {}
        clock
            .sleep_until(clock.now().saturating_add(CLOSE_GRACE))
            .await;
    };
    tokio::select! {
        served = &mut serving => return served.map_err(|error| TaskError::Failed(Box::new(error))),
        () = leftovers => {}
    }
    tracing::info!("web: closing the connections left after the store closed");
    close_now.stop();
    serving
        .await
        .map_err(|error| TaskError::Failed(Box::new(error)))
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

/// A TCP listener whose connections are each a [`StallGuard`].
struct StallGuarded {
    inner: TcpListener,
    clock: Arc<dyn Clock>,
    /// Fires when every connection should fail at once.
    closing: StopSignal,
}

impl Listener for StallGuarded {
    type Io = StallGuard<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // axum's accept, which retries failed accepts, not the inherent one.
        let (stream, peer) = Listener::accept(&mut self.inner).await;
        let guard = StallGuard::new(stream, Arc::clone(&self.clock), &self.closing);
        (guard, peer)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Listener::local_addr(&self.inner)
    }
}

/// A connection that fails a write waiting [`WRITE_STALL`] without progress, a read waiting
/// [`IDLE_LIMIT`] while nothing moved either way, and everything once `closing` fires.
pub struct StallGuard<T> {
    io: T,
    clock: Arc<dyn Clock>,
    /// Running while a write waits; reset by any write progress.
    stalled: Option<Sleep>,
    /// When anything last moved, either way.
    activity: UtcMillis,
    /// Running while a read waits, with the deadline it was set for.
    idle: Option<(UtcMillis, Sleep)>,
    /// Completes when the connection must close; `None` once it has.
    closing: Option<Sleep>,
}

impl<T> StallGuard<T> {
    /// Guards `io`, timing it on `clock`, until `closing` fires.
    pub fn new(io: T, clock: Arc<dyn Clock>, closing: &StopSignal) -> Self {
        let activity = clock.now();
        Self {
            io,
            clock,
            stalled: None,
            activity,
            idle: None,
            closing: Some(Box::pin(closing.stopped())),
        }
    }

    /// An error once `closing` has fired; otherwise registers for its wake.
    fn closed(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        let fired = match self.closing.as_mut() {
            Some(closing) => closing.as_mut().poll(cx).is_ready(),
            None => true,
        };
        fired.then(|| {
            self.closing = None;
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the server is shutting down",
            )
        })
    }

    /// Passes a finished write through, resetting the stall when it moved bytes; times a
    /// pending one. Only bytes count as activity: hyper flushes on every dispatcher pass, and a
    /// flush or an empty write that moved nothing must not keep a connection alive.
    fn wrote(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(done) = poll {
            if matches!(done, Ok(written) if written > 0) {
                self.stalled = None;
                self.activity = self.clock.now();
            }
            return Poll::Ready(done);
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

    /// Passes a finished read through, counting it as activity when it `moved` bytes; times a
    /// pending one from the last bytes moved either way.
    fn idle(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<()>>,
        moved: bool,
    ) -> Poll<io::Result<()>> {
        if poll.is_ready() {
            if moved {
                self.idle = None;
                self.activity = self.clock.now();
            }
            return poll;
        }
        let deadline = self.activity.saturating_add(IDLE_LIMIT);
        let Self { clock, idle, .. } = self;
        let timer = match idle {
            // A write since the timer was set moved the deadline.
            Some((set_for, timer)) if *set_for == deadline => timer,
            _ => &mut idle.insert((deadline, clock.sleep_until(deadline))).1,
        };
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.idle = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the peer sent nothing in time",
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
        let this = self.get_mut();
        if let Some(error) = this.closed(cx) {
            return Poll::Ready(Err(error));
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.io).poll_read(cx, buf);
        let moved = buf.filled().len() > before;
        this.idle(cx, poll, moved)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallGuard<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.closed(cx) {
            return Poll::Ready(Err(error));
        }
        let poll = Pin::new(&mut this.io).poll_write(cx, buf);
        this.wrote(cx, poll)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.closed(cx) {
            return Poll::Ready(Err(error));
        }
        let poll = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.wrote(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.closed(cx) {
            return Poll::Ready(Err(error));
        }
        // A flush moves no bytes of its own: no activity, and no stall timer of its own.
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Closing still shuts the socket down; it only must not wait.
        let this = self.get_mut();
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt as _;
    use polyzing_core::clock::UtcMillis;
    use polyzing_testkit::clock::ManualClock;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::*;

    const BUFFER: usize = 16;

    /// A guarded duplex stream, the peer's end, the clock and the trigger that closes it; the
    /// trigger must live, as dropping it reads as a close.
    fn closable() -> (
        StallGuard<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        ManualClock,
        StopTrigger,
    ) {
        let clock = ManualClock::new(UtcMillis::UNIX_EPOCH);
        let (ours, peer) = tokio::io::duplex(BUFFER);
        let (close, closing) = stop_signal();
        let guard = StallGuard::new(ours, Arc::new(clock.clone()), &closing);
        (guard, peer, clock, close)
    }

    #[tokio::test]
    async fn a_write_stalled_past_the_limit_fails() {
        let (mut guard, _peer, clock, _close) = closable();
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
        let (mut guard, mut peer, clock, _close) = closable();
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
    async fn ready_reads_and_writes_pass_after_any_quiet_spell() {
        let (mut guard, mut peer, clock, _close) = closable();
        clock.advance(WRITE_STALL * 10);
        peer.write_all(b"hello").await.unwrap();
        let mut read = [0; 5];
        guard.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"hello");
        guard.write_all(b"ok").await.unwrap();
        guard.flush().await.unwrap();
    }

    #[tokio::test]
    async fn a_read_waiting_with_nothing_moving_times_out() {
        let (mut guard, _peer, clock, _close) = closable();
        let mut buf = [0; 8];
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(IDLE_LIMIT - Duration::from_millis(1));
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(Duration::from_millis(1));
        let error = guard.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn writes_keep_a_waiting_read_alive() {
        let (mut guard, mut peer, clock, _close) = closable();
        let mut buf = [0; 8];
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(Duration::from_secs(20));
        // A keepalive goes out: the read's deadline moves to 20 s + IDLE_LIMIT.
        guard.write_all(b":\n").await.unwrap();
        let mut keepalive = [0; 2];
        peer.read_exact(&mut keepalive).await.unwrap();
        clock.advance(Duration::from_secs(15));
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(IDLE_LIMIT - Duration::from_secs(15) - Duration::from_millis(1));
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(Duration::from_millis(1));
        assert_eq!(
            guard.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn closing_fails_a_waiting_read_and_every_later_call() {
        let (mut guard, _peer, _clock, close) = closable();
        let mut buf = [0; 8];
        let mut read = Box::pin(guard.read(&mut buf));
        assert!(read.as_mut().now_or_never().is_none());
        close.stop();
        assert_eq!(
            read.await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            guard.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            guard.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[tokio::test]
    async fn a_flush_or_an_empty_read_moves_no_deadline() {
        let (mut guard, _peer, clock, _close) = closable();
        guard.write_all(&[0; BUFFER]).await.unwrap();
        assert!(guard.write(&[1]).now_or_never().is_none());
        clock.advance(WRITE_STALL - Duration::from_millis(1));
        // hyper flushes on every pass; a flush that wrote nothing is no progress.
        guard.flush().await.unwrap();
        assert!(guard.write(&[1]).now_or_never().is_none());
        clock.advance(Duration::from_millis(1));
        let write = tokio::time::timeout(Duration::from_secs(5), guard.write(&[1])).await;
        assert_eq!(
            write
                .expect("the write never timed out")
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );

        let (mut guard, _peer, clock, _close) = closable();
        let mut buf = [0; 8];
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(IDLE_LIMIT - Duration::from_millis(1));
        guard.flush().await.unwrap();
        assert!(guard.read(&mut buf).now_or_never().is_none());
        clock.advance(Duration::from_millis(1));
        let read = tokio::time::timeout(Duration::from_secs(5), guard.read(&mut buf)).await;
        assert_eq!(
            read.expect("the read never timed out").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// A real axum and hyper server on loopback over guarded sockets, on `clock`: `/` answers
    /// at once, `/stream` sends a keepalive every 15 s for ever.
    async fn hyper_server(clock: &Arc<dyn Clock>, closing: &StopSignal) -> SocketAddr {
        let stream_clock = Arc::clone(clock);
        let app = axum::Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .route(
                "/stream",
                axum::routing::get(move || {
                    let clock = Arc::clone(&stream_clock);
                    async move {
                        let keepalives = futures_util::stream::unfold(clock, |clock| async move {
                            let next = clock.now().saturating_add(Duration::from_secs(15));
                            clock.sleep_until(next).await;
                            Some((
                                Ok::<_, io::Error>(axum::body::Bytes::from_static(b":\n")),
                                clock,
                            ))
                        });
                        axum::body::Body::from_stream(keepalives)
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = StallGuarded {
            inner: listener,
            clock: Arc::clone(clock),
            closing: closing.clone(),
        }
        .tap_io(|_| {});
        drop(tokio::spawn(
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .into_future(),
        ));
        addr
    }

    /// A `ManualClock` whose sleeps wake every second to look again, as `SystemClock`'s
    /// re-check every 10 s: each wake runs hyper's dispatcher, which flushes on every pass.
    #[derive(Clone, Debug)]
    struct Chunked(ManualClock);

    impl Clock for Chunked {
        fn now(&self) -> UtcMillis {
            self.0.now()
        }

        fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
            let clock = self.0.clone();
            Box::pin(async move {
                loop {
                    let now = clock.now();
                    if now >= deadline {
                        break;
                    }
                    let next = now.saturating_add(Duration::from_secs(1));
                    clock.sleep_until(next.min(deadline)).await;
                }
            })
        }

        fn interval(&self, period: Duration) -> polyzing_core::clock::Interval {
            polyzing_core::clock::Interval::new(Arc::new(self.clone()), period)
        }
    }

    /// What a client socket shows within a short real wait: bytes, its end, or nothing yet.
    async fn peek(socket: &mut TcpStream) -> Option<usize> {
        let mut buf = [0; 4_096];
        match tokio::time::timeout(Duration::from_millis(30), socket.read(&mut buf)).await {
            Ok(Ok(n)) => Some(n),
            Ok(Err(_)) => Some(0),
            Err(_) => None,
        }
    }

    #[tokio::test]
    async fn through_hyper_stuck_and_idle_connections_close_but_a_live_stream_stays() {
        let clock = ManualClock::new(UtcMillis::UNIX_EPOCH);
        let chunked: Arc<dyn Clock> = Arc::new(Chunked(clock.clone()));
        let (_close, closing) = stop_signal();
        let addr = hyper_server(&chunked, &closing).await;
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
            .await
            .unwrap();
        let mut idle = TcpStream::connect(addr).await.unwrap();
        idle.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(peek(&mut idle).await.is_some_and(|n| n > 0), "no answer");
        let mut live = TcpStream::connect(addr).await.unwrap();
        live.write_all(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(
            peek(&mut live).await.is_some_and(|n| n > 0),
            "no stream head"
        );
        // One virtual second at a time, with a moment of real time for the server to run.
        let mut partial_closed = None;
        let mut idle_closed = None;
        for second in 1..=45_u64 {
            clock.advance(Duration::from_secs(1));
            if partial_closed.is_none() && peek(&mut partial).await == Some(0) {
                partial_closed = Some(second);
            }
            if idle_closed.is_none() && peek(&mut idle).await == Some(0) {
                idle_closed = Some(second);
            }
            assert_ne!(
                peek(&mut live).await,
                Some(0),
                "the live stream closed at {second} s"
            );
        }
        assert!(
            partial_closed.is_some_and(|at| (30..=31).contains(&at)),
            "the partial head closed at {partial_closed:?} s"
        );
        assert!(
            idle_closed.is_some_and(|at| (30..=31).contains(&at)),
            "the idle keep-alive closed at {idle_closed:?} s"
        );
    }
}
