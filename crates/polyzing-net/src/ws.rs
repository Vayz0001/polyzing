//! WebSocket connects with retry and staggering, and the reader task that stamps frames on receipt
//! into a bounded buffer and never awaits its consumer (A §3.9, §3.11).
//!
//! [`connect_with_retry`] retries a failed connect with full-jitter backoff, and starts connects
//! to one host at least [`STAGGER`] apart, retries included, so a burst of shard sockets does not
//! meet a CDN's handshake resets all at once. Messages are capped at [`MAX_MESSAGE_BYTES`].
//!
//! Every connect, from DNS to the upgrade answer, is bounded by [`CONNECT_TIMEOUT`] on the
//! `Clock`, so a slow upgrade cannot hang. Residual risk, in tokio-websockets 0.13.3 and raised
//! with the owner: it buffers the upgrade answer without a byte cap, so within that time an
//! endpoint can make it hold whatever it sends, and its accept-header check can panic on a
//! malformed answer, ending the task that connects. The endpoints are the admin's configured
//! RPC and Polymarket URLs, never user input.
//!
//! A [`Reader`] owns the read half of a socket. Its task stamps every frame with the clock's time
//! as it arrives and offers it to a buffer bounded in frames and in bytes ([`ReaderLimits`])
//! without waiting: a frame that does not fit is dropped and counted, and the consumer later sees
//! a [`ReaderEvent::Overflow`] where the gap is. Staleness measured on receipt times therefore
//! shows a slow consumer as backpressure, never as a stale provider, and the socket keeps
//! answering pings.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use polyzing_core::clock::{Clock, UtcMillis};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinHandle;
use tokio_websockets::{ClientBuilder, Limits, MaybeTlsStream, Message, WebSocketStream, upgrade};
use url::Url;

use crate::backoff::{Backoff, STAGGER, Stagger};
use crate::tls::{TlsError, ensure_provider};

/// The largest message a provider may send; larger ones fail the read (A §3.6).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// How long one connect may take: TCP, TLS and the upgrade.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest [`Reader`] buffer, in frames; a larger request gets this.
pub const MAX_READER_BUFFER: usize = 1 << 16;

/// The bytes a [`Reader`] buffers by default: room for two of the largest messages, so one
/// large frame never shuts out the next, while a stalled consumer holds at most this much.
pub const DEFAULT_READER_BYTES: usize = 2 * MAX_MESSAGE_BYTES;

/// How much a [`Reader`] buffers for its consumer: at most `frames` frames and at most `bytes`
/// bytes of payload. A frame is taken when both fit, or when nothing is buffered, so a frame
/// larger than `bytes` still gets through to a consumer that keeps up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaderLimits {
    frames: NonZeroUsize,
    bytes: usize,
}

impl ReaderLimits {
    /// `frames` frames (at most [`MAX_READER_BUFFER`]) and [`DEFAULT_READER_BYTES`] bytes.
    #[must_use]
    pub const fn new(frames: NonZeroUsize) -> Self {
        Self {
            frames,
            bytes: DEFAULT_READER_BYTES,
        }
    }

    /// These limits with a byte budget of `bytes`.
    #[must_use]
    pub const fn with_bytes(self, bytes: usize) -> Self {
        Self { bytes, ..self }
    }

    /// The most frames buffered.
    #[must_use]
    pub const fn frames(&self) -> NonZeroUsize {
        self.frames
    }

    /// The most payload bytes buffered.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// A connected WebSocket.
pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Why a connect failed.
///
/// `Display` and `Debug` never show a host: a keyed RPC provider's host can carry its key, and
/// a TLS failure names the host it expected, so a failed connect shows only what kind of
/// failure it was.
#[derive(thiserror::Error)]
pub enum WsError {
    /// The process-wide TLS provider is not PolyZing's.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// Building the TLS connector failed.
    #[error("building the TLS connector failed: {0}")]
    Connector(tokio_websockets::Error),
    /// The URL is not ws or wss.
    #[error("only ws and wss URLs can be connected")]
    Scheme,
    /// The URL could not be used as a request target. The text is a fixed reason and must never
    /// hold the URL or any part of it: a keyed RPC provider's host can carry its key.
    #[error("the URL cannot be connected to: {0}")]
    InvalidUrl(String),
    /// One connect failed: DNS, TCP, TLS or the upgrade.
    #[error("connecting failed: {}", ConnectFailure(.0))]
    Connect(tokio_websockets::Error),
    /// One connect took longer than [`CONNECT_TIMEOUT`].
    #[error("connecting took longer than {0:?}")]
    Timeout(Duration),
    /// The backoff counts the target as down; call again to keep trying.
    #[error("down after {failures} failed connects, the last: {last}")]
    Down {
        /// Failures since the last success.
        failures: u32,
        /// The last failure.
        last: Box<WsError>,
    },
}

impl fmt::Debug for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(err) => f.debug_tuple("Tls").field(err).finish(),
            Self::Connector(err) => f.debug_tuple("Connector").field(err).finish(),
            Self::Scheme => f.write_str("Scheme"),
            Self::InvalidUrl(reason) => f.debug_tuple("InvalidUrl").field(reason).finish(),
            Self::Connect(err) => f
                .debug_tuple("Connect")
                .field(&format_args!("{}", ConnectFailure(err)))
                .finish(),
            Self::Timeout(limit) => f.debug_tuple("Timeout").field(limit).finish(),
            Self::Down { failures, last } => f
                .debug_struct("Down")
                .field("failures", failures)
                .field("last", last)
                .finish(),
        }
    }
}

/// What kind of failure one connect was, in words that never come from the error's own text:
/// a TLS error names the host it expected, and other errors may in later versions.
struct ConnectFailure<'a>(&'a tokio_websockets::Error);

impl fmt::Display for ConnectFailure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            tokio_websockets::Error::CannotResolveHost => f.write_str("the name did not resolve"),
            tokio_websockets::Error::Io(err) if wraps_tls(err) => {
                f.write_str("the TLS handshake failed")
            }
            tokio_websockets::Error::Io(err) => fmt::Display::fmt(&err.kind(), f),
            tokio_websockets::Error::Rustls(_) | tokio_websockets::Error::InvalidDNSName(_) => {
                f.write_str("the TLS handshake failed")
            }
            tokio_websockets::Error::Upgrade(upgrade::Error::DidNotSwitchProtocols(status)) => {
                write!(f, "the upgrade was answered with status {status}")
            }
            tokio_websockets::Error::Upgrade(_) => f.write_str("the upgrade answer was invalid"),
            _ => f.write_str("the WebSocket handshake failed"),
        }
    }
}

/// Whether `err` is a TLS failure that tokio-rustls carried as an I/O error.
fn wraps_tls(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(|inner| inner.is::<rustls::Error>())
}

/// Connects WebSockets: one TLS configuration for every socket, and the stagger per host.
/// Share one per process. `Debug` shows neither the hosts it paces nor the TLS configuration.
pub struct WsConnector {
    tls: tokio_websockets::Connector,
    clock: Arc<dyn Clock>,
    stagger: Stagger,
}

impl fmt::Debug for WsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsConnector").finish_non_exhaustive()
    }
}

impl WsConnector {
    /// A connector whose waits run on `clock`. Installs the ring TLS provider first.
    ///
    /// # Errors
    ///
    /// [`WsError::Tls`] when another TLS provider was installed first, and
    /// [`WsError::Connector`] when the TLS configuration cannot be built.
    pub fn new(clock: Arc<dyn Clock>) -> Result<Self, WsError> {
        ensure_provider()?;
        let tls = tokio_websockets::Connector::new().map_err(WsError::Connector)?;
        let stagger = Stagger::new(Arc::clone(&clock), STAGGER);
        Ok(Self {
            tls,
            clock,
            stagger,
        })
    }

    async fn connect_once(&self, builder: &ClientBuilder<'_>) -> Result<WsStream, WsError> {
        tokio::select! {
            biased;
            () = self.clock.sleep(CONNECT_TIMEOUT) => Err(WsError::Timeout(CONNECT_TIMEOUT)),
            connected = builder.connect() => connected
                .map(|(stream, _response)| stream)
                .map_err(WsError::Connect),
        }
    }
}

/// Connects to `url` (ws or wss), retrying failures by `backoff`, each attempt waiting its turn
/// for the host (see [`STAGGER`]).
///
/// Returns once connected, which resets `backoff`, or once `backoff` counts the target as
/// down. A call on a down backoff waits its `down_every` and makes one attempt, so a caller
/// that keeps calling retries a down target at that period.
///
/// # Errors
///
/// [`WsError::Scheme`] or [`WsError::InvalidUrl`] for a URL that cannot be connected, before
/// any attempt; [`WsError::Down`] with the last failure once the target is down.
pub async fn connect_with_retry(
    connector: &WsConnector,
    url: &Url,
    backoff: &mut Backoff,
) -> Result<WsStream, WsError> {
    if !matches!(url.scheme(), "ws" | "wss") {
        return Err(WsError::Scheme);
    }
    let Some(host) = url.host_str() else {
        return Err(WsError::InvalidUrl("no host".to_owned()));
    };
    let builder = ClientBuilder::new()
        .uri(url.as_str())
        .map_err(|err| WsError::InvalidUrl(err.to_string()))?
        .connector(&connector.tls)
        .limits(Limits::default().max_payload_len(Some(MAX_MESSAGE_BYTES)));
    if backoff.is_down() {
        connector.clock.sleep(backoff.policy().down_every).await;
    }
    loop {
        connector.stagger.wait_turn(host).await;
        let failed = match connector.connect_once(&builder).await {
            Ok(stream) => {
                backoff.reset();
                return Ok(stream);
            }
            Err(err) => err,
        };
        let delay = backoff.next_delay();
        if backoff.is_down() {
            return Err(WsError::Down {
                failures: backoff.failures(),
                last: Box::new(failed),
            });
        }
        // Never the host: a keyed RPC provider's host can carry its key.
        tracing::debug!(error = %failed, attempt = backoff.failures(), "retrying a failed connect");
        connector.clock.sleep(delay).await;
    }
}

/// One frame and when it arrived.
#[derive(Debug)]
pub struct Frame {
    /// The clock's time when the reader received the frame.
    pub received_at: UtcMillis,
    /// The frame: data, ping, pong or close.
    pub message: Message,
}

/// What a [`Reader`] hands its consumer, in the order things happened.
///
/// `Debug` shows a failed read's TLS error by kind only: rustls errors can name the host, and a
/// keyed RPC provider's host can carry its key.
pub enum ReaderEvent {
    /// A frame.
    Frame(Frame),
    /// The buffer had no room, in frames or in bytes, and `dropped` frames were lost here;
    /// whatever they carried must be recovered another way (resubscribe, backfill). While the
    /// byte budget stays full, one gap can be reported as several of these.
    Overflow {
        /// How many frames were lost.
        dropped: u64,
    },
    /// The socket closed; a close frame, if the peer sent one, came just before.
    Closed,
    /// Reading failed and the socket is unusable.
    Failed(tokio_websockets::Error),
}

impl fmt::Debug for ReaderEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(frame) => f.debug_tuple("Frame").field(frame).finish(),
            Self::Overflow { dropped } => f
                .debug_struct("Overflow")
                .field("dropped", dropped)
                .finish(),
            Self::Closed => f.write_str("Closed"),
            Self::Failed(err) => f.debug_tuple("Failed").field(&ReadFailure(err)).finish(),
        }
    }
}

/// A read error for `Debug`. Only variants that cannot hold a host show their contents; an I/O
/// error shows its kind alone, since tokio-rustls carries TLS errors inside one.
struct ReadFailure<'a>(&'a tokio_websockets::Error);

impl fmt::Debug for ReadFailure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            tokio_websockets::Error::AlreadyClosed
            | tokio_websockets::Error::Protocol(_)
            | tokio_websockets::Error::PayloadTooLong { .. } => fmt::Debug::fmt(self.0, f),
            tokio_websockets::Error::Io(err) => f.debug_tuple("Io").field(&err.kind()).finish(),
            tokio_websockets::Error::Rustls(_) => f.debug_tuple("Rustls").finish_non_exhaustive(),
            _ => f.debug_tuple("Error").finish_non_exhaustive(),
        }
    }
}

/// What a [`Reader`] has read and dropped so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReaderStats {
    /// Frames read from the socket.
    pub received: u64,
    /// Frames dropped because the buffer was full.
    pub dropped: u64,
}

#[derive(Debug, Default)]
struct Counters {
    received: AtomicU64,
    dropped: AtomicU64,
    /// Payload bytes of the frames in the buffer.
    buffered: AtomicUsize,
}

/// The local address of `stream`'s connection, if the OS still has it: what
/// [`Reader::spawn_with_local`] tells a recording tap.
#[must_use]
pub fn local_addr(stream: &WsStream) -> Option<SocketAddr> {
    let tcp = match stream.get_ref() {
        MaybeTlsStream::Plain(tcp) => tcp,
        MaybeTlsStream::Rustls(tls) => tls.get_ref().0,
    };
    tcp.local_addr().ok()
}

/// The reading task of one socket and the consumer's end of its buffer. Dropping it stops the
/// task.
#[derive(Debug)]
pub struct Reader {
    events: mpsc::Receiver<ReaderEvent>,
    counters: Arc<Counters>,
    task: JoinHandle<()>,
    /// The reader's clock, for the recording tap's hook.
    clock: Arc<dyn Clock>,
}

impl Reader {
    /// Starts reading `stream` (the read half of a socket) into a buffer within `limits`,
    /// stamping each frame with `clock`'s time on receipt. Must be called inside a tokio runtime.
    #[must_use]
    pub fn spawn<S>(stream: S, clock: Arc<dyn Clock>, limits: ReaderLimits) -> Self
    where
        S: Stream<Item = Result<Message, tokio_websockets::Error>> + Send + Unpin + 'static,
    {
        Self::spawn_with_local(stream, None, clock, limits)
    }

    /// As [`Reader::spawn`], for a connection whose local end is `local` ([`local_addr`]): a
    /// recording tap is told it, so a test can tell which of its server's sockets this reader
    /// reads.
    #[must_use]
    pub fn spawn_with_local<S>(
        stream: S,
        local: Option<SocketAddr>,
        clock: Arc<dyn Clock>,
        limits: ReaderLimits,
    ) -> Self
    where
        S: Stream<Item = Result<Message, tokio_websockets::Error>> + Send + Unpin + 'static,
    {
        let (events_tx, events) = mpsc::channel(limits.frames.get().min(MAX_READER_BUFFER));
        let counters = Arc::new(Counters::default());
        let buffer = Buffer {
            events: events_tx,
            counters: Arc::clone(&counters),
            byte_limit: limits.bytes,
        };
        let task = tokio::spawn(read(stream, local, buffer, Arc::clone(&clock)));
        Self {
            events,
            counters,
            task,
            clock,
        }
    }

    /// The next event, or `None` once the reader has ended and every event was taken.
    pub async fn recv(&mut self) -> Option<ReaderEvent> {
        let event = self.events.recv().await;
        if let Some(ReaderEvent::Frame(frame)) = &event {
            self.counters
                .buffered
                .fetch_sub(frame.message.as_payload().len(), Ordering::Relaxed);
            crate::tap::report_taken(&self.clock);
        }
        event
    }

    /// What the reader has read and dropped so far.
    #[must_use]
    pub fn stats(&self) -> ReaderStats {
        ReaderStats {
            received: self.counters.received.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The consumer dropped its end of the buffer.
struct Gone;

/// The reader task's end of the buffer.
struct Buffer {
    events: mpsc::Sender<ReaderEvent>,
    counters: Arc<Counters>,
    byte_limit: usize,
}

impl Buffer {
    /// Puts `frame` in the buffer after any unreported overflow, or drops and counts it.
    fn offer(&self, unreported: &mut u64, frame: Frame) -> Result<(), Gone> {
        if *unreported > 0 {
            match self.events.try_send(ReaderEvent::Overflow {
                dropped: *unreported,
            }) {
                Ok(()) => *unreported = 0,
                Err(TrySendError::Full(_)) => {
                    self.drop_one(unreported);
                    return Ok(());
                }
                Err(TrySendError::Closed(_)) => return Err(Gone),
            }
        }
        let size = frame.message.as_payload().len();
        let buffered = self.counters.buffered.load(Ordering::Relaxed);
        if buffered > 0 && buffered.saturating_add(size) > self.byte_limit {
            self.drop_one(unreported);
            return Ok(());
        }
        // Counted before the send, so the consumer never takes off more than was put on.
        self.counters.buffered.fetch_add(size, Ordering::Relaxed);
        match self.events.try_send(ReaderEvent::Frame(frame)) {
            Ok(()) => Ok(()),
            Err(full_or_closed) => {
                self.counters.buffered.fetch_sub(size, Ordering::Relaxed);
                match full_or_closed {
                    TrySendError::Full(_) => {
                        self.drop_one(unreported);
                        Ok(())
                    }
                    TrySendError::Closed(_) => Err(Gone),
                }
            }
        }
    }

    fn drop_one(&self, unreported: &mut u64) {
        *unreported = unreported.saturating_add(1);
        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// The reader task: reads every frame as it comes, never waiting for the consumer, and reports
/// what it had to drop as soon as the buffer has a free slot again.
async fn read<S>(mut stream: S, local: Option<SocketAddr>, buffer: Buffer, clock: Arc<dyn Clock>)
where
    S: Stream<Item = Result<Message, tokio_websockets::Error>> + Unpin,
{
    let mut unreported: u64 = 0;
    let socket = crate::tap::next_socket();
    if let Some(local) = local {
        crate::tap::report_socket(&clock, socket, local);
    }
    let end = loop {
        tokio::select! {
            biased;
            permit = buffer.events.reserve(), if unreported > 0 => match permit {
                Ok(permit) => {
                    permit.send(ReaderEvent::Overflow { dropped: unreported });
                    unreported = 0;
                }
                Err(_) => return,
            },
            next = stream.next() => {
                let received_at = clock.now();
                match next {
                    Some(Ok(message)) => {
                        buffer.counters.received.fetch_add(1, Ordering::Relaxed);
                        let frame = Frame { received_at, message };
                        crate::tap::report_frame(&clock, socket, &frame);
                        let dropped = buffer.counters.dropped.load(Ordering::Relaxed);
                        if buffer.offer(&mut unreported, frame).is_err() {
                            return;
                        }
                        let now_dropped = buffer.counters.dropped.load(Ordering::Relaxed);
                        crate::tap::report_reader_drops(&clock, now_dropped.saturating_sub(dropped));
                    }
                    Some(Err(err)) => break ReaderEvent::Failed(err),
                    None => break ReaderEvent::Closed,
                }
            }
        }
    };
    // Nothing is left to read: let the socket go now rather than after a slow consumer, then
    // wait for room for the last events.
    drop(stream);
    if unreported > 0 {
        let overflow = ReaderEvent::Overflow {
            dropped: unreported,
        };
        if buffer.events.send(overflow).await.is_err() {
            return;
        }
    }
    match buffer.events.send(end).await {
        // Delivered, or the consumer is gone and nobody is left to tell.
        Ok(()) | Err(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use polyzing_testkit::clock::ManualClock;
    use rustls::CertificateError;
    use rustls::pki_types::ServerName;
    use tokio_websockets::upgrade;

    use super::*;

    /// A host whose first label is a credential, as some keyed RPC providers issue.
    const HOST: &str = "hostcred0451.rpc.example";

    /// The error a certificate for another name gets: it names the host it expected.
    fn name_mismatch() -> rustls::Error {
        rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext {
            expected: ServerName::try_from(HOST.to_owned()).unwrap(),
            presented: vec![HOST.replace("hostcred0451", "other")],
        })
    }

    fn shown(err: &WsError) -> [String; 3] {
        [err.to_string(), format!("{err:?}"), format!("{err:#?}")]
    }

    #[test]
    fn a_failed_tls_handshake_never_shows_the_host() {
        let failures = [
            WsError::Connect(tokio_websockets::Error::Rustls(name_mismatch())),
            WsError::Connect(tokio_websockets::Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                name_mismatch(),
            ))),
            WsError::Down {
                failures: 20,
                last: Box::new(WsError::Connect(tokio_websockets::Error::Rustls(
                    name_mismatch(),
                ))),
            },
        ];
        for err in failures {
            for shown in shown(&err) {
                assert!(!shown.contains("hostcred0451"), "{shown}");
            }
            assert!(err.to_string().contains("TLS"), "{err}");
        }
    }

    #[test]
    fn a_failed_connect_still_says_what_failed() {
        let cases = [
            (
                tokio_websockets::Error::Io(io::ErrorKind::ConnectionRefused.into()),
                "connecting failed: connection refused",
            ),
            (
                tokio_websockets::Error::CannotResolveHost,
                "connecting failed: the name did not resolve",
            ),
            (
                tokio_websockets::Error::Upgrade(upgrade::Error::DidNotSwitchProtocols(401)),
                "connecting failed: the upgrade was answered with status 401",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(WsError::Connect(err).to_string(), expected);
        }
    }

    #[test]
    fn a_failed_read_never_shows_tls_details() {
        let failures = [
            ReaderEvent::Failed(tokio_websockets::Error::Rustls(name_mismatch())),
            ReaderEvent::Failed(tokio_websockets::Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                name_mismatch(),
            ))),
        ];
        for event in failures {
            for shown in [format!("{event:?}"), format!("{event:#?}")] {
                assert!(!shown.contains("hostcred0451"), "{shown}");
                assert!(!shown.contains("other.rpc"), "{shown}");
                assert!(shown.starts_with("Failed("), "{shown}");
            }
        }
    }

    #[test]
    fn a_reader_event_still_says_what_happened() {
        let cases = [
            (
                ReaderEvent::Failed(tokio_websockets::Error::PayloadTooLong { len: 9, max_len: 8 }),
                "Failed(PayloadTooLong { len: 9, max_len: 8 })",
            ),
            (
                ReaderEvent::Failed(tokio_websockets::Error::Io(
                    io::ErrorKind::ConnectionReset.into(),
                )),
                "Failed(Io(ConnectionReset))",
            ),
            (
                ReaderEvent::Failed(tokio_websockets::Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    name_mismatch(),
                ))),
                "Failed(Io(InvalidData))",
            ),
            (
                ReaderEvent::Failed(tokio_websockets::Error::Rustls(name_mismatch())),
                "Failed(Rustls(..))",
            ),
            (
                ReaderEvent::Failed(tokio_websockets::Error::AlreadyClosed),
                "Failed(AlreadyClosed)",
            ),
            (
                ReaderEvent::Overflow { dropped: 3 },
                "Overflow { dropped: 3 }",
            ),
            (ReaderEvent::Closed, "Closed"),
        ];
        for (event, expected) in cases {
            assert_eq!(format!("{event:?}"), expected);
        }
    }

    #[test]
    fn a_connector_never_shows_the_hosts_it_paces() {
        let clock = ManualClock::new(UtcMillis::from_millis(1_700_000_000_000));
        let connector = WsConnector::new(Arc::new(clock)).unwrap();
        connector.stagger.try_turn(HOST).unwrap();
        let shown = format!("{connector:?}");
        assert!(!shown.contains("hostcred0451"), "{shown}");
    }
}
