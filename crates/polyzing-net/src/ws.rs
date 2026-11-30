//! WebSocket connects with retry and staggering, and the reader task that stamps frames on receipt
//! into a bounded buffer and never awaits its consumer (A §3.9, §3.11).
//!
//! [`connect_with_retry`] retries a failed connect with full-jitter backoff, and starts connects
//! to one host at least [`STAGGER`] apart, retries included, so a burst of shard sockets does not
//! meet a CDN's handshake resets all at once. Messages are capped at [`MAX_MESSAGE_BYTES`].
//!
//! A [`Reader`] owns the read half of a socket. Its task stamps every frame with the clock's time
//! as it arrives and offers it to a bounded buffer without waiting: when the buffer is full the
//! frame is dropped and counted, and the consumer later sees one [`ReaderEvent::Overflow`] where
//! the gap is. Staleness measured on receipt times therefore shows a slow consumer as
//! backpressure, never as a stale provider, and the socket keeps answering pings.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use polyzing_core::clock::{Clock, UtcMillis};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinHandle;
use tokio_websockets::{ClientBuilder, Limits, MaybeTlsStream, Message, WebSocketStream};
use url::Url;

use crate::backoff::Backoff;
use crate::tls::{TlsError, ensure_provider};

/// The largest message a provider may send; larger ones fail the read (A §3.6).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// The least time between the starts of two connects to one host (A §3.11).
pub const STAGGER: Duration = Duration::from_millis(500);

/// How long one connect may take: TCP, TLS and the upgrade.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest [`Reader`] buffer, in frames; a larger request gets this.
pub const MAX_READER_BUFFER: usize = 1 << 16;

/// A connected WebSocket.
pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Why a connect failed.
#[derive(Debug, thiserror::Error)]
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
    /// The URL could not be used as a request target.
    #[error("the URL cannot be connected to: {0}")]
    InvalidUrl(String),
    /// One connect failed: DNS, TCP, TLS or the upgrade.
    #[error("connecting failed: {0}")]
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

/// Connects WebSockets: one TLS configuration for every socket, and the stagger per host.
/// Share one per process.
#[derive(Debug)]
pub struct WsConnector {
    tls: tokio_websockets::Connector,
    clock: Arc<dyn Clock>,
    /// When the next connect to each host may start; entries in the past are pruned.
    next_start: Mutex<HashMap<String, UtcMillis>>,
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
        Ok(Self {
            tls,
            clock,
            next_start: Mutex::new(HashMap::new()),
        })
    }

    /// Waits until a connect to `host` may start, and reserves the next start after it.
    async fn wait_turn(&self, host: &str) {
        let now = self.clock.now();
        let start = {
            let mut next_start = self
                .next_start
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            next_start.retain(|_, next| *next > now);
            let next = next_start.entry(host.to_owned()).or_insert(now);
            let start = (*next).max(now);
            *next = start.saturating_add(STAGGER);
            start
        };
        self.clock.sleep_until(start).await;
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
    let host = match (url.host_str(), url.port_or_known_default()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        _ => return Err(WsError::InvalidUrl("no host".to_owned())),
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
        connector.wait_turn(&host).await;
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
        tracing::debug!(%host, error = %failed, attempt = backoff.failures(), "retrying a failed connect");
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
#[derive(Debug)]
pub enum ReaderEvent {
    /// A frame.
    Frame(Frame),
    /// The buffer was full and `dropped` frames were lost here; whatever they carried must be
    /// recovered another way (resubscribe, backfill).
    Overflow {
        /// How many frames were lost.
        dropped: u64,
    },
    /// The socket closed; a close frame, if the peer sent one, came just before.
    Closed,
    /// Reading failed and the socket is unusable.
    Failed(tokio_websockets::Error),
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
}

/// The reading task of one socket and the consumer's end of its buffer. Dropping it stops the
/// task.
#[derive(Debug)]
pub struct Reader {
    events: mpsc::Receiver<ReaderEvent>,
    counters: Arc<Counters>,
    task: JoinHandle<()>,
}

impl Reader {
    /// Starts reading `stream` (the read half of a socket) into a buffer of `buffer` frames,
    /// at most [`MAX_READER_BUFFER`], stamping each frame with `clock`'s time on receipt.
    /// Must be called inside a tokio runtime.
    #[must_use]
    pub fn spawn<S>(stream: S, clock: Arc<dyn Clock>, buffer: NonZeroUsize) -> Self
    where
        S: Stream<Item = Result<Message, tokio_websockets::Error>> + Send + Unpin + 'static,
    {
        let (events_tx, events) = mpsc::channel(buffer.get().min(MAX_READER_BUFFER));
        let counters = Arc::new(Counters::default());
        let task = tokio::spawn(read(stream, events_tx, clock, Arc::clone(&counters)));
        Self {
            events,
            counters,
            task,
        }
    }

    /// The next event, or `None` once the reader has ended and every event was taken.
    pub async fn recv(&mut self) -> Option<ReaderEvent> {
        self.events.recv().await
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

/// The reader task: reads every frame as it comes, never waiting for the consumer, and reports
/// what it had to drop as soon as the buffer has room again.
async fn read<S>(
    mut stream: S,
    events: mpsc::Sender<ReaderEvent>,
    clock: Arc<dyn Clock>,
    counters: Arc<Counters>,
) where
    S: Stream<Item = Result<Message, tokio_websockets::Error>> + Unpin,
{
    let mut unreported: u64 = 0;
    let end = loop {
        tokio::select! {
            biased;
            permit = events.reserve(), if unreported > 0 => match permit {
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
                        counters.received.fetch_add(1, Ordering::Relaxed);
                        let frame = ReaderEvent::Frame(Frame { received_at, message });
                        if offer(&events, &mut unreported, &counters, frame).is_err() {
                            return;
                        }
                    }
                    Some(Err(err)) => break ReaderEvent::Failed(err),
                    None => break ReaderEvent::Closed,
                }
            }
        }
    };
    // Nothing is left to read, so waiting for the consumer now delays nothing.
    if unreported > 0 {
        let overflow = ReaderEvent::Overflow {
            dropped: unreported,
        };
        if events.send(overflow).await.is_err() {
            return;
        }
    }
    match events.send(end).await {
        // Delivered, or the consumer is gone and nobody is left to tell.
        Ok(()) | Err(_) => {}
    }
}

/// Puts `event` in the buffer after any unreported overflow, or drops and counts it.
fn offer(
    events: &mpsc::Sender<ReaderEvent>,
    unreported: &mut u64,
    counters: &Counters,
    event: ReaderEvent,
) -> Result<(), Gone> {
    if *unreported > 0 {
        match events.try_send(ReaderEvent::Overflow {
            dropped: *unreported,
        }) {
            Ok(()) => *unreported = 0,
            Err(TrySendError::Full(_)) => {
                drop_one(unreported, counters);
                return Ok(());
            }
            Err(TrySendError::Closed(_)) => return Err(Gone),
        }
    }
    match events.try_send(event) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(_)) => {
            drop_one(unreported, counters);
            Ok(())
        }
        Err(TrySendError::Closed(_)) => Err(Gone),
    }
}

fn drop_one(unreported: &mut u64, counters: &Counters) {
    *unreported = unreported.saturating_add(1);
    counters.dropped.fetch_add(1, Ordering::Relaxed);
}
