//! The recording tap and the recording format of `polyzing record` (milestone 2).
//!
//! [`install`] puts one [`Tap`] in a process-wide slot until its [`TapGuard`] drops. Hooks in
//! [`crate::http::HttpClient::send`] and the [`crate::ws::Reader`] task report every request a
//! Polymarket or RPC client starts, every exchange it finishes, every text or close frame a reader
//! receives and every frame a reader's buffer drops, but only for clients running on the tap's own
//! clock ([`Tap::clock`], compared by pointer). Every component of one app shares the `Clock` its
//! `Deps` carry, while another app in the same process (a test running beside the recording) has
//! its own, so a tap records exactly one app and never a neighbour's traffic. Discord and egress
//! clients are never reported: their requests carry bot and webhook tokens and users' URLs.
//!
//! The hooks never wait for the tap. With no tap installed they read one atomic flag and return;
//! otherwise they read the slot, which only [`install`] and the guard write, and hand the tap
//! borrowed views, so the tap decides whether a report fits before it copies anything. A [`Tap`]
//! must not block either: the recorder offers each report to a buffer bounded in reports and in
//! bytes and counts what does not fit.
//!
//! A reported URL can carry a provider's key, in its host, path or query. A tap writes none of
//! it for RPC, and only the path and query of Polymarket URLs, never a host.
//!
//! [`frame_progress`] counts the frames the tapped app's readers received and those their
//! consumers took (or the readers dropped), so a test or a replay can tell when the app has taken
//! every frame it was sent. A consumer applies a frame it took before it waits on anything again,
//! its clock included.
//!
//! The format: a recording is a directory of [`HTTP_FILE`] and [`WS_FILE`] (one JSON entry a line, in
//! arrival order), [`ALERTS_FILE`] (the alerts of the recording's rules, sorted) and
//! [`MANIFEST_FILE`], written last through a rename, so a directory without one is an incomplete
//! recording. Every entry carries `t`, the milliseconds since the manifest's `started_at` on the
//! recording's clock, so a replay starts a `ManualClock` at `started_at` and moves it to each entry's
//! time. The app's own timers run on that clock too (the CLOB shard observes quiet books again
//! every second, and an observation is never older than the one before it), so a replay is
//! faithful only when they fire between the same frames as when recorded: the replay waits, by
//! [`frame_progress`], until the app has taken every frame it pushed before it moves the clock,
//! and moves it at most 1 s at a time. Frames a reader's buffer dropped are still in [`WS_FILE`], since the tap sees a frame before
//! the buffer does: [`Drops::reader`] counts them and the recording is then truncated, as it is
//! when the tap's own buffer drops a report, when the size limit leaves entries out, or when a
//! body that could not be redacted is left out ([`HttpEntry::body_omitted`]). [`load`] reads a
//! recording back, strictly: unknown fields are refused, and each file must hold the entries and
//! bytes its manifest says.

use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::alert::AlertTransition;
use polyzing_core::event::fact::FactKey;
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::http::{ClientKind, HttpError, Response, TransportError};
use crate::ws::Frame;

/// What a tap is told about the clients running on its clock. Implementations must return at
/// once: they run inside the clients' sends and the readers' tasks. Every view borrows the
/// client's own data; a tap copies what it keeps.
pub trait Tap: Send + Sync {
    /// The clock whose clients this tap records.
    fn clock(&self) -> &Arc<dyn Clock>;

    /// A Polymarket or RPC client starts sending a request, after any budget wait.
    fn request(&self, request: &TappedRequest<'_>);

    /// One finished HTTP exchange of a Polymarket or RPC client.
    fn http(&self, exchange: &TappedHttp<'_>);

    /// One text or close frame a socket reader received.
    fn frame(&self, frame: &TappedFrame<'_>);

    /// A socket reader that was told its connection's local address `local` starts: its frames
    /// come as [`TappedFrame::socket`] `socket`, and before this call none do. A test's server
    /// sees `local` as its peer's address, so it can tell which of its sockets the reader reads.
    fn socket(&self, _socket: u64, _local: SocketAddr) {}

    /// A socket reader's buffer had no room for `dropped` frames it had received.
    fn reader_dropped(&self, dropped: u64);
}

/// A request as a client starts sending it. It carries no time: a tap that orders requests by
/// time reads its clock under its own lock, as the budget does. `Debug` hides the URL: an RPC URL
/// can carry a key.
pub struct TappedRequest<'a> {
    /// Whether an RPC client sends it; otherwise a Polymarket one does.
    pub rpc: bool,
    /// The URL, which may carry a key.
    pub url: &'a Url,
}

impl fmt::Debug for TappedRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TappedRequest")
            .field("rpc", &self.rpc)
            .finish_non_exhaustive()
    }
}

/// One HTTP exchange as a client saw it. `Debug` shows neither the URL nor the bodies: an RPC URL
/// can carry a key.
pub struct TappedHttp<'a> {
    /// When the answer, or the failure, arrived on the client's clock.
    pub at: UtcMillis,
    /// Whether an RPC client sent it; otherwise a Polymarket one did.
    pub rpc: bool,
    /// The method.
    pub method: &'a str,
    /// The URL, which may carry a key: never written for RPC, never its host.
    pub url: &'a Url,
    /// The request body, for JSON-RPC calls.
    pub request_body: Option<&'a [u8]>,
    /// How it ended.
    pub outcome: TappedOutcome<'a>,
}

impl TappedHttp<'_> {
    /// The bytes a copy of this exchange holds: what a tap's buffer is charged for it.
    #[must_use]
    pub fn size(&self) -> usize {
        let response = match &self.outcome {
            TappedOutcome::Response {
                retry_after,
                content_type,
                body,
                ..
            } => retry_after
                .map_or(0, str::len)
                .saturating_add(content_type.map_or(0, str::len))
                .saturating_add(body.len()),
            TappedOutcome::Reset | TappedOutcome::Timeout | TappedOutcome::Failed => 0,
        };
        self.method
            .len()
            .saturating_add(self.url.as_str().len())
            .saturating_add(self.request_body.map_or(0, <[u8]>::len))
            .saturating_add(response)
    }
}

impl fmt::Debug for TappedHttp<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TappedHttp")
            .field("at", &self.at)
            .field("rpc", &self.rpc)
            .field("method", &self.method)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// How a tapped exchange ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TappedOutcome<'a> {
    /// A response.
    Response {
        /// The status.
        status: u16,
        /// The `Retry-After` header, when sent.
        retry_after: Option<&'a str>,
        /// The `Content-Type` header, when sent.
        content_type: Option<&'a str>,
        /// The body.
        body: &'a [u8],
    },
    /// The connection closed before a response.
    Reset,
    /// No complete response within the client's total timeout.
    Timeout,
    /// Anything else: refused, backing off, unreachable, too large.
    Failed,
}

impl fmt::Debug for TappedOutcome<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response { status, .. } => f
                .debug_struct("Response")
                .field("status", status)
                .finish_non_exhaustive(),
            Self::Reset => f.write_str("Reset"),
            Self::Timeout => f.write_str("Timeout"),
            Self::Failed => f.write_str("Failed"),
        }
    }
}

/// One frame a reader received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TappedFrame<'a> {
    /// When it arrived, on the reader's clock.
    pub at: UtcMillis,
    /// Which socket it came from: a number unique within the process, so a close frame, which
    /// says nothing of its socket, can be told apart.
    pub socket: u64,
    /// What it held.
    pub payload: TappedPayload<'a>,
}

impl TappedFrame<'_> {
    /// The bytes a copy of this frame holds: what a tap's buffer is charged for it.
    #[must_use]
    pub const fn size(&self) -> usize {
        match self.payload {
            TappedPayload::Text(text) => text.len(),
            TappedPayload::Close(_) => 0,
        }
    }
}

/// What a tapped frame held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TappedPayload<'a> {
    /// A text frame.
    Text(&'a str),
    /// A close frame and its code, when it had one.
    Close(Option<u16>),
}

/// Another tap is installed already.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a recording tap is installed already")]
pub struct AlreadyInstalled;

/// The installed tap: dropping it uninstalls the tap.
#[must_use = "the tap is uninstalled when the guard drops"]
pub struct TapGuard(());

impl fmt::Debug for TapGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TapGuard")
    }
}

impl Drop for TapGuard {
    fn drop(&mut self) {
        let mut slot = SLOT.write().unwrap_or_else(PoisonError::into_inner);
        INSTALLED.store(false, Ordering::Release);
        *slot = None;
    }
}

/// Whether a tap is installed: the hooks' only cost while none is. Set and cleared under the
/// slot's write lock, so a hook that sees it set finds the slot filled or, during an uninstall,
/// empty.
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// The installed tap. Written only by [`install`] and [`TapGuard`]'s drop.
static SLOT: RwLock<Option<Arc<dyn Tap>>> = RwLock::new(None);

/// Installs `tap` until the returned guard drops.
///
/// # Errors
///
/// [`AlreadyInstalled`] while another tap's guard lives.
pub fn install(tap: Arc<dyn Tap>) -> Result<TapGuard, AlreadyInstalled> {
    let mut slot = SLOT.write().unwrap_or_else(PoisonError::into_inner);
    if slot.is_some() {
        return Err(AlreadyInstalled);
    }
    RECEIVED.store(0, Ordering::Release);
    SETTLED.store(0, Ordering::Release);
    *slot = Some(tap);
    INSTALLED.store(true, Ordering::Release);
    Ok(TapGuard(()))
}

/// The installed tap, when it records clients on `clock`.
fn tap_for(clock: &Arc<dyn Clock>) -> Option<Arc<dyn Tap>> {
    if !INSTALLED.load(Ordering::Acquire) {
        return None;
    }
    let slot = SLOT.read().unwrap_or_else(PoisonError::into_inner);
    slot.as_ref()
        .filter(|tap| same_clock(tap.clock(), clock))
        .map(Arc::clone)
}

/// Whether `a` and `b` are one clock: the same allocation, whatever vtable each pointer carries.
fn same_clock(a: &Arc<dyn Clock>, b: &Arc<dyn Clock>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

/// Whether a client of `kind` is recorded: an RPC client, a Polymarket one, or neither.
const fn recorded_as_rpc(kind: &ClientKind) -> Option<bool> {
    match kind {
        ClientKind::Polymarket => Some(false),
        ClientKind::Rpc => Some(true),
        ClientKind::Egress(_) | ClientKind::Discord(_) => None,
    }
}

/// The hook at the start of [`crate::http::HttpClient::send`]: reports a Polymarket or RPC
/// request to the tap of `clock`, if one is installed.
pub(crate) fn report_send(clock: &Arc<dyn Clock>, kind: &ClientKind, url: &Url) {
    let Some(rpc) = recorded_as_rpc(kind) else {
        return;
    };
    let Some(tap) = tap_for(clock) else {
        return;
    };
    tap.request(&TappedRequest { rpc, url });
}

/// The hook at the end of [`crate::http::HttpClient::send`]: reports a Polymarket or RPC
/// exchange to the tap of `clock`, if one is installed.
pub(crate) fn report_http(
    clock: &Arc<dyn Clock>,
    kind: &ClientKind,
    method: &Method,
    url: &Url,
    body: Option<&[u8]>,
    sent: &Result<Response, HttpError>,
) {
    let Some(rpc) = recorded_as_rpc(kind) else {
        return;
    };
    let Some(tap) = tap_for(clock) else {
        return;
    };
    let outcome = match sent {
        Ok(response) => TappedOutcome::Response {
            status: response.status.as_u16(),
            retry_after: header(response, &RETRY_AFTER),
            content_type: header(response, &CONTENT_TYPE),
            body: &response.body,
        },
        Err(HttpError::Timeout(_)) => TappedOutcome::Timeout,
        Err(HttpError::Transport(TransportError::Reset)) => TappedOutcome::Reset,
        Err(_) => TappedOutcome::Failed,
    };
    tap.http(&TappedHttp {
        at: clock.now(),
        rpc,
        method: method.as_str(),
        url,
        request_body: body,
        outcome,
    });
}

fn header<'a>(response: &'a Response, name: &reqwest::header::HeaderName) -> Option<&'a str> {
    response
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
}

/// The hook in the [`crate::ws::Reader`] task: reports a text or close frame to the tap of
/// `clock`, if one is installed. Pings, pongs and binary frames carry no data a replay needs.
pub(crate) fn report_frame(clock: &Arc<dyn Clock>, socket: u64, frame: &Frame) {
    let Some(tap) = tap_for(clock) else {
        return;
    };
    RECEIVED.fetch_add(1, Ordering::AcqRel);
    let payload = if let Some(text) = frame.message.as_text() {
        TappedPayload::Text(text)
    } else if frame.message.is_close() {
        TappedPayload::Close(frame.message.as_close().map(|(code, _)| u16::from(code)))
    } else {
        return;
    };
    tap.frame(&TappedFrame {
        at: frame.received_at,
        socket,
        payload,
    });
}

/// The hook as a [`crate::ws::Reader`] task told its connection's local address starts: reports
/// the address to the tap of `clock`, if one is installed.
pub(crate) fn report_socket(clock: &Arc<dyn Clock>, socket: u64, local: SocketAddr) {
    if let Some(tap) = tap_for(clock) {
        tap.socket(socket, local);
    }
}

/// The hook after the [`crate::ws::Reader`] task offers a frame to its buffer: reports the frames
/// the buffer dropped, if any, to the tap of `clock`.
pub(crate) fn report_reader_drops(clock: &Arc<dyn Clock>, dropped: u64) {
    if dropped == 0 {
        return;
    }
    if let Some(tap) = tap_for(clock) {
        SETTLED.fetch_add(dropped, Ordering::AcqRel);
        tap.reader_dropped(dropped);
    }
}

/// The hook in [`crate::ws::Reader::recv`]: counts a frame its consumer took, if the tap of
/// `clock` is installed.
pub(crate) fn report_taken(clock: &Arc<dyn Clock>) {
    if tap_for(clock).is_some() {
        SETTLED.fetch_add(1, Ordering::AcqRel);
    }
}

/// Frames the tapped app's readers received since the tap was installed.
static RECEIVED: AtomicU64 = AtomicU64::new(0);

/// Of those, the frames their consumers took or their buffers dropped.
static SETTLED: AtomicU64 = AtomicU64::new(0);

/// How far the tapped app's socket consumers are behind its readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameProgress {
    /// Frames the readers received since the tap was installed, pings and pongs included.
    pub received: u64,
    /// Of those, the frames the consumers took or the readers' buffers dropped.
    pub settled: u64,
}

impl FrameProgress {
    /// Whether every frame received so far was taken or dropped.
    #[must_use]
    pub const fn caught_up(&self) -> bool {
        self.settled >= self.received
    }
}

/// The frames the installed tap's app received and settled so far; zeros before any tap.
#[must_use]
pub fn frame_progress() -> FrameProgress {
    // Settled first: a frame counted received after this read cannot look settled.
    let settled = SETTLED.load(Ordering::Acquire);
    FrameProgress {
        received: RECEIVED.load(Ordering::Acquire),
        settled,
    }
}

/// The last socket number handed out.
static SOCKETS: AtomicU64 = AtomicU64::new(0);

/// A new socket number for [`TappedFrame::socket`]: the reader task takes one as it starts.
pub(crate) fn next_socket() -> u64 {
    SOCKETS.fetch_add(1, Ordering::Relaxed)
}

/// The version of the format below; [`load`] refuses any other.
pub const FORMAT_VERSION: u32 = 1;

/// The manifest, written last.
pub const MANIFEST_FILE: &str = "manifest.json";
/// The HTTP exchanges, one [`HttpEntry`] a line.
pub const HTTP_FILE: &str = "http.jsonl";
/// The socket frames, one [`WsEntry`] a line.
pub const WS_FILE: &str = "ws.jsonl";
/// The alerts the run produced, one [`AlertLine`] a line, sorted.
pub const ALERTS_FILE: &str = "alerts.jsonl";

/// Where an HTTP exchange went: `data_api`, `gamma`, `clob_rest` or `rpc:<label>`, the label being
/// the provider's configured name, never its host.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpSource {
    /// The Data API.
    DataApi,
    /// Gamma.
    Gamma,
    /// The CLOB's REST API.
    ClobRest,
    /// The RPC provider of this label.
    Rpc(String),
}

impl fmt::Display for HttpSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DataApi => f.write_str("data_api"),
            Self::Gamma => f.write_str("gamma"),
            Self::ClobRest => f.write_str("clob_rest"),
            Self::Rpc(label) => write!(f, "rpc:{label}"),
        }
    }
}

/// Text that is not an [`HttpSource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("not an HTTP source: expected data_api, gamma, clob_rest or rpc:<label>")]
pub struct BadSource;

impl FromStr for HttpSource {
    type Err = BadSource;

    fn from_str(text: &str) -> Result<Self, BadSource> {
        match text {
            "data_api" => Ok(Self::DataApi),
            "gamma" => Ok(Self::Gamma),
            "clob_rest" => Ok(Self::ClobRest),
            _ => match text.strip_prefix("rpc:") {
                Some(label) if !label.is_empty() => Ok(Self::Rpc(label.to_owned())),
                _ => Err(BadSource),
            },
        }
    }
}

impl Serialize for HttpSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HttpSource {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// How an exchange ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpOutcome {
    /// A response: status, the two headers kept, and the body.
    Response,
    /// The connection closed before a response.
    Reset,
    /// No complete response within the client's timeout.
    Timeout,
    /// Refused or unreachable before a response.
    Failed,
}

/// One JSON-RPC call of a request: its method and params, never its id.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcCall {
    /// The method, such as `eth_getLogs`.
    pub method: String,
    /// The params.
    pub params: Value,
}

/// One HTTP exchange. Polymarket entries carry the path and query; RPC entries carry the calls
/// of the request body instead, since the RPC URL is where a provider's key lives.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpEntry {
    /// The entry's place in its file, from 0.
    pub seq: u64,
    /// Milliseconds since the recording started, when the answer arrived.
    pub t: u64,
    /// Where it went.
    pub source: HttpSource,
    /// The method.
    pub method: String,
    /// The path, for Polymarket entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The query pairs in order, for Polymarket entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<(String, String)>,
    /// The JSON-RPC calls, for RPC entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rpc: Vec<RpcCall>,
    /// How it ended.
    pub outcome: HttpOutcome,
    /// The response's status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The response's `Retry-After` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<String>,
    /// The response's `Content-Type` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// The response body as UTF-8 text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The response body in standard base64, when it is not UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    /// The response had a body that was left out because it could not be cleared of what a
    /// recording must not hold: a Data API body that is not well-formed JSON or not UTF-8, whose
    /// profile fields cannot be redacted, or an RPC body that is not UTF-8, which cannot be
    /// searched for the provider's key. Counted in [`Drops::uncleared`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body_omitted: bool,
}

impl HttpEntry {
    /// The response body's bytes, if it had one.
    ///
    /// # Errors
    ///
    /// [`BadBase64`] when `body_b64` is not standard base64.
    pub fn body_bytes(&self) -> Result<Option<Vec<u8>>, BadBase64> {
        match (&self.body, &self.body_b64) {
            (Some(text), _) => Ok(Some(text.clone().into_bytes())),
            (None, Some(encoded)) => base64_decode(encoded).map(Some),
            (None, None) => Ok(None),
        }
    }
}

/// Which socket a frame came from, by its content: JSON-RPC frames are `rpc`, CLOB events and
/// its `PONG` are `clob`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsSource {
    /// The CLOB market channel.
    Clob,
    /// An RPC provider's socket.
    Rpc,
}

/// What a frame was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsKind {
    /// A text frame; `data` holds it.
    Text,
    /// A close frame; `code` holds its code, when it had one.
    Close,
}

/// One socket frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsEntry {
    /// The entry's place in its file, from 0.
    pub seq: u64,
    /// Milliseconds since the recording started, when the frame arrived.
    pub t: u64,
    /// Which socket it came from.
    pub source: WsSource,
    /// What it was.
    pub kind: WsKind,
    /// The text, byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// The close code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u16>,
}

/// One alert of a recording's rule: what fired and the evidence it fired on, never an id. A
/// detector edge's fact key drops its rule id. The evidence comes from the firing transition's
/// facts; an alert's facts hold no log index, so a transaction is its finest chain evidence.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertLine {
    /// The rule's name.
    pub rule: String,
    /// The rule's trigger kind, such as `book.price_move`.
    pub kind: String,
    /// The fact key.
    pub fact: String,
    /// The wallet it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<String>,
    /// The token it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The market (condition id) it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market: Option<String>,
    /// The transaction it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<String>,
    /// The block of that transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<u64>,
    /// The severity.
    pub severity: String,
    /// The latest transition, such as `alert.fired`.
    pub transition: String,
}

impl AlertLine {
    /// The line of an alert of the rule named `rule` with trigger kind `kind` on `fact`, from
    /// its `first` and `latest` transitions: a detector edge's fact key drops its rule id, the
    /// evidence comes from the first transition's facts, and the severity and transition from the
    /// latest.
    #[must_use]
    pub fn of(
        rule: &str,
        kind: &str,
        fact: &FactKey,
        first: &AlertTransition,
        latest: &AlertTransition,
    ) -> Self {
        let key = fact.as_str();
        let fact = key
            .strip_prefix(&format!("sig:{}:", first.rule_id))
            .map_or_else(|| key.to_owned(), |rest| format!("sig:{rest}"));
        let facts = &first.facts;
        Self {
            rule: rule.to_owned(),
            kind: kind.to_owned(),
            fact,
            wallet: text_fact(facts, "wallet"),
            token: text_fact(facts, "token"),
            market: text_fact(facts, "market"),
            tx: text_fact(facts, "tx"),
            block: facts.get("block").and_then(Value::as_u64),
            severity: latest.severity.as_str().to_owned(),
            transition: latest.kind.type_name().to_owned(),
        }
    }
}

/// The fact `name` when it is text.
fn text_fact(facts: &Map<String, Value>, name: &str) -> Option<String> {
    facts.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// Why a recording stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The duration asked for passed.
    Duration,
    /// SIGINT or SIGTERM.
    Signal,
    /// The files would have gone past the size asked for.
    Size,
    /// A budget family's requests ran a replay of its token bucket dry: more than the app's own
    /// limiter allows. Found after another stop, it still wins.
    Budget,
}

/// What the recording followed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    /// The followed wallets.
    pub wallets: Vec<String>,
    /// The token whose book was watched.
    pub book_token: Option<String>,
    /// Whether new markets and resolutions were watched.
    pub lifecycle: bool,
    /// The large-trade threshold in USD.
    pub large_trade_usd: Option<String>,
}

/// An RPC provider, by label and schemes only: a URL can carry a key anywhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEntry {
    /// The provider's configured name.
    pub label: String,
    /// Its socket endpoint's scheme.
    pub wss: String,
    /// Its HTTP endpoint's scheme.
    pub https: String,
}

/// What one file holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamStats {
    /// The file.
    pub file: String,
    /// Its entries.
    pub count: u64,
    /// Its bytes.
    pub bytes: u64,
}

/// A budget family's requests against its limit, the 25% budget: the busiest 10 s, and whether
/// they ran a replay of the family's token bucket dry. A bucket that starts full lets up to twice
/// the limit through in some 10 s, so `busiest` alone over `limit` is no breach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetWindow {
    /// The family, such as `data_api_trades`.
    pub family: String,
    /// Its limit per 10 s, which is also its bucket's size.
    pub limit: u32,
    /// The most requests started within any 10 s.
    pub busiest: u64,
    /// Whether a request found the bucket empty.
    pub breached: bool,
}

/// What the recording left out, or holds although the app never saw it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Drops {
    /// Reports the tap's buffer had no room for.
    pub tap: u64,
    /// Frames the app's socket readers dropped for want of room: they are in the file, but the
    /// app never consumed them.
    pub reader: u64,
    /// Exchanges and frames of no known source, and text frames that say neither source.
    pub unclassified: u64,
    /// Bodies left out because they could not be cleared ([`HttpEntry::body_omitted`]).
    pub uncleared: u64,
    /// Entries left out once the size limit was reached.
    pub over_size: u64,
}

impl Drops {
    /// Whether the files miss traffic the app saw, or hold frames it did not: anything but
    /// unclassified entries, which are not the recording's traffic.
    #[must_use]
    pub const fn truncate(&self) -> bool {
        self.tap > 0 || self.reader > 0 || self.uncleared > 0 || self.over_size > 0
    }
}

/// The manifest: written last, so its presence marks a complete recording.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// [`FORMAT_VERSION`].
    pub format: u32,
    /// When the recording started, in milliseconds since the Unix epoch; every `t` counts from
    /// here.
    pub started_at: i64,
    /// How long it ran, in milliseconds.
    pub duration_ms: u64,
    /// Why it stopped.
    pub stop: StopReason,
    /// What it followed.
    pub inputs: Inputs,
    /// The RPC providers.
    pub providers: Vec<ProviderEntry>,
    /// Each file's entries and bytes.
    pub streams: Vec<StreamStats>,
    /// Each budget family's busiest window.
    pub budgets: Vec<BudgetWindow>,
    /// What was left out.
    pub drops: Drops,
    /// Whether the files are not the whole traffic the app saw: [`Drops::truncate`].
    pub truncated: bool,
}

/// A recording read back.
#[derive(Clone, Debug, PartialEq)]
pub struct Recording {
    /// The manifest.
    pub manifest: Manifest,
    /// The HTTP exchanges in arrival order.
    pub http: Vec<HttpEntry>,
    /// The socket frames in arrival order.
    pub ws: Vec<WsEntry>,
    /// The alerts, sorted.
    pub alerts: Vec<AlertLine>,
}

/// Why a recording could not be read.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// No manifest: the recording did not finish.
    #[error("{0}: no manifest, so the recording is incomplete")]
    Incomplete(PathBuf),
    /// A file could not be read.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// A line is not a valid entry.
    #[error("{path}:{line}: {source}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// The line, from 1.
        line: usize,
        /// Why.
        #[source]
        source: serde_json::Error,
    },
    /// Another format version.
    #[error("format {0} is not {FORMAT_VERSION}")]
    Format(u32),
    /// A file does not hold the entries and bytes the manifest says: cut short or edited.
    #[error("{0}: not the entries and bytes the manifest says")]
    Mismatch(PathBuf),
}

/// Reads the recording in `dir`. Blocking file I/O.
///
/// # Errors
///
/// [`LoadError`] when the manifest is missing or of another version, a file is unreadable, holds
/// an invalid line, or holds other entries or bytes than the manifest says.
pub fn load(dir: &Path) -> Result<Recording, LoadError> {
    let manifest_path = dir.join(MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Err(LoadError::Incomplete(dir.to_path_buf()));
    }
    let text = read(&manifest_path)?;
    let manifest: Manifest = serde_json::from_str(&text).map_err(|source| LoadError::Parse {
        path: manifest_path.clone(),
        line: 1,
        source,
    })?;
    if manifest.format != FORMAT_VERSION {
        return Err(LoadError::Format(manifest.format));
    }
    let http = stream(&manifest, &dir.join(HTTP_FILE), HTTP_FILE)?;
    let ws = stream(&manifest, &dir.join(WS_FILE), WS_FILE)?;
    let alerts = lines(&dir.join(ALERTS_FILE), &read(&dir.join(ALERTS_FILE))?)?;
    Ok(Recording {
        manifest,
        http,
        ws,
        alerts,
    })
}

/// The entries of the stream file `path`, which must match the manifest's one stats entry of
/// `name`.
fn stream<T: serde::de::DeserializeOwned>(
    manifest: &Manifest,
    path: &Path,
    name: &str,
) -> Result<Vec<T>, LoadError> {
    let text = read(path)?;
    let entries = lines(path, &text)?;
    let mut named = manifest.streams.iter().filter(|stats| stats.file == name);
    let matches = match (named.next(), named.next()) {
        (Some(stats), None) => {
            usize::try_from(stats.count).is_ok_and(|count| count == entries.len())
                && usize::try_from(stats.bytes).is_ok_and(|bytes| bytes == text.len())
        }
        _ => false,
    };
    if matches {
        Ok(entries)
    } else {
        Err(LoadError::Mismatch(path.to_path_buf()))
    }
}

fn read(path: &Path) -> Result<String, LoadError> {
    fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Every line of `text`, the JSON-lines file `path`.
fn lines<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<Vec<T>, LoadError> {
    text.lines()
        .enumerate()
        .map(|(index, line)| {
            serde_json::from_str(line).map_err(|source| LoadError::Parse {
                path: path.to_path_buf(),
                line: index.saturating_add(1),
                source,
            })
        })
        .collect()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` in standard base64 with padding. The crate has no base64 dependency, and bodies that
/// are not UTF-8 are rare enough that this small encoder is all a recording needs.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let [a, b, c] = [0, 1, 2].map(|i| chunk.get(i).copied().unwrap_or(0));
        let word = u32::from(a) << 16 | u32::from(b) << 8 | u32::from(c);
        for (position, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if position <= chunk.len() {
                let index = usize::try_from((word >> shift) & 0x3f).unwrap_or(0);
                out.push(char::from(BASE64.get(index).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Text that is not standard base64 with padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the body is not standard base64")]
pub struct BadBase64;

/// Decodes standard base64 with padding.
///
/// # Errors
///
/// [`BadBase64`] for anything else.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, BadBase64> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(BadBase64);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let quads = bytes.chunks(4);
    let last = quads.len().saturating_sub(1);
    for (index, quad) in quads.enumerate() {
        let padding = quad.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 || (padding > 0 && index != last) {
            return Err(BadBase64);
        }
        let mut word: u32 = 0;
        for byte in quad.iter().take(4 - padding) {
            let value = BASE64
                .iter()
                .position(|known| known == byte)
                .ok_or(BadBase64)?;
            word = word << 6 | u32::try_from(value).map_err(|_| BadBase64)?;
        }
        word <<= 6 * u32::try_from(padding).map_err(|_| BadBase64)?;
        let [_, a, b, c] = word.to_be_bytes();
        out.extend_from_slice(&[a, b, c][..3 - padding]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use futures_util::stream;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::fake_data_api::{FakeDataApi, Reply};
    use polyzing_testkit::tempdir::TempDir;
    use tokio_websockets::{CloseCode, Message};

    use super::*;
    use crate::egress::EgressPolicy;
    use crate::http::{DiscordOrigin, HttpClient, Request};
    use crate::ws::{Reader, ReaderEvent, ReaderLimits};

    /// Tests that install the process-wide tap take turns.
    static INSTALLING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A tap that keeps a line per exchange or frame, and the requests and reader drops apart.
    struct Collect {
        clock: Arc<dyn Clock>,
        seen: Mutex<Vec<String>>,
        requests: Mutex<Vec<String>>,
        dropped: AtomicU64,
        /// The socket number of each frame, in order.
        frame_sockets: Mutex<Vec<u64>>,
    }

    impl Collect {
        fn new(clock: &Arc<dyn Clock>) -> Arc<Self> {
            Arc::new(Self {
                clock: Arc::clone(clock),
                seen: Mutex::new(Vec::new()),
                requests: Mutex::new(Vec::new()),
                dropped: AtomicU64::new(0),
                frame_sockets: Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Tap for Collect {
        fn clock(&self) -> &Arc<dyn Clock> {
            &self.clock
        }

        fn request(&self, request: &TappedRequest<'_>) {
            let line = format!("request rpc={} {}", request.rpc, request.url.path());
            self.requests.lock().unwrap().push(line);
        }

        fn http(&self, exchange: &TappedHttp<'_>) {
            let line = format!(
                "http rpc={} {} {} {:?} body={:?}",
                exchange.rpc,
                exchange.method,
                exchange.url.path(),
                exchange.outcome,
                exchange.request_body.map(std::str::from_utf8),
            );
            self.seen.lock().unwrap().push(line);
        }

        fn frame(&self, frame: &TappedFrame<'_>) {
            self.seen
                .lock()
                .unwrap()
                .push(format!("frame {:?}", frame.payload));
            self.frame_sockets.lock().unwrap().push(frame.socket);
        }

        fn socket(&self, socket: u64, local: SocketAddr) {
            self.seen
                .lock()
                .unwrap()
                .push(format!("socket {socket} {local}"));
        }

        fn reader_dropped(&self, dropped: u64) {
            self.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    fn clock() -> Arc<dyn Clock> {
        Arc::new(ManualClock::new(UtcMillis::from_millis(1_000)))
    }

    #[tokio::test]
    async fn only_polymarket_and_rpc_clients_on_the_taps_clock_are_reported() {
        let _turn = INSTALLING.lock().await;
        let fake = FakeDataApi::spawn().await.unwrap();
        fake.on("/v2/trades", |_| Reply::Body {
            status: 200,
            headers: vec![("retry-after".to_owned(), "3".to_owned())],
            body: b"[]".to_vec(),
        });
        let origin = fake.origin();
        let url = |path: &str| Url::parse(&format!("{origin}{path}")).unwrap();
        let clock = clock();
        let tap = Collect::new(&clock);
        let guard = install(Arc::clone(&tap) as Arc<dyn Tap>).unwrap();

        let polymarket = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
        let response = polymarket
            .send(Request::get(url("/v2/trades")))
            .await
            .unwrap();
        assert_eq!(response.status.as_u16(), 200);
        let rpc = HttpClient::new(ClientKind::Rpc, Arc::clone(&clock)).unwrap();
        let call = Request::post(
            url("/key-in-path"),
            reqwest::header::HeaderValue::from_static("application/json"),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#.to_vec(),
        );
        rpc.send(call).await.unwrap();
        let origin_text = format!("{origin}/");
        let discord_origin = DiscordOrigin::replacement(&origin_text).unwrap();
        let discord = HttpClient::new(
            ClientKind::Discord(discord_origin.clone()),
            Arc::clone(&clock),
        )
        .unwrap();
        let post = discord_origin
            .post_json("/api/v10/webhooks/1/token", b"{}".to_vec())
            .unwrap();
        discord.send(post).await.unwrap();
        let policy = EgressPolicy::new(vec!["127.0.0.0/8".parse().unwrap()], Arc::clone(&clock));
        let egress = HttpClient::new(ClientKind::Egress(policy), Arc::clone(&clock)).unwrap();
        egress.send(Request::get(url("/hook"))).await.unwrap();
        let elsewhere = HttpClient::new(ClientKind::Polymarket, self::clock()).unwrap();
        elsewhere
            .send(Request::get(url("/v2/trades")))
            .await
            .unwrap();

        drop(guard);
        polymarket
            .send(Request::get(url("/v2/trades")))
            .await
            .unwrap();
        let seen = tap.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(
            seen[0].starts_with("http rpc=false GET /v2/trades Response { status: 200"),
            "{seen:?}"
        );
        assert!(
            seen[1].starts_with("http rpc=true POST /key-in-path Response { status: 404"),
            "{seen:?}"
        );
        assert!(seen[1].contains("eth_blockNumber"), "{seen:?}");
        assert_eq!(
            tap.requests(),
            vec![
                "request rpc=false /v2/trades".to_owned(),
                "request rpc=true /key-in-path".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn frames_a_full_reader_buffer_drops_are_reported() {
        let _turn = INSTALLING.lock().await;
        let clock = clock();
        let tap = Collect::new(&clock);
        let guard = install(Arc::clone(&tap) as Arc<dyn Tap>).unwrap();
        let frames = stream::iter(vec![
            Ok(Message::text("one")),
            Ok(Message::text("two")),
            Ok(Message::text("three")),
        ]);
        // Room for one frame, and nobody takes it: the next two are dropped.
        let limits = ReaderLimits::new(std::num::NonZeroUsize::MIN);
        let reader = Reader::spawn(frames, Arc::clone(&clock), limits);
        for _ in 0..10_000 {
            if tap.dropped.load(Ordering::Relaxed) == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(tap.dropped.load(Ordering::Relaxed), 2);
        assert_eq!(reader.stats().dropped, 2);
        assert_eq!(
            tap.seen().len(),
            3,
            "the tap sees a frame before the buffer"
        );
        drop(reader);
        drop(guard);
    }

    #[tokio::test]
    async fn a_reader_told_its_local_address_reports_it_before_its_frames() {
        let _turn = INSTALLING.lock().await;
        let clock = clock();
        let tap = Collect::new(&clock);
        let guard = install(Arc::clone(&tap) as Arc<dyn Tap>).unwrap();
        let local = SocketAddr::from(([127, 0, 0, 1], 18_123));
        let limits = ReaderLimits::new(std::num::NonZeroUsize::MIN.saturating_add(1));
        let frames = stream::iter(vec![Ok(Message::text("one"))]);
        let mut told = Reader::spawn_with_local(frames, Some(local), Arc::clone(&clock), limits);
        assert!(matches!(told.recv().await, Some(ReaderEvent::Frame(_))));
        let untold = stream::iter(vec![Ok(Message::text("two"))]);
        let mut untold = Reader::spawn(untold, Arc::clone(&clock), limits);
        assert!(matches!(untold.recv().await, Some(ReaderEvent::Frame(_))));
        let seen = tap.seen();
        let sockets = tap.frame_sockets.lock().unwrap().clone();
        assert_eq!(sockets.len(), 2);
        assert_eq!(
            seen.len(),
            3,
            "only the reader told its address reports one: {seen:?}"
        );
        assert_eq!(seen[0], format!("socket {} 127.0.0.1:18123", sockets[0]));
        assert!(
            seen[1].starts_with("frame "),
            "before its first frame: {seen:?}"
        );
        assert_ne!(sockets[1], sockets[0]);
        drop(guard);
    }

    #[tokio::test]
    async fn frame_progress_counts_the_tapped_apps_frames_until_its_consumer_takes_them() {
        let _turn = INSTALLING.lock().await;
        let clock = clock();
        let guard = install(Collect::new(&clock) as Arc<dyn Tap>).unwrap();
        assert_eq!(
            frame_progress(),
            FrameProgress {
                received: 0,
                settled: 0
            },
            "installing starts the count"
        );
        let frames = stream::iter(vec![
            Ok(Message::text("one")),
            Ok(Message::ping("x")),
            Ok(Message::text("two")),
        ]);
        let limits = ReaderLimits::new(std::num::NonZeroUsize::MIN.saturating_add(7));
        let mut reader = Reader::spawn(frames, Arc::clone(&clock), limits);
        // Another app's reader counts nothing.
        let mut elsewhere = Reader::spawn(
            stream::iter(vec![Ok(Message::text("other"))]),
            self::clock(),
            limits,
        );
        for _ in 0..10_000 {
            if frame_progress().received == 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
        let received = frame_progress();
        assert_eq!(
            received,
            FrameProgress {
                received: 3,
                settled: 0
            }
        );
        assert!(!received.caught_up());
        assert!(matches!(
            elsewhere.recv().await,
            Some(ReaderEvent::Frame(_))
        ));
        for taken in 1..=3 {
            assert!(matches!(reader.recv().await, Some(ReaderEvent::Frame(_))));
            assert_eq!(frame_progress().settled, taken, "the ping counts too");
        }
        assert!(frame_progress().caught_up());
        drop(guard);
    }

    #[tokio::test]
    async fn frames_a_buffer_dropped_count_as_settled() {
        let _turn = INSTALLING.lock().await;
        let clock = clock();
        let guard = install(Collect::new(&clock) as Arc<dyn Tap>).unwrap();
        let frames = stream::iter(vec![
            Ok(Message::text("one")),
            Ok(Message::text("two")),
            Ok(Message::text("three")),
        ]);
        let mut reader = Reader::spawn(
            frames,
            Arc::clone(&clock),
            ReaderLimits::new(std::num::NonZeroUsize::MIN),
        );
        for _ in 0..10_000 {
            if frame_progress().settled == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            frame_progress(),
            FrameProgress {
                received: 3,
                settled: 2
            }
        );
        assert!(matches!(reader.recv().await, Some(ReaderEvent::Frame(_))));
        assert!(frame_progress().caught_up());
        drop(guard);
    }

    #[test]
    fn with_no_tap_installed_a_hook_never_waits_for_the_slot() {
        let _turn = INSTALLING.blocking_lock();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        // A writer holding the slot, as install or a guard's drop does.
        let writer = std::thread::spawn(move || {
            let slot = SLOT.write().unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(slot);
        });
        held_rx.recv().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        let hook = std::thread::spawn(move || seen_tx.send(tap_for(&clock()).is_none()).unwrap());
        let seen = seen_rx.recv_timeout(std::time::Duration::from_secs(2));
        release_tx.send(()).unwrap();
        writer.join().unwrap();
        hook.join().unwrap();
        assert_eq!(seen, Ok(true), "the hook waited for the slot's lock");
    }

    #[test]
    fn no_tap_installed_is_one_flag() {
        // Nothing else installs in this test binary while INSTALLING is held, and the flag is
        // what every hook reads first.
        let _turn = INSTALLING.blocking_lock();
        assert!(!INSTALLED.load(Ordering::Acquire));
        assert!(tap_for(&clock()).is_none());
        let installed = install(Collect::new(&clock()) as Arc<dyn Tap>).unwrap();
        assert!(INSTALLED.load(Ordering::Acquire));
        drop(installed);
        assert!(!INSTALLED.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn a_readers_text_and_close_frames_are_reported_on_receipt() {
        let _turn = INSTALLING.lock().await;
        let clock = clock();
        let tap = Collect::new(&clock);
        let guard = install(Arc::clone(&tap) as Arc<dyn Tap>).unwrap();
        let frames = || {
            stream::iter(vec![
                Ok(Message::text("PONG")),
                Ok(Message::ping("x")),
                Ok(Message::close(Some(CloseCode::NORMAL_CLOSURE), "bye")),
            ])
        };
        let limits = ReaderLimits::new(std::num::NonZeroUsize::MIN.saturating_add(7));
        let mut reader = Reader::spawn(frames(), Arc::clone(&clock), limits);
        let mut other = Reader::spawn(frames(), self::clock(), limits);
        while !matches!(reader.recv().await, Some(ReaderEvent::Closed) | None) {}
        while !matches!(other.recv().await, Some(ReaderEvent::Closed) | None) {}
        drop(guard);
        assert_eq!(
            tap.seen(),
            vec![
                "frame Text(\"PONG\")".to_owned(),
                "frame Close(Some(1000))".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn a_second_tap_is_refused_until_the_first_is_uninstalled() {
        let _turn = INSTALLING.lock().await;
        let clock = clock();
        let first = install(Collect::new(&clock) as Arc<dyn Tap>).unwrap();
        assert_eq!(
            install(Collect::new(&clock) as Arc<dyn Tap>).err(),
            Some(AlreadyInstalled)
        );
        drop(first);
        let second = install(Collect::new(&clock) as Arc<dyn Tap>).unwrap();
        drop(second);
    }

    #[test]
    fn base64_round_trips_every_length_and_byte() {
        let all: Vec<u8> = (0..=255).collect();
        for len in [0, 1, 2, 3, 4, 5, 255, 256] {
            let bytes = &all[..len];
            assert_eq!(
                base64_decode(&base64_encode(bytes)),
                Ok(bytes.to_vec()),
                "{len}"
            );
        }
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b"M"), "TQ==");
        for bad in ["TWE", "TW=u", "TQ==TQ==", "T===", "TW!u"] {
            assert_eq!(base64_decode(bad), Err(BadBase64), "{bad}");
        }
    }

    #[test]
    fn sources_read_back_as_written() {
        for source in [
            HttpSource::DataApi,
            HttpSource::Gamma,
            HttpSource::ClobRest,
            HttpSource::Rpc("publicnode".to_owned()),
        ] {
            assert_eq!(source.to_string().parse(), Ok(source));
        }
        for bad in ["", "rpc:", "data-api", "RPC:x"] {
            assert_eq!(bad.parse::<HttpSource>(), Err(BadSource), "{bad}");
        }
    }

    fn manifest(streams: Vec<StreamStats>) -> Manifest {
        Manifest {
            format: FORMAT_VERSION,
            started_at: 1_000,
            duration_ms: 5_000,
            stop: StopReason::Duration,
            inputs: Inputs {
                wallets: vec![],
                book_token: Some("12345".to_owned()),
                lifecycle: false,
                large_trade_usd: None,
            },
            providers: vec![],
            streams,
            budgets: vec![],
            drops: Drops::default(),
            truncated: false,
        }
    }

    #[test]
    fn a_recording_loads_strictly_and_only_once_complete() {
        let dir = TempDir::new().unwrap();
        let path = dir.path();
        assert!(matches!(load(path), Err(LoadError::Incomplete(_))));
        let entry = HttpEntry {
            seq: 0,
            t: 12,
            source: HttpSource::DataApi,
            method: "GET".to_owned(),
            path: Some("/v2/trades".to_owned()),
            query: vec![("limit".to_owned(), "100".to_owned())],
            rpc: vec![],
            outcome: HttpOutcome::Response,
            status: Some(200),
            retry_after: None,
            content_type: None,
            body: None,
            body_b64: Some(base64_encode(&[0xff, 0x00])),
            body_omitted: false,
        };
        let http = serde_json::to_string(&entry).unwrap() + "\n";
        let stats = |file: &str, count, text: &str| StreamStats {
            file: file.to_owned(),
            count,
            bytes: text.len() as u64,
        };
        let streams = vec![stats(HTTP_FILE, 1, &http), stats(WS_FILE, 0, "")];
        fs::write(path.join(HTTP_FILE), &http).unwrap();
        fs::write(path.join(WS_FILE), "").unwrap();
        fs::write(path.join(ALERTS_FILE), "").unwrap();
        fs::write(
            path.join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(streams.clone())).unwrap(),
        )
        .unwrap();
        let recording = load(path).unwrap();
        assert_eq!(recording.http, vec![entry.clone()]);
        assert_eq!(recording.http[0].body_bytes(), Ok(Some(vec![0xff, 0x00])));

        // The last line cut off, whole or in part: the manifest says otherwise.
        for cut in ["", http.trim_end()] {
            fs::write(path.join(HTTP_FILE), cut).unwrap();
            assert!(
                matches!(load(path), Err(LoadError::Mismatch(file)) if file.ends_with(HTTP_FILE)),
                "{cut:?}"
            );
        }
        // The right bytes but another count, or the stats given twice: refused too.
        for streams in [
            vec![
                StreamStats {
                    count: 2,
                    ..stats(HTTP_FILE, 1, &http)
                },
                stats(WS_FILE, 0, ""),
            ],
            vec![
                stats(HTTP_FILE, 1, &http),
                stats(HTTP_FILE, 0, ""),
                stats(WS_FILE, 0, ""),
            ],
        ] {
            fs::write(path.join(HTTP_FILE), &http).unwrap();
            fs::write(
                path.join(MANIFEST_FILE),
                serde_json::to_vec(&manifest(streams)).unwrap(),
            )
            .unwrap();
            assert!(matches!(load(path), Err(LoadError::Mismatch(_))));
        }
        fs::write(
            path.join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(streams.clone())).unwrap(),
        )
        .unwrap();
        fs::write(path.join(WS_FILE), "\n").unwrap();
        fs::write(path.join(HTTP_FILE), &http).unwrap();
        assert!(matches!(load(path), Err(LoadError::Parse { .. })));
        fs::write(path.join(WS_FILE), "").unwrap();
        assert!(load(path).is_ok());

        let mut unknown = serde_json::to_value(&entry).unwrap();
        unknown["host"] = Value::String("example.com".to_owned());
        fs::write(path.join(HTTP_FILE), unknown.to_string() + "\n").unwrap();
        assert!(matches!(load(path), Err(LoadError::Parse { line: 1, .. })));

        let mut other = manifest(streams);
        other.format = FORMAT_VERSION + 1;
        fs::write(
            path.join(MANIFEST_FILE),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        assert!(matches!(load(path), Err(LoadError::Format(_))));
    }
}
