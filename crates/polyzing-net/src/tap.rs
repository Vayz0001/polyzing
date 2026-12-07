//! The recording tap and the recording format of `polyzing record` (milestone 2).
//!
//! [`install`] puts one [`Tap`] in a process-wide slot until its [`TapGuard`] drops. Hooks in
//! [`crate::http::HttpClient::send`] and the [`crate::ws::Reader`] task report every exchange of a
//! Polymarket or RPC client and every text or close frame a reader receives, but only for clients
//! running on the tap's own clock ([`Tap::clock`], compared by pointer). Every component of one app
//! shares the `Clock` its `Deps` carry, while another app in the same process (a test running
//! beside the recording) has its own, so a tap records exactly one app and never a neighbour's
//! traffic. Discord and egress clients are never reported: their requests carry bot and webhook
//! tokens and users' URLs.
//!
//! The hooks never wait for the tap: they read the slot, which only [`install`] and the guard
//! write, copy what they report, and hand it over; a [`Tap`] must not block either (the recorder
//! offers each report to a bounded buffer and counts what does not fit).
//!
//! A reported URL can carry a provider's key, in its host, path or query. A tap writes none of
//! it for RPC, and only the path and query of Polymarket URLs, never a host.
//!
//! The format: a recording is a directory of [`HTTP_FILE`] and [`WS_FILE`] (one JSON entry a line, in
//! arrival order), [`ALERTS_FILE`] (the alerts the run produced, sorted) and [`MANIFEST_FILE`],
//! written last, so a directory without one is an incomplete recording. Every entry carries `t`,
//! the milliseconds since the manifest's `started_at` on the recording's clock, so a replay starts a
//! `ManualClock` at `started_at` and moves it to each entry's time. [`load`] reads one back, strictly:
//! unknown fields are refused.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use polyzing_core::clock::{Clock, UtcMillis};
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::http::{ClientKind, HttpError, Response, TransportError};
use crate::ws::Frame;

/// What a tap is told about the clients running on its clock. Implementations must return at
/// once: they run inside the clients' sends and the readers' tasks.
pub trait Tap: Send + Sync {
    /// The clock whose clients this tap records.
    fn clock(&self) -> &Arc<dyn Clock>;

    /// One finished HTTP exchange of a Polymarket or RPC client.
    fn http(&self, exchange: TappedHttp);

    /// One text or close frame a socket reader received.
    fn frame(&self, frame: TappedFrame);
}

/// One HTTP exchange as a client saw it. `Debug` shows neither the URL nor the bodies: an RPC URL
/// can carry a key.
pub struct TappedHttp {
    /// When the answer, or the failure, arrived on the client's clock.
    pub at: UtcMillis,
    /// Whether an RPC client sent it; otherwise a Polymarket one did.
    pub rpc: bool,
    /// The method.
    pub method: String,
    /// The URL, which may carry a key: never written for RPC, never its host.
    pub url: Url,
    /// The request body, for JSON-RPC calls.
    pub request_body: Option<Vec<u8>>,
    /// How it ended.
    pub outcome: TappedOutcome,
}

impl fmt::Debug for TappedHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TappedHttp")
            .field("at", &self.at)
            .field("rpc", &self.rpc)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// How a tapped exchange ended.
#[derive(Clone, PartialEq, Eq)]
pub enum TappedOutcome {
    /// A response.
    Response {
        /// The status.
        status: u16,
        /// The `Retry-After` header, when sent.
        retry_after: Option<String>,
        /// The `Content-Type` header, when sent.
        content_type: Option<String>,
        /// The body.
        body: Vec<u8>,
    },
    /// The connection closed before a response.
    Reset,
    /// No complete response within the client's total timeout.
    Timeout,
    /// Anything else: refused, backing off, unreachable, too large.
    Failed,
}

impl fmt::Debug for TappedOutcome {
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TappedFrame {
    /// When it arrived, on the reader's clock.
    pub at: UtcMillis,
    /// Which socket it came from: a number unique within the process, so a close frame, which
    /// says nothing of its socket, can be told apart.
    pub socket: u64,
    /// What it held.
    pub payload: TappedPayload,
}

/// What a tapped frame held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TappedPayload {
    /// A text frame.
    Text(String),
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
        *SLOT.write().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// The installed tap. Written only by [`install`] and [`TapGuard`]'s drop, so the hooks' reads
/// never wait behind a writer for long.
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
    *slot = Some(tap);
    Ok(TapGuard(()))
}

/// The installed tap, when it records clients on `clock`.
fn tap_for(clock: &Arc<dyn Clock>) -> Option<Arc<dyn Tap>> {
    let slot = SLOT.read().unwrap_or_else(PoisonError::into_inner);
    slot.as_ref()
        .filter(|tap| same_clock(tap.clock(), clock))
        .map(Arc::clone)
}

/// Whether `a` and `b` are one clock: the same allocation, whatever vtable each pointer carries.
fn same_clock(a: &Arc<dyn Clock>, b: &Arc<dyn Clock>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

/// The hook in [`crate::http::HttpClient::send`]: reports a Polymarket or RPC exchange to the tap of
/// `clock`, if one is installed.
pub(crate) fn report_http(
    clock: &Arc<dyn Clock>,
    kind: &ClientKind,
    method: &Method,
    url: &Url,
    body: Option<&[u8]>,
    sent: &Result<Response, HttpError>,
) {
    let rpc = match kind {
        ClientKind::Polymarket => false,
        ClientKind::Rpc => true,
        ClientKind::Egress(_) | ClientKind::Discord(_) => return,
    };
    let Some(tap) = tap_for(clock) else {
        return;
    };
    let outcome = match sent {
        Ok(response) => TappedOutcome::Response {
            status: response.status.as_u16(),
            retry_after: header(response, RETRY_AFTER),
            content_type: header(response, CONTENT_TYPE),
            body: response.body.clone(),
        },
        Err(HttpError::Timeout(_)) => TappedOutcome::Timeout,
        Err(HttpError::Transport(TransportError::Reset)) => TappedOutcome::Reset,
        Err(_) => TappedOutcome::Failed,
    };
    tap.http(TappedHttp {
        at: clock.now(),
        rpc,
        method: method.as_str().to_owned(),
        url: url.clone(),
        request_body: body.map(<[u8]>::to_vec),
        outcome,
    });
}

fn header(response: &Response, name: reqwest::header::HeaderName) -> Option<String> {
    response
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The hook in the [`crate::ws::Reader`] task: reports a text or close frame to the tap of
/// `clock`, if one is installed. Pings, pongs and binary frames carry no data a replay needs.
pub(crate) fn report_frame(clock: &Arc<dyn Clock>, socket: u64, frame: &Frame) {
    let Some(tap) = tap_for(clock) else {
        return;
    };
    let payload = if let Some(text) = frame.message.as_text() {
        TappedPayload::Text(text.to_owned())
    } else if frame.message.is_close() {
        TappedPayload::Close(frame.message.as_close().map(|(code, _)| u16::from(code)))
    } else {
        return;
    };
    tap.frame(TappedFrame {
        at: frame.received_at,
        socket,
        payload,
    });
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

/// One alert the run produced: what fired, never an id. The fact key holds the wallet, token
/// and transaction it is about; a detector edge's key drops its rule id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertLine {
    /// The rule's name.
    pub rule: String,
    /// The rule's trigger kind, such as `book.price_move`.
    pub kind: String,
    /// The fact key.
    pub fact: String,
    /// The severity.
    pub severity: String,
    /// The latest transition, such as `alert.fired`.
    pub transition: String,
}

/// Why a recording stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The duration asked for passed.
    Duration,
    /// SIGINT or SIGTERM.
    Signal,
    /// The files reached the size asked for.
    Size,
    /// A budget family went over its limit within a 10 s window.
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

/// A budget family's busiest 10 s window against its limit, the 25% budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetWindow {
    /// The family, such as `data_api_trades`.
    pub family: String,
    /// Its limit per window.
    pub limit: u32,
    /// The most requests one window saw.
    pub busiest: u64,
}

/// What the recording left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Drops {
    /// Reports the tap's buffer had no room for.
    pub tap: u64,
    /// Exchanges and frames of no known source.
    pub unclassified: u64,
    /// Entries after the size limit stopped the recording.
    pub over_size: u64,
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
    /// Whether reports were lost in the middle, so the files are not the whole traffic.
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
}

/// Reads the recording in `dir`. Blocking file I/O.
///
/// # Errors
///
/// [`LoadError`] when the manifest is missing or of another version, or a file is unreadable or
/// holds an invalid line.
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
    Ok(Recording {
        manifest,
        http: lines(&dir.join(HTTP_FILE))?,
        ws: lines(&dir.join(WS_FILE))?,
        alerts: lines(&dir.join(ALERTS_FILE))?,
    })
}

fn read(path: &Path) -> Result<String, LoadError> {
    fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Every line of the JSON-lines file `path`.
fn lines<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, LoadError> {
    read(path)?
        .lines()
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

    /// A tap that keeps a line per report.
    struct Collect {
        clock: Arc<dyn Clock>,
        seen: Mutex<Vec<String>>,
    }

    impl Collect {
        fn new(clock: &Arc<dyn Clock>) -> Arc<Self> {
            Arc::new(Self {
                clock: Arc::clone(clock),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Tap for Collect {
        fn clock(&self) -> &Arc<dyn Clock> {
            &self.clock
        }

        fn http(&self, exchange: TappedHttp) {
            let line = format!(
                "http rpc={} {} {} {:?} body={:?}",
                exchange.rpc,
                exchange.method,
                exchange.url.path(),
                exchange.outcome,
                exchange.request_body.map(String::from_utf8),
            );
            self.seen.lock().unwrap().push(line);
        }

        fn frame(&self, frame: TappedFrame) {
            self.seen
                .lock()
                .unwrap()
                .push(format!("frame {:?}", frame.payload));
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

    fn manifest() -> Manifest {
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
            streams: vec![],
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
        };
        fs::write(
            path.join(HTTP_FILE),
            serde_json::to_string(&entry).unwrap() + "\n",
        )
        .unwrap();
        fs::write(path.join(WS_FILE), "").unwrap();
        fs::write(path.join(ALERTS_FILE), "").unwrap();
        fs::write(
            path.join(MANIFEST_FILE),
            serde_json::to_vec(&manifest()).unwrap(),
        )
        .unwrap();
        let recording = load(path).unwrap();
        assert_eq!(recording.http, vec![entry.clone()]);
        assert_eq!(recording.http[0].body_bytes(), Ok(Some(vec![0xff, 0x00])));

        let mut unknown = serde_json::to_value(&entry).unwrap();
        unknown["host"] = Value::String("example.com".to_owned());
        fs::write(path.join(HTTP_FILE), unknown.to_string() + "\n").unwrap();
        assert!(matches!(load(path), Err(LoadError::Parse { line: 1, .. })));

        let mut other = manifest();
        other.format = FORMAT_VERSION + 1;
        fs::write(
            path.join(MANIFEST_FILE),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        assert!(matches!(load(path), Err(LoadError::Format(_))));
    }
}
