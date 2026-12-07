//! The recorder: the [`Tap`] `record` installs, and the writer that turns what it is told into the
//! recording's files (the format is `polyzing_net::tap`'s).
//!
//! The tap never waits. It counts each Polymarket request in the budget replay
//! ([`super::budget`]) as the request starts, and offers each finished exchange and each frame to a
//! buffer bounded in reports ([`BUFFER`]) and in bytes ([`MAX_QUEUED_BYTES`]), checking the room
//! before it copies anything: a report that does not fit is dropped and counted, and the manifest
//! marks the run truncated. One blocking thread takes the reports in arrival order, names each
//! one's source, clears its body and appends it to `http.jsonl` or `ws.jsonl`:
//!
//! - Polymarket entries keep the path and query, never the host. A Data API body is written only
//!   once [`super::redact::clear`] vouches for it; one it cannot (not well-formed JSON, not
//!   UTF-8) is left out and marked, and so is an RPC body that is not UTF-8.
//! - RPC entries keep the calls of the request body and never the URL, where a provider's key
//!   lives. A provider's error can echo its URL, key included and spelled any way JSON allows,
//!   so an RPC body or frame is written only as well-formed JSON, every error's message and data
//!   omitted (its code kept); one that is not JSON is left out and counted. What is written is
//!   then scrubbed of every part of the configured RPC URLs that could be a key
//!   ([`Targets::new`]), as a second layer.
//! - Text frames are told apart by content: JSON-RPC frames are RPC, CLOB events and its `PONG`
//!   are CLOB, and a text frame that says neither is dropped and counted, whatever socket it came
//!   on. A close frame, which says nothing, takes the source its socket's earlier frames showed.
//!
//! An entry that would take the files past the size asked for halts the recording, and nothing
//! later is written; a budget breach halts it too. The writer and the tap say why on
//! [`Writer`]'s halt channel.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_net::tap::{
    BudgetWindow, HTTP_FILE, HttpEntry, HttpOutcome, HttpSource, RpcCall, StreamStats, Tap,
    TappedFrame, TappedHttp, TappedOutcome, TappedPayload, TappedRequest, WS_FILE, WsEntry, WsKind,
    WsSource, base64_encode,
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use url::Url;

use super::budget::BudgetReplay;
use super::redact::clear;

/// The reports the buffer holds before the tap starts dropping them.
const BUFFER: usize = 4_096;

/// The bytes the buffered reports may hold together; a report past it is dropped before it is
/// copied. A socket frame is at most 16 MiB, so four of the largest fit.
pub(super) const MAX_QUEUED_BYTES: u64 = 64 * 1024 * 1024;

/// The shortest part of an RPC URL's path or query treated as a possible key: shorter segments,
/// such as `v2` or `ws`, are route names that bodies may well contain.
const MIN_KEY_LEN: usize = 8;

/// What a part of an RPC URL becomes in a body or frame.
const SCRUBBED: &str = "redacted";

/// What a JSON-RPC error's message and data become.
const OMITTED: &str = "omitted";

/// Where the app's requests go: the Polymarket origins and each RPC provider's label and HTTP
/// endpoint, and what of the RPC URLs must never be written. Held in memory only.
pub(super) struct Targets {
    data_api: Url,
    gamma: Url,
    clob: Url,
    rpc: Vec<(String, Url)>,
    /// Longest first, so a whole URL is replaced before any part of it.
    secrets: Vec<String>,
}

/// Two Polymarket sources, by variable, configured on one origin: their requests could not be
/// told apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SharedOrigin(pub &'static str, pub &'static str);

impl Targets {
    /// The targets of the Polymarket origins and the RPC providers' labelled HTTP endpoints;
    /// `rpc_sockets` are the providers' socket endpoints, which only add secrets. A secret is any
    /// RPC URL whole, its host (with and without its port), its path, and each of its user name,
    /// password, path segments, query and query values of [`MIN_KEY_LEN`] or more.
    pub(super) fn new(
        data_api: Url,
        gamma: Url,
        clob: Url,
        rpc: Vec<(String, Url)>,
        rpc_sockets: &[Url],
    ) -> Result<Self, SharedOrigin> {
        let named = [
            ("POLYZING_DATA_API_URL", &data_api),
            ("POLYZING_GAMMA_URL", &gamma),
            ("POLYZING_CLOB_URL", &clob),
        ];
        for (index, (first, a)) in named.iter().enumerate() {
            for (second, b) in named.iter().skip(index + 1) {
                if a.origin() == b.origin() {
                    return Err(SharedOrigin(first, second));
                }
            }
        }
        let mut secrets: Vec<String> = rpc
            .iter()
            .map(|(_, url)| url)
            .chain(rpc_sockets)
            .flat_map(secrets_of)
            .filter(|secret| !secret.is_empty())
            .collect();
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        Ok(Self {
            data_api,
            gamma,
            clob,
            rpc,
            secrets,
        })
    }

    /// The source of a request to `url`, or `None` for a URL the app was not configured with.
    fn source(&self, rpc: bool, url: &Url) -> Option<HttpSource> {
        if rpc {
            return self
                .rpc
                .iter()
                .find(|(_, endpoint)| endpoint == url)
                .map(|(label, _)| HttpSource::Rpc(label.clone()));
        }
        let origin = url.origin();
        [
            (&self.data_api, HttpSource::DataApi),
            (&self.gamma, HttpSource::Gamma),
            (&self.clob, HttpSource::ClobRest),
        ]
        .into_iter()
        .find(|(base, _)| base.origin() == origin)
        .map(|(_, source)| source)
    }

    /// `text` with every secret replaced.
    fn scrub(&self, text: String) -> String {
        self.secrets.iter().fold(text, |text, secret| {
            if text.contains(secret.as_str()) {
                text.replace(secret.as_str(), SCRUBBED)
            } else {
                text
            }
        })
    }
}

/// The parts of `url` that could carry a key.
fn secrets_of(url: &Url) -> Vec<String> {
    let mut found = vec![url.as_str().to_owned()];
    if let Some(host) = url.host_str() {
        found.push(host.to_owned());
        if let Some(port) = url.port() {
            found.push(format!("{host}:{port}"));
        }
    }
    if url.path().len() > 1 {
        found.push(url.path().to_owned());
    }
    let long = |part: &str| part.len() >= MIN_KEY_LEN;
    found.extend(
        Some(url.username())
            .filter(|part| long(part))
            .map(str::to_owned),
    );
    found.extend(url.password().filter(|part| long(part)).map(str::to_owned));
    found.extend(
        url.path_segments()
            .into_iter()
            .flatten()
            .filter(|part| long(part))
            .map(str::to_owned),
    );
    if let Some(query) = url.query() {
        found.push(query.to_owned());
        found.extend(
            url.query_pairs()
                .map(|(_, value)| value.into_owned())
                .filter(|value| long(value)),
        );
    }
    found
}

/// Why the recording halts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Halt {
    /// The files would go past the size asked for.
    Size,
    /// A request found its budget family's bucket empty.
    Budget,
    /// Writing failed; [`Writer::finish`] says why.
    Failed,
}

/// Sets the halt reason unless one is set already: the first reason stops the recording.
fn halt_once(halt: &watch::Sender<Option<Halt>>, reason: Halt) {
    halt.send_if_modified(|current| {
        if current.is_some() {
            return false;
        }
        *current = Some(reason);
        true
    });
}

/// An exchange the tap copied.
struct Exchange {
    at: UtcMillis,
    rpc: bool,
    method: String,
    url: Url,
    request_body: Option<Vec<u8>>,
    outcome: Outcome,
}

/// How a copied exchange ended.
enum Outcome {
    Response {
        status: u16,
        retry_after: Option<String>,
        content_type: Option<String>,
        body: Vec<u8>,
    },
    Reset,
    Timeout,
    Failed,
}

impl From<&TappedHttp<'_>> for Exchange {
    fn from(exchange: &TappedHttp<'_>) -> Self {
        let outcome = match exchange.outcome {
            TappedOutcome::Response {
                status,
                retry_after,
                content_type,
                body,
            } => Outcome::Response {
                status,
                retry_after: retry_after.map(str::to_owned),
                content_type: content_type.map(str::to_owned),
                body: body.to_vec(),
            },
            TappedOutcome::Reset => Outcome::Reset,
            TappedOutcome::Timeout => Outcome::Timeout,
            TappedOutcome::Failed => Outcome::Failed,
        };
        Self {
            at: exchange.at,
            rpc: exchange.rpc,
            method: exchange.method.to_owned(),
            url: exchange.url.clone(),
            request_body: exchange.request_body.map(<[u8]>::to_vec),
            outcome,
        }
    }
}

/// A frame the tap copied.
struct Received {
    at: UtcMillis,
    socket: u64,
    payload: Payload,
}

/// What a copied frame held.
enum Payload {
    Text(String),
    Close(Option<u16>),
}

impl From<&TappedFrame<'_>> for Received {
    fn from(frame: &TappedFrame<'_>) -> Self {
        let payload = match frame.payload {
            TappedPayload::Text(text) => Payload::Text(text.to_owned()),
            TappedPayload::Close(code) => Payload::Close(code),
        };
        Self {
            at: frame.at,
            socket: frame.socket,
            payload,
        }
    }
}

/// One report of the tap, with the bytes the buffer was charged for it.
struct Report {
    size: u64,
    item: Item,
}

enum Item {
    Http(Exchange),
    Frame(Received),
}

/// The tap: counts requests in the budget replay and offers every report to the writer's
/// buffer without waiting.
pub(super) struct Recorder {
    clock: Arc<dyn Clock>,
    targets: Arc<Targets>,
    reports: mpsc::Sender<Report>,
    /// The bytes of the reports in the buffer, shared with the writer, which takes them off.
    queued: Arc<AtomicU64>,
    max_queued: u64,
    lost: AtomicU64,
    reader_drops: AtomicU64,
    budget: Mutex<BudgetReplay>,
    halt: Arc<watch::Sender<Option<Halt>>>,
}

/// What the tap counted, read once it is uninstalled.
#[derive(Debug)]
pub(super) struct Counted {
    /// Reports the buffer had no room for.
    pub lost: u64,
    /// Frames the app's readers dropped.
    pub reader_drops: u64,
    /// Each budget family's evidence.
    pub budgets: Vec<BudgetWindow>,
    /// Whether a request found its bucket empty.
    pub breached: bool,
}

impl Recorder {
    /// What the tap counted so far.
    pub(super) fn counted(&self) -> Counted {
        let budget = self.budget.lock().unwrap_or_else(PoisonError::into_inner);
        Counted {
            lost: self.lost.load(Ordering::Relaxed),
            reader_drops: self.reader_drops.load(Ordering::Relaxed),
            budgets: budget.windows(),
            breached: budget.breached(),
        }
    }

    /// Offers a report of `size` bytes, copied by `copy` only once a buffer slot and the bytes
    /// are both reserved for it.
    fn offer(&self, size: usize, copy: impl FnOnce() -> Item) {
        let size = u64::try_from(size).unwrap_or(u64::MAX);
        let Ok(slot) = self.reports.try_reserve() else {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let reserved = self
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                queued
                    .checked_add(size)
                    .filter(|total| *total <= self.max_queued)
            });
        if reserved.is_err() {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return;
        }
        slot.send(Report { size, item: copy() });
    }
}

impl Tap for Recorder {
    fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn request(&self, request: &TappedRequest<'_>) {
        if request.rpc {
            return;
        }
        let Some(source) = self.targets.source(false, request.url) else {
            return;
        };
        let mut budget = self.budget.lock().unwrap_or_else(PoisonError::into_inner);
        // Read under the lock, as the budget reads its clock: the replay sees times in order.
        let at = self.clock.now();
        let breached = budget.count(&source, request.url.path(), at);
        drop(budget);
        if breached {
            halt_once(&self.halt, Halt::Budget);
        }
    }

    fn http(&self, exchange: &TappedHttp<'_>) {
        self.offer(exchange.size(), || Item::Http(Exchange::from(exchange)));
    }

    fn frame(&self, frame: &TappedFrame<'_>) {
        self.offer(frame.size(), || Item::Frame(Received::from(frame)));
    }

    fn reader_dropped(&self, dropped: u64) {
        self.reader_drops.fetch_add(dropped, Ordering::Relaxed);
    }
}

/// What the writer wrote, once every report was taken.
#[derive(Debug)]
pub(super) struct Written {
    /// Each file's entries and bytes.
    pub streams: Vec<StreamStats>,
    /// Reports of no known source.
    pub unclassified: u64,
    /// Bodies left out because they could not be cleared.
    pub uncleared: u64,
    /// Entries left out after the size halt.
    pub over_size: u64,
}

/// The writer thread and the halt channel.
pub(super) struct Writer {
    task: JoinHandle<io::Result<Written>>,
    /// Set once, when the writer or the tap halts the recording.
    pub halt: watch::Receiver<Option<Halt>>,
}

impl Writer {
    /// Waits for the writer to take every report and close its files. Every [`Recorder`] must be
    /// dropped first, or this waits for them.
    pub(super) async fn finish(self) -> io::Result<Written> {
        self.task.await.map_err(io::Error::other)?
    }
}

/// Starts the writer on new files in `out` and returns the tap that feeds it; entry times and the
/// budget replay count from `started_at` on `clock`.
pub(super) fn start(
    out: &Path,
    targets: Arc<Targets>,
    clock: Arc<dyn Clock>,
    started_at: UtcMillis,
    max_bytes: u64,
) -> (Arc<Recorder>, Writer) {
    start_with(out, targets, clock, started_at, max_bytes, MAX_QUEUED_BYTES)
}

/// [`start`] with a buffer of `max_queued` bytes.
fn start_with(
    out: &Path,
    targets: Arc<Targets>,
    clock: Arc<dyn Clock>,
    started_at: UtcMillis,
    max_bytes: u64,
    max_queued: u64,
) -> (Arc<Recorder>, Writer) {
    let (reports_tx, reports) = mpsc::channel(BUFFER);
    let (halt_tx, halt) = watch::channel(None);
    let halt_tx = Arc::new(halt_tx);
    let queued = Arc::new(AtomicU64::new(0));
    let recorder = Arc::new(Recorder {
        clock,
        targets: Arc::clone(&targets),
        reports: reports_tx,
        queued: Arc::clone(&queued),
        max_queued,
        lost: AtomicU64::new(0),
        reader_drops: AtomicU64::new(0),
        budget: Mutex::new(BudgetReplay::new(started_at)),
        halt: Arc::clone(&halt_tx),
    });
    let out = out.to_path_buf();
    let task = tokio::task::spawn_blocking(move || {
        let state = State::new(targets, started_at, max_bytes);
        let result =
            Files::create(&out).and_then(|files| state.run(reports, &queued, files, &halt_tx));
        if result.is_err() {
            halt_once(&halt_tx, Halt::Failed);
        }
        result
    });
    (recorder, Writer { task, halt })
}

/// The two files the writer appends to.
struct Files {
    http: BufWriter<File>,
    ws: BufWriter<File>,
}

impl Files {
    /// Creates both files; neither may exist yet.
    fn create(out: &Path) -> io::Result<Self> {
        let create = |name: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(out.join(name))
                .map(BufWriter::new)
        };
        Ok(Self {
            http: create(HTTP_FILE)?,
            ws: create(WS_FILE)?,
        })
    }
}

/// One file's entries and bytes so far.
#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    count: u64,
    bytes: u64,
}

/// The writer's state between reports.
struct State {
    targets: Arc<Targets>,
    started_at: UtcMillis,
    max_bytes: u64,
    total: u64,
    http: Tally,
    ws: Tally,
    /// Each open socket's source, from its frames so far.
    sockets: BTreeMap<u64, WsSource>,
    unclassified: u64,
    uncleared: u64,
    over_size: u64,
    full: bool,
}

/// Which file an entry goes to.
#[derive(Clone, Copy)]
enum Stream {
    Http,
    Ws,
}

impl State {
    fn new(targets: Arc<Targets>, started_at: UtcMillis, max_bytes: u64) -> Self {
        Self {
            targets,
            started_at,
            max_bytes,
            total: 0,
            http: Tally::default(),
            ws: Tally::default(),
            sockets: BTreeMap::new(),
            unclassified: 0,
            uncleared: 0,
            over_size: 0,
            full: false,
        }
    }

    /// Takes reports until every sender is gone, then flushes the files.
    fn run(
        mut self,
        mut reports: mpsc::Receiver<Report>,
        queued: &AtomicU64,
        mut files: Files,
        halt: &watch::Sender<Option<Halt>>,
    ) -> io::Result<Written> {
        while let Some(report) = reports.blocking_recv() {
            queued.fetch_sub(report.size, Ordering::AcqRel);
            let entry = match report.item {
                Item::Http(exchange) => self
                    .http_entry(exchange)
                    .map(|entry| serde_json::to_vec(&entry).map(|line| (Stream::Http, line))),
                Item::Frame(frame) => self
                    .ws_entry(frame)
                    .map(|entry| serde_json::to_vec(&entry).map(|line| (Stream::Ws, line))),
            };
            if let Some(line) = entry {
                let (stream, line) = line.map_err(io::Error::other)?;
                self.append(&mut files, stream, &line, halt)?;
            }
        }
        files.http.flush()?;
        files.ws.flush()?;
        Ok(self.written())
    }

    /// Milliseconds from the start to `at`.
    fn t(&self, at: UtcMillis) -> u64 {
        u64::try_from(at.saturating_duration_since(self.started_at).as_millis()).unwrap_or(u64::MAX)
    }

    /// The entry for an exchange, or `None`, counted as unclassified, when its URL is none the app
    /// was configured with.
    fn http_entry(&mut self, exchange: Exchange) -> Option<HttpEntry> {
        let Some(source) = self.targets.source(exchange.rpc, &exchange.url) else {
            self.unclassified = self.unclassified.saturating_add(1);
            return None;
        };
        let t = self.t(exchange.at);
        let (path, query, rpc) = if matches!(source, HttpSource::Rpc(_)) {
            let calls = rpc_calls(exchange.request_body.as_deref());
            (None, Vec::new(), calls)
        } else {
            let url = &exchange.url;
            let query = url
                .query_pairs()
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect();
            (Some(url.path().to_owned()), query, Vec::new())
        };
        let mut entry = HttpEntry {
            seq: self.http.count,
            t,
            source,
            method: exchange.method,
            path,
            query,
            rpc,
            outcome: HttpOutcome::Failed,
            status: None,
            retry_after: None,
            content_type: None,
            body: None,
            body_b64: None,
            body_omitted: false,
        };
        match exchange.outcome {
            Outcome::Response {
                status,
                retry_after,
                content_type,
                body,
            } => {
                entry.outcome = HttpOutcome::Response;
                entry.status = Some(status);
                entry.retry_after = retry_after;
                entry.content_type = content_type;
                match self.cleared(&entry.source, body) {
                    Body::Text(text) => entry.body = Some(text),
                    Body::Bytes(bytes) => entry.body_b64 = Some(base64_encode(&bytes)),
                    Body::Omitted => {
                        entry.body_omitted = true;
                        self.uncleared = self.uncleared.saturating_add(1);
                    }
                }
            }
            Outcome::Reset => entry.outcome = HttpOutcome::Reset,
            Outcome::Timeout => entry.outcome = HttpOutcome::Timeout,
            Outcome::Failed => entry.outcome = HttpOutcome::Failed,
        }
        Some(entry)
    }

    /// A response body of `source` as it may be written.
    fn cleared(&self, source: &HttpSource, body: Vec<u8>) -> Body {
        let text = String::from_utf8(body);
        match (source, text) {
            (HttpSource::DataApi, Ok(text)) => match clear(&text) {
                Ok(Cow::Borrowed(_)) => Body::Text(text),
                Ok(Cow::Owned(redacted)) => Body::Text(redacted),
                Err(_) => Body::Omitted,
            },
            (HttpSource::Rpc(_), Ok(text)) => {
                self.cleared_rpc(text).map_or(Body::Omitted, Body::Text)
            }
            (HttpSource::DataApi | HttpSource::Rpc(_), Err(_)) => Body::Omitted,
            (HttpSource::Gamma | HttpSource::ClobRest, Ok(text)) => Body::Text(text),
            (HttpSource::Gamma | HttpSource::ClobRest, Err(error)) => {
                Body::Bytes(error.into_bytes())
            }
        }
    }

    /// An RPC body or frame as it may be written: a JSON-RPC response or notification, or a batch
    /// of them ([`rpc_shaped`]), with no object repeating a member name at any depth, whose every
    /// error keeps only its numeric code, as a provider's error can
    /// echo the request's URL and its key, spelled any way JSON allows; then scrubbed of the RPC
    /// URLs' parts as a second layer. `None` for anything else, such as a gateway's own JSON
    /// error or text that is not JSON, which cannot be vouched for.
    fn cleared_rpc(&self, text: String) -> Option<String> {
        // A repeated member is refused first: the value keeps only the last, and the text, written
        // as it is when nothing in the value changes, would carry the earlier ones.
        serde_json::from_str::<Unique>(&text).ok()?;
        let mut value: Value = serde_json::from_str(&text).ok()?;
        if !rpc_shaped(&value) {
            return None;
        }
        let text = if omit_errors(&mut value) {
            serde_json::to_string(&value).ok()?
        } else {
            text
        };
        Some(self.targets.scrub(text))
    }

    /// The entry for a frame, or `None`, counted, for a text frame whose content says no source,
    /// an RPC frame that cannot be cleared, or a close frame of a socket that never said one.
    fn ws_entry(&mut self, frame: Received) -> Option<WsEntry> {
        let t = self.t(frame.at);
        let (source, kind, data, code) = match frame.payload {
            Payload::Text(text) => {
                let Some(source) = content_source(&text) else {
                    self.unclassified = self.unclassified.saturating_add(1);
                    return None;
                };
                self.sockets.insert(frame.socket, source);
                let text = match source {
                    WsSource::Rpc => {
                        let Some(cleared) = self.cleared_rpc(text) else {
                            self.uncleared = self.uncleared.saturating_add(1);
                            return None;
                        };
                        cleared
                    }
                    WsSource::Clob => text,
                };
                (source, WsKind::Text, Some(text), None)
            }
            Payload::Close(code) => {
                let Some(source) = self.sockets.remove(&frame.socket) else {
                    self.unclassified = self.unclassified.saturating_add(1);
                    return None;
                };
                (source, WsKind::Close, None, code)
            }
        };
        Some(WsEntry {
            seq: self.ws.count,
            t,
            source,
            kind,
            data,
            code,
        })
    }

    /// Appends `line` to its file, unless it would take the files past the size asked for: then
    /// it halts the recording and leaves out this entry and every later one.
    fn append(
        &mut self,
        files: &mut Files,
        stream: Stream,
        line: &[u8],
        halt: &watch::Sender<Option<Halt>>,
    ) -> io::Result<()> {
        let len = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if self.full || self.total.saturating_add(len) > self.max_bytes {
            self.full = true;
            self.over_size = self.over_size.saturating_add(1);
            halt_once(halt, Halt::Size);
            return Ok(());
        }
        let (file, tally) = match stream {
            Stream::Http => (&mut files.http, &mut self.http),
            Stream::Ws => (&mut files.ws, &mut self.ws),
        };
        file.write_all(line)?;
        file.write_all(b"\n")?;
        tally.count = tally.count.saturating_add(1);
        tally.bytes = tally.bytes.saturating_add(len);
        self.total = self.total.saturating_add(len);
        Ok(())
    }

    fn written(self) -> Written {
        let stats = |file: &str, tally: Tally| StreamStats {
            file: file.to_owned(),
            count: tally.count,
            bytes: tally.bytes,
        };
        Written {
            streams: vec![stats(HTTP_FILE, self.http), stats(WS_FILE, self.ws)],
            unclassified: self.unclassified,
            uncleared: self.uncleared,
            over_size: self.over_size,
        }
    }
}

/// A response body as it is written.
enum Body {
    Text(String),
    Bytes(Vec<u8>),
    Omitted,
}

/// The members a JSON-RPC response may have.
const RESPONSE_MEMBERS: [&str; 4] = ["jsonrpc", "id", "result", "error"];

/// The members a JSON-RPC notification, such as a subscription's, may have.
const NOTIFICATION_MEMBERS: [&str; 3] = ["jsonrpc", "method", "params"];

/// Whether `value` is a JSON-RPC 2.0 response (an id and either a result or an error) or
/// notification (a method name and params), or a batch of one or more of them, with no member
/// besides those: any other shape, such as a gateway's `{"message": ...}`, could carry a key
/// where nothing omits it.
fn rpc_shaped(value: &Value) -> bool {
    match value {
        Value::Array(items) => !items.is_empty() && items.iter().all(rpc_message),
        message => rpc_message(message),
    }
}

/// Whether `value` is one JSON-RPC 2.0 response or notification, as [`rpc_shaped`] says.
fn rpc_message(value: &Value) -> bool {
    let Value::Object(members) = value else {
        return false;
    };
    let has = |name: &str| members.contains_key(name);
    let only = |allowed: &[&str]| members.keys().all(|name| allowed.contains(&name.as_str()));
    let response = has("id") && (has("result") != has("error")) && only(&RESPONSE_MEMBERS);
    let notification = members.get("method").is_some_and(Value::is_string)
        && has("params")
        && only(&NOTIFICATION_MEMBERS);
    members.get("jsonrpc").and_then(Value::as_str) == Some("2.0") && (response || notification)
}

/// Rewrites every JSON-RPC error in `value`, one response or a batch, as its numeric code, if it
/// has one, and a `message` of [`OMITTED`], so no other member name survives; an error that is
/// not an object becomes [`OMITTED`] whole. Whether it changed anything.
fn omit_errors(value: &mut Value) -> bool {
    match value {
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= omit_errors(item);
            }
            changed
        }
        Value::Object(fields) => match fields.get_mut("error") {
            Some(Value::Object(error)) => {
                let code = error.get("code").filter(|code| code.is_number()).cloned();
                error.clear();
                if let Some(code) = code {
                    error.insert("code".to_owned(), code);
                }
                error.insert("message".to_owned(), Value::String(OMITTED.to_owned()));
                true
            }
            Some(Value::Null) | None => false,
            Some(other) => {
                *other = Value::String(OMITTED.to_owned());
                true
            }
        },
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Any JSON, refused when an object at any depth names a member twice, its escapes decoded.
struct Unique;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with no member named twice in one object")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Unique, A::Error> {
        while items.next_element::<Unique>()?.is_some() {}
        Ok(Unique)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Unique, A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = members.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("a member named twice"));
            }
            members.next_value::<Unique>()?;
        }
        Ok(Unique)
    }
}

/// The JSON-RPC calls of a request body: one object or a batch, each call's method and params,
/// never its id.
fn rpc_calls(body: Option<&[u8]>) -> Vec<RpcCall> {
    let Some(value) = body.and_then(|body| serde_json::from_slice::<Value>(body).ok()) else {
        return Vec::new();
    };
    let calls = match value {
        Value::Array(calls) => calls,
        call => vec![call],
    };
    calls
        .into_iter()
        .filter_map(|mut call| {
            let method = call.get("method")?.as_str()?.to_owned();
            let params = call.get_mut("params").map_or(Value::Null, Value::take);
            Some(RpcCall { method, params })
        })
        .collect()
}

/// The source a text frame's content shows: a JSON-RPC message, alone or anywhere in an array, is
/// RPC, so it is cleared as RPC and never written raw; otherwise a CLOB event (alone or first of an
/// array) or `PONG` is CLOB.
fn content_source(text: &str) -> Option<WsSource> {
    if text == "PONG" {
        return Some(WsSource::Clob);
    }
    let value: Value = serde_json::from_str(text).ok()?;
    let items = match &value {
        Value::Array(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    if items.iter().any(rpc_marked) {
        Some(WsSource::Rpc)
    } else if items.first()?.get("event_type").is_some() {
        Some(WsSource::Clob)
    } else {
        None
    }
}

/// Whether `item` carries a mark of a JSON-RPC message: `jsonrpc`, an `id` with a `result` or
/// an `error`, or a `method` with `params`.
fn rpc_marked(item: &Value) -> bool {
    let has = |name: &str| item.get(name).is_some();
    has("jsonrpc")
        || (has("id") && (has("result") || has("error")))
        || (has("method") && has("params"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use polyzing_core::clock::SystemClock;
    use polyzing_net::tap::Drops;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    const T0: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

    /// The fake RPC endpoint, its key in the path.
    const RPC_URL: &str = "http://127.0.0.1:18004/v2/SECRET-KEY";

    /// Another, with a key too short for the scrub to treat as one.
    const SHORT_KEY_URL: &str = "http://127.0.0.1:18006/v2/abc123";

    fn targets() -> Targets {
        Targets::new(
            Url::parse("http://127.0.0.1:18001").unwrap(),
            Url::parse("http://127.0.0.1:18002").unwrap(),
            Url::parse("http://127.0.0.1:18003").unwrap(),
            vec![
                ("rpc-1".to_owned(), Url::parse(RPC_URL).unwrap()),
                ("rpc-2".to_owned(), Url::parse(SHORT_KEY_URL).unwrap()),
            ],
            &[Url::parse("ws://127.0.0.1:18005/ws/SOCKET-KEY?token=QUERY-KEY-1").unwrap()],
        )
        .unwrap()
    }

    /// An exchange a test reports, owned.
    struct Sent {
        at: UtcMillis,
        rpc: bool,
        method: &'static str,
        url: Url,
        request_body: Option<Vec<u8>>,
        status: Option<u16>,
        body: Vec<u8>,
    }

    impl Sent {
        fn view(&self) -> TappedHttp<'_> {
            TappedHttp {
                at: self.at,
                rpc: self.rpc,
                method: self.method,
                url: &self.url,
                request_body: self.request_body.as_deref(),
                outcome: match self.status {
                    Some(status) => TappedOutcome::Response {
                        status,
                        retry_after: Some("2"),
                        content_type: Some("application/json"),
                        body: &self.body,
                    },
                    None => TappedOutcome::Reset,
                },
            }
        }
    }

    fn get(url: &str, at: UtcMillis, body: &str) -> Sent {
        Sent {
            at,
            rpc: false,
            method: "GET",
            url: Url::parse(url).unwrap(),
            request_body: None,
            status: Some(200),
            body: body.as_bytes().to_vec(),
        }
    }

    fn rpc_call(body: &str) -> Sent {
        Sent {
            rpc: true,
            method: "POST",
            request_body: Some(
                br#"{"jsonrpc":"2.0","id":7,"method":"eth_getLogs","params":[{"fromBlock":"0x1"}]}"#
                    .to_vec(),
            ),
            ..get(RPC_URL, T0, body)
        }
    }

    /// What a test reports, in order.
    enum Told {
        Http(Sent),
        Frame(u64, Frame),
    }

    enum Frame {
        Text(&'static str),
        Close(Option<u16>),
    }

    fn frame(socket: u64, text: &'static str) -> Told {
        Told::Frame(socket, Frame::Text(text))
    }

    fn close(socket: u64, code: Option<u16>) -> Told {
        Told::Frame(socket, Frame::Close(code))
    }

    /// Tells `recorder` what a client would: the request as it starts, then the exchange.
    fn tell(recorder: &Recorder, told: &Told) {
        match told {
            Told::Http(sent) => {
                recorder.request(&TappedRequest {
                    rpc: sent.rpc,
                    url: &sent.url,
                });
                recorder.http(&sent.view());
            }
            Told::Frame(socket, payload) => recorder.frame(&TappedFrame {
                at: T0.saturating_add(Duration::from_millis(250)),
                socket: *socket,
                payload: match payload {
                    Frame::Text(text) => TappedPayload::Text(text),
                    Frame::Close(code) => TappedPayload::Close(*code),
                },
            }),
        }
    }

    /// What one writer run left.
    struct Run {
        written: Written,
        counted: Counted,
        halt: Option<Halt>,
        http: String,
        ws: String,
    }

    /// Runs the writer over `told` with `max_bytes`, moving the clock on to each exchange's time
    /// before its request starts.
    async fn write_all(max_bytes: u64, told: Vec<Told>) -> Run {
        let dir = TempDir::new().unwrap();
        let manual = ManualClock::new(T0);
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        let (recorder, writer) = start(dir.path(), Arc::new(targets()), clock, T0, max_bytes);
        for told in &told {
            if let Told::Http(sent) = told {
                let ahead = sent.at.saturating_duration_since(manual.now());
                manual.advance(ahead);
            }
            tell(&recorder, told);
        }
        let counted = recorder.counted();
        assert_eq!(counted.lost, 0);
        drop(recorder);
        let halt = writer.halt.clone();
        let written = writer.finish().await.unwrap();
        let read = |name| fs::read_to_string(dir.path().join(name)).unwrap();
        let halted = *halt.borrow();
        Run {
            written,
            counted,
            halt: halted,
            http: read(HTTP_FILE),
            ws: read(WS_FILE),
        }
    }

    fn entries<T: serde::de::DeserializeOwned>(text: &str) -> Vec<T> {
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn entries_keep_paths_and_calls_but_no_host_key_or_request_id() {
        let told = vec![
            Told::Http(get(
                "http://127.0.0.1:18001/v2/trades?user=0xabc&limit=100",
                T0.saturating_add(Duration::from_millis(1_500)),
                r#"[{"name":"Alice","size":1.50,"bio":""}]"#,
            )),
            Told::Http(rpc_call(r#"{"jsonrpc":"2.0","id":7,"result":[]}"#)),
            Told::Http(get("http://127.0.0.1:18009/elsewhere", T0, "{}")),
            Told::Http(Sent {
                status: None,
                ..get("http://127.0.0.1:18002/markets", T0, "")
            }),
            frame(1, "PONG"),
            close(1, Some(1013)),
            frame(
                2,
                r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{}}"#,
            ),
            close(3, None),
            frame(4, "[]"),
        ];
        let run = write_all(u64::MAX, told).await;
        assert_eq!(run.halt, None);
        assert_eq!(run.written.unclassified, 3);
        let http: Vec<HttpEntry> = entries(&run.http);
        assert_eq!(http.len(), 3);
        assert_eq!(http[0].seq, 0);
        assert_eq!(http[0].t, 1_500);
        assert_eq!(http[0].source, HttpSource::DataApi);
        assert_eq!(http[0].path.as_deref(), Some("/v2/trades"));
        assert_eq!(
            http[0].query,
            vec![
                ("user".to_owned(), "0xabc".to_owned()),
                ("limit".to_owned(), "100".to_owned())
            ]
        );
        assert_eq!(
            http[0].body.as_deref(),
            Some(r#"[{"name":"redacted","size":1.50,"bio":""}]"#)
        );
        assert_eq!(http[0].retry_after.as_deref(), Some("2"));
        assert_eq!(http[1].source, HttpSource::Rpc("rpc-1".to_owned()));
        assert_eq!(http[1].path, None);
        assert_eq!(http[1].rpc.len(), 1);
        assert_eq!(http[1].rpc[0].method, "eth_getLogs");
        assert_eq!(http[2].source, HttpSource::Gamma);
        assert_eq!(http[2].outcome, HttpOutcome::Reset);
        let ws: Vec<WsEntry> = entries(&run.ws);
        let shown: Vec<_> = ws
            .iter()
            .map(|entry| (entry.seq, entry.source, entry.kind, entry.code))
            .collect();
        assert_eq!(
            shown,
            vec![
                (0, WsSource::Clob, WsKind::Text, None),
                (1, WsSource::Clob, WsKind::Close, Some(1013)),
                (2, WsSource::Rpc, WsKind::Text, None),
            ]
        );
        let everything = serde_json::to_string(&(http, ws)).unwrap();
        for secret in ["SECRET-KEY", "127.0.0.1", "18004", "\"id\""] {
            assert!(!everything.contains(secret), "{secret}: {everything}");
        }
    }

    #[tokio::test]
    async fn rpc_bodies_and_frames_are_scrubbed_of_every_rpc_url_part() {
        let echo = format!(
            r#"no such key: /v2/SECRET-KEY at {RPC_URL}, or SECRET-KEY on 127.0.0.1:18004"#
        );
        let told = vec![
            Told::Http(rpc_call(&format!(
                r#"{{"jsonrpc":"2.0","id":7,"error":{{"code":-32000,"message":"{echo}"}}}}"#
            ))),
            Told::Http(rpc_call(&format!(
                r#"{{"jsonrpc":"2.0","id":8,"result":"{echo}"}}"#
            ))),
            frame(
                2,
                r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{"result":"ws://127.0.0.1:18005/ws/SOCKET-KEY?token=QUERY-KEY-1 refused QUERY-KEY-1"}}"#,
            ),
        ];
        let run = write_all(u64::MAX, told).await;
        let everything = format!("{}{}", run.http, run.ws);
        for secret in [
            "SECRET-KEY",
            "SOCKET-KEY",
            "QUERY-KEY-1",
            "127.0.0.1",
            "18004",
            "/v2/",
        ] {
            assert!(!everything.contains(secret), "{secret}: {everything}");
        }
        let http: Vec<HttpEntry> = entries(&run.http);
        let error: Value = serde_json::from_str(http[0].body.as_deref().unwrap()).unwrap();
        assert_eq!(
            error,
            serde_json::json!({"jsonrpc": "2.0", "id": 7, "error": {"code": -32000, "message": "omitted"}}),
            "an error keeps its code and id"
        );
        let result: Value = serde_json::from_str(http[1].body.as_deref().unwrap()).unwrap();
        assert_eq!(
            result["result"],
            "no such key: redacted at redacted, or redacted on redacted"
        );
        let ws: Vec<WsEntry> = entries(&run.ws);
        let frame: Value = serde_json::from_str(ws[0].data.as_deref().unwrap()).unwrap();
        assert_eq!(frame["params"]["result"], "redacted refused redacted");
    }

    /// An exchange with the provider whose key is short.
    fn short_key_call(body: &str) -> Sent {
        Sent {
            url: Url::parse(SHORT_KEY_URL).unwrap(),
            ..rpc_call(body)
        }
    }

    #[tokio::test]
    async fn rpc_errors_are_written_without_message_or_data_and_rpc_text_that_is_not_json_not_at_all()
     {
        let told = vec![
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"invalid key abc123","data":{"key":"abc123"}}}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"invalid key \u0061bc123"}}"#,
            )),
            Told::Http(short_key_call(
                r#"[{"jsonrpc":"2.0","id":3,"result":"0x1"},{"jsonrpc":"2.0","id":4,"error":"abc123"}]"#,
            )),
            Told::Http(short_key_call(
                "<html><body>401: no such key abc123</body></html>",
            )),
            frame(
                5,
                r#"{"jsonrpc":"2.0","id":5,"error":{"code":-32000,"message":"key abc123 over its limit"}}"#,
            ),
            frame(5, "abc123 refused"),
        ];
        let run = write_all(u64::MAX, told).await;
        let everything = format!("{}{}", run.http, run.ws);
        assert!(!everything.contains("abc123"), "{everything}");
        assert!(!everything.contains("bc123"), "{everything}");
        let http: Vec<HttpEntry> = entries(&run.http);
        let bodies: Vec<Option<Value>> = http
            .iter()
            .map(|entry| {
                entry
                    .body
                    .as_deref()
                    .map(|body| serde_json::from_str(body).unwrap())
            })
            .collect();
        assert_eq!(
            bodies,
            vec![
                Some(
                    serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "omitted"}})
                ),
                Some(
                    serde_json::json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32001, "message": "omitted"}})
                ),
                Some(
                    serde_json::json!([{"jsonrpc": "2.0", "id": 3, "result": "0x1"}, {"jsonrpc": "2.0", "id": 4, "error": "omitted"}])
                ),
                None,
            ]
        );
        assert!(http[3].body_omitted, "the HTML page is left out");
        assert_eq!(run.written.uncleared, 1);
        let ws: Vec<WsEntry> = entries(&run.ws);
        assert_eq!(ws.len(), 1);
        let frame: Value = serde_json::from_str(ws[0].data.as_deref().unwrap()).unwrap();
        assert_eq!(frame["error"]["message"], "omitted");
        assert_eq!(frame["error"]["code"], -32000);
        assert_eq!(
            run.written.unclassified, 1,
            "a frame that is no JSON says no source"
        );
    }

    #[tokio::test]
    async fn rpc_json_of_any_other_shape_is_left_out_and_counted() {
        let notification = r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":"0x9","result":"0x1"}}"#;
        let told = vec![
            Told::Http(short_key_call(r#"{"message":"invalid key abc123"}"#)),
            Told::Http(short_key_call(r#""invalid key abc123""#)),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":1,"result":"0x1","message":"abc123"}"#,
            )),
            Told::Http(short_key_call(
                r#"[{"jsonrpc":"2.0","id":2,"result":"0x1"},{"message":"abc123"}]"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"1.0","id":3,"result":"abc123"}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":4,"error":{"code":"abc123","stack":"abc123"}}"#,
            )),
            Told::Http(short_key_call(notification)),
            frame(6, r#"{"message":"invalid key abc123"}"#),
            frame(6, r#""abc123""#),
            frame(6, r#"{"jsonrpc":"2.0","message":"abc123"}"#),
            frame(6, notification),
        ];
        let run = write_all(u64::MAX, told).await;
        let everything = format!("{}{}", run.http, run.ws);
        assert!(!everything.contains("bc123"), "{everything}");
        let http: Vec<HttpEntry> = entries(&run.http);
        let omitted: Vec<bool> = http.iter().map(|entry| entry.body_omitted).collect();
        assert_eq!(omitted, [true, true, true, true, true, false, false]);
        let error: Value = serde_json::from_str(http[5].body.as_deref().unwrap()).unwrap();
        assert_eq!(
            error,
            serde_json::json!({"jsonrpc": "2.0", "id": 4, "error": {"message": "omitted"}})
        );
        let kept: Value = serde_json::from_str(http[6].body.as_deref().unwrap()).unwrap();
        assert_eq!(kept["params"]["result"], "0x1");
        let ws: Vec<WsEntry> = entries(&run.ws);
        assert_eq!(ws.len(), 1, "only the notification frame");
        assert_eq!(
            run.written.unclassified, 2,
            "frames whose content says no source"
        );
        assert_eq!(
            run.written.uncleared, 6,
            "five bodies and the RPC frame of no shape"
        );
    }

    #[tokio::test]
    async fn rpc_messages_with_repeated_members_or_mixed_envelopes_are_left_out() {
        let told = vec![
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"abc123"},"error":{"code":-32000}}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":2,"result":{"a":"abc123","a":"0x1"}}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":3,"res\u0075lt":"abc123","result":"0x1"}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":4,"result":"abc123","error":{"code":-1}}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","method":7,"params":["abc123"]}"#,
            )),
            Told::Http(short_key_call("[]")),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":5,"error":{"code":-32000,"message":"x","data":"y","stack":"z"}}"#,
            )),
            Told::Http(short_key_call(
                r#"{"jsonrpc":"2.0","id":6,"error":{"code":"abc123"}}"#,
            )),
            frame(
                7,
                r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{"result":"abc123","result":"0x1"}}"#,
            ),
        ];
        let run = write_all(u64::MAX, told).await;
        let everything = format!("{}{}", run.http, run.ws);
        assert!(!everything.contains("bc123"), "{everything}");
        let http: Vec<HttpEntry> = entries(&run.http);
        let omitted: Vec<bool> = http.iter().map(|entry| entry.body_omitted).collect();
        assert_eq!(omitted, [true, true, true, true, true, true, false, false]);
        let bodies: Vec<Value> = http[6..]
            .iter()
            .map(|entry| serde_json::from_str(entry.body.as_deref().unwrap()).unwrap())
            .collect();
        assert_eq!(
            bodies,
            [
                serde_json::json!({"jsonrpc": "2.0", "id": 5, "error": {"code": -32000, "message": "omitted"}}),
                serde_json::json!({"jsonrpc": "2.0", "id": 6, "error": {"message": "omitted"}}),
            ]
        );
        assert!(run.ws.is_empty(), "{}", run.ws);
        assert_eq!(run.written.uncleared, 7, "six bodies and the frame");
    }

    #[tokio::test]
    async fn a_profile_value_with_a_lone_surrogate_is_left_out_and_counted() {
        let told = vec![Told::Http(get(
            "http://127.0.0.1:18001/v2/trades",
            T0,
            r#"[{"name":"A\ud800","size":1}]"#,
        ))];
        let run = write_all(u64::MAX, told).await;
        let http: Vec<HttpEntry> = entries(&run.http);
        assert_eq!(http.len(), 1);
        assert!(http[0].body_omitted);
        assert_eq!(http[0].body, None);
        assert_eq!(run.written.uncleared, 1);
    }

    /// A clock that notes, each time it is read, whether the recorder's budget lock was held.
    struct LockProbe {
        inner: ManualClock,
        recorder: std::sync::OnceLock<std::sync::Weak<Recorder>>,
        held: Mutex<Vec<bool>>,
    }

    impl std::fmt::Debug for LockProbe {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LockProbe").finish_non_exhaustive()
        }
    }

    impl Clock for LockProbe {
        fn now(&self) -> UtcMillis {
            if let Some(recorder) = self.recorder.get().and_then(std::sync::Weak::upgrade) {
                let held = recorder.budget.try_lock().is_err();
                self.held.lock().unwrap().push(held);
            }
            self.inner.now()
        }

        fn sleep_until(&self, deadline: UtcMillis) -> polyzing_core::clock::Sleep {
            self.inner.sleep_until(deadline)
        }

        fn interval(&self, period: Duration) -> polyzing_core::clock::Interval {
            self.inner.interval(period)
        }
    }

    #[test]
    fn a_request_reads_the_clock_while_it_holds_the_budget_lock() {
        let probe = Arc::new(LockProbe {
            inner: ManualClock::new(T0),
            recorder: std::sync::OnceLock::new(),
            held: Mutex::new(Vec::new()),
        });
        let (stalled, _held) = stalled(4, u64::MAX);
        let recorder = Arc::new(Recorder {
            clock: Arc::clone(&probe) as Arc<dyn Clock>,
            ..stalled
        });
        probe.recorder.set(Arc::downgrade(&recorder)).unwrap();
        let url = Url::parse("http://127.0.0.1:18001/v2/trades").unwrap();
        recorder.request(&TappedRequest {
            rpc: false,
            url: &url,
        });
        assert_eq!(*probe.held.lock().unwrap(), [true]);
    }

    #[tokio::test]
    async fn a_body_that_cannot_be_cleared_is_left_out_and_counted() {
        let not_utf8 = Sent {
            body: vec![b'[', 0xff, b']'],
            ..get("http://127.0.0.1:18001/v2/positions", T0, "")
        };
        let rpc_not_utf8 = Sent {
            body: vec![0xff],
            ..rpc_call("")
        };
        let gamma_not_utf8 = Sent {
            body: vec![0xff],
            ..get("http://127.0.0.1:18002/markets", T0, "")
        };
        let told = vec![
            Told::Http(get(
                "http://127.0.0.1:18001/v2/trades",
                T0,
                r#"[{"name":"Alice"#,
            )),
            Told::Http(get(
                "http://127.0.0.1:18001/v2/trades",
                T0,
                "Too Many Requests",
            )),
            Told::Http(get(
                "http://127.0.0.1:18001/v2/trades",
                T0,
                r#"[{"name":"A\q","size":1}]"#,
            )),
            Told::Http(not_utf8),
            Told::Http(rpc_not_utf8),
            Told::Http(gamma_not_utf8),
        ];
        let run = write_all(u64::MAX, told).await;
        assert_eq!(run.written.uncleared, 5);
        let http: Vec<HttpEntry> = entries(&run.http);
        let omitted: Vec<_> = http
            .iter()
            .map(|entry| {
                (
                    entry.body_omitted,
                    entry.body.is_some(),
                    entry.body_b64.is_some(),
                )
            })
            .collect();
        assert_eq!(
            omitted,
            vec![
                (true, false, false),
                (true, false, false),
                (true, false, false),
                (true, false, false),
                (true, false, false),
                (false, false, true),
            ]
        );
        assert!(!run.http.contains("Alice"), "{}", run.http);
        assert!(run.http.contains(r#""body_omitted":true"#));
    }

    #[tokio::test]
    async fn text_frames_of_no_source_are_dropped_even_on_a_known_socket() {
        let told = vec![
            frame(1, r#"{"event_type":"book"}"#),
            frame(1, "[]"),
            frame(1, r#"{"unknown":true}"#),
            close(1, None),
        ];
        let run = write_all(u64::MAX, told).await;
        assert_eq!(run.written.unclassified, 2);
        let ws: Vec<WsEntry> = entries(&run.ws);
        let kinds: Vec<_> = ws.iter().map(|entry| (entry.source, entry.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (WsSource::Clob, WsKind::Text),
                (WsSource::Clob, WsKind::Close)
            ]
        );
    }

    #[tokio::test]
    async fn an_array_with_an_rpc_message_anywhere_is_cleared_as_rpc() {
        let told = vec![
            frame(
                8,
                r#"[{"event_type":"book"},{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"abc123"},"error":{"code":-2}}]"#,
            ),
            frame(
                8,
                r#"[{"jsonrpc":"2.0","id":2,"result":"abc123"},{"event_type":"book"}]"#,
            ),
            frame(8, r#"[{"event_type":"book"},{"id":3,"result":"abc123"}]"#),
            frame(
                8,
                r#"[{"event_type":"book"},{"method":"x","params":["abc123"]}]"#,
            ),
            frame(
                8,
                r#"[{"event_type":"book","market":"m"},{"event_type":"price_change","market":"m"}]"#,
            ),
        ];
        let run = write_all(u64::MAX, told).await;
        assert!(!run.ws.contains("bc123"), "{}", run.ws);
        let ws: Vec<WsEntry> = entries(&run.ws);
        assert_eq!(ws.len(), 1, "{}", run.ws);
        assert_eq!(ws[0].source, WsSource::Clob);
        assert!(ws[0].data.as_deref().unwrap().contains("price_change"));
        assert_eq!(run.written.uncleared, 4, "each mixed frame once");
        assert_eq!(run.written.unclassified, 0);
    }

    #[test]
    fn two_polymarket_sources_on_one_origin_are_refused() {
        let url = |text: &str| Url::parse(text).unwrap();
        let shared = Targets::new(
            url("http://127.0.0.1:18001"),
            url("http://127.0.0.1:18002"),
            url("http://127.0.0.1:18001/clob"),
            vec![],
            &[],
        );
        assert_eq!(
            shared.err(),
            Some(SharedOrigin("POLYZING_DATA_API_URL", "POLYZING_CLOB_URL"))
        );
    }

    fn trades(count: u64, from_ms: u64) -> Vec<Told> {
        (0..count)
            .map(|n| {
                let at = T0.saturating_add(Duration::from_millis(from_ms + n));
                Told::Http(get("http://127.0.0.1:18001/v2/trades", at, "[]"))
            })
            .collect()
    }

    #[tokio::test]
    async fn a_full_window_is_within_budget_and_one_more_halts() {
        let mut told = trades(75, 0);
        told.extend(trades(75, 10_000));
        let run = write_all(u64::MAX, told).await;
        assert_eq!(run.halt, None);
        let trades_window = run
            .counted
            .budgets
            .iter()
            .find(|window| window.family == "data_api_trades")
            .unwrap();
        assert_eq!((trades_window.limit, trades_window.busiest), (75, 75));

        let run = write_all(u64::MAX, trades(76, 9_000)).await;
        assert_eq!(run.halt, Some(Halt::Budget), "76 within 9.0 s to 9.075 s");
        assert!(run.counted.breached);
        assert_eq!(
            run.http.lines().count(),
            76,
            "a budget halt still writes what comes"
        );
        let busiest: Vec<_> = run
            .counted
            .budgets
            .iter()
            .map(|w| (w.family.as_str(), w.busiest))
            .collect();
        assert!(busiest.contains(&("data_api_trades", 76)), "{busiest:?}");
        assert!(busiest.contains(&("data_api", 76)), "{busiest:?}");
        assert!(busiest.contains(&("clob_books", 0)), "{busiest:?}");
    }

    #[tokio::test]
    async fn the_size_limit_halts_and_nothing_later_is_written() {
        let small = || frame(1, "PONG");
        let line =
            r#"{"seq":0,"t":250,"source":"clob","kind":"text","data":"PONG"}"#.len() as u64 + 1;
        let run = write_all(2 * line, vec![small(), small(), small(), small()]).await;
        assert_eq!(run.halt, Some(Halt::Size));
        assert_eq!(run.ws.lines().count(), 2);
        assert_eq!(run.written.over_size, 2);
        assert_eq!(run.written.streams[1].bytes, 2 * line);
        let drops = Drops {
            over_size: run.written.over_size,
            ..Drops::default()
        };
        assert!(drops.truncate(), "entries left out truncate the recording");

        let run = write_all(2 * line, vec![small(), small()]).await;
        assert_eq!(run.halt, None, "exactly the size asked for fits");
        assert_eq!(run.ws.lines().count(), 2);
    }

    /// A recorder whose buffer nobody takes from, holding `reports` reports and `bytes` bytes.
    fn stalled(reports: usize, bytes: u64) -> (Recorder, mpsc::Receiver<Report>) {
        let (reports_tx, reports_rx) = mpsc::channel(reports);
        let recorder = Recorder {
            clock: Arc::new(ManualClock::new(T0)),
            targets: Arc::new(targets()),
            reports: reports_tx,
            queued: Arc::new(AtomicU64::new(0)),
            max_queued: bytes,
            lost: AtomicU64::new(0),
            reader_drops: AtomicU64::new(0),
            budget: Mutex::new(BudgetReplay::new(T0)),
            halt: Arc::new(watch::channel(None).0),
        };
        (recorder, reports_rx)
    }

    #[test]
    fn a_full_buffer_drops_and_counts_reports_and_the_recording_is_truncated() {
        // Bounded in reports: two fit, the third and fourth are lost.
        let (recorder, mut held) = stalled(2, u64::MAX);
        for _ in 0..4 {
            tell(&recorder, &frame(1, "PONG"));
        }
        let counted = recorder.counted();
        assert_eq!(counted.lost, 2);
        let drops = Drops {
            tap: counted.lost,
            ..Drops::default()
        };
        assert!(drops.truncate());
        assert_eq!(recorder.queued.load(Ordering::Acquire), 8);

        // Bounded in bytes: a 10-byte budget holds one PONG and then the next 4-byte one, but no
        // third; the room is checked before anything is copied.
        let (recorder, _held) = stalled(100, 10);
        for _ in 0..3 {
            tell(&recorder, &frame(1, "PONG"));
        }
        assert_eq!(recorder.counted().lost, 1);
        assert_eq!(recorder.queued.load(Ordering::Acquire), 8);
        let big = Sent {
            body: vec![b'x'; 64],
            ..get("http://127.0.0.1:18002/markets", T0, "")
        };
        tell(&recorder, &Told::Http(big));
        assert_eq!(recorder.counted().lost, 2);

        // Each report carries the bytes it was charged, for the writer to give back.
        let taken = held.try_recv().unwrap();
        assert_eq!(taken.size, 4);
    }

    #[test]
    fn a_report_either_limit_refuses_is_never_copied() {
        let copies = std::cell::Cell::new(0);
        let copy = || {
            copies.set(copies.get() + 1);
            Item::Frame(Received {
                at: T0,
                socket: 1,
                payload: Payload::Text("PONG".to_owned()),
            })
        };
        // A slot for one report, and plenty of bytes.
        let (recorder, _held) = stalled(1, u64::MAX);
        recorder.offer(4, copy);
        recorder.offer(4, copy);
        assert_eq!((copies.get(), recorder.counted().lost), (1, 1));
        assert_eq!(
            recorder.queued.load(Ordering::Acquire),
            4,
            "no bytes held for it"
        );

        // Plenty of slots, and bytes for one report: the refused one holds no slot either.
        copies.set(0);
        let (recorder, mut held) = stalled(100, 4);
        recorder.offer(4, copy);
        recorder.offer(4, copy);
        assert_eq!((copies.get(), recorder.counted().lost), (1, 1));
        drop(held.try_recv().unwrap());
        assert!(held.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_report_the_writer_took_admits_another_of_its_size() {
        let dir = TempDir::new().unwrap();
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(T0));
        let (recorder, writer) =
            start_with(dir.path(), Arc::new(targets()), clock, T0, u64::MAX, 4);
        for _ in 0..3 {
            tell(&recorder, &frame(1, "PONG"));
            let mut waited = 0;
            while recorder.queued.load(Ordering::Acquire) > 0 && waited < 400 {
                SystemClock.sleep(Duration::from_millis(5)).await;
                waited += 1;
            }
        }
        assert_eq!(recorder.counted().lost, 0);
        drop(recorder);
        writer.finish().await.unwrap();
        let ws = fs::read_to_string(dir.path().join(WS_FILE)).unwrap();
        assert_eq!(ws.lines().count(), 3);
    }

    #[tokio::test]
    async fn requests_are_timed_by_the_clock_read_under_the_replays_lock() {
        let dir = TempDir::new().unwrap();
        let manual = ManualClock::new(T0);
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        let (recorder, writer) = start(dir.path(), Arc::new(targets()), clock, T0, u64::MAX);
        let url = Url::parse("http://127.0.0.1:18001/v2/trades").unwrap();
        let request = TappedRequest {
            rpc: false,
            url: &url,
        };
        for _ in 0..75 {
            recorder.request(&request);
        }
        manual.advance(Duration::from_secs(10));
        for _ in 0..75 {
            recorder.request(&request);
        }
        assert!(!recorder.counted().breached, "a full bucket again 10 s on");
        recorder.request(&request);
        assert!(recorder.counted().breached);
        assert_eq!(*writer.halt.borrow(), Some(Halt::Budget));
        drop(recorder);
        writer.finish().await.unwrap();
    }

    #[test]
    fn reader_drops_are_counted_and_truncate_the_recording() {
        let (recorder, _held) = stalled(1, u64::MAX);
        recorder.reader_dropped(2);
        recorder.reader_dropped(3);
        let reader = recorder.counted().reader_drops;
        assert_eq!(reader, 5);
        assert!(
            Drops {
                reader,
                ..Drops::default()
            }
            .truncate()
        );
        assert!(
            !Drops {
                unclassified: 9,
                ..Drops::default()
            }
            .truncate(),
            "frames of no source are not the recording's traffic"
        );
    }
}
