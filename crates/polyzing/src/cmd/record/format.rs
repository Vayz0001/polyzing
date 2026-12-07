//! The recorder: the [`Tap`] `record` installs, and the writer that turns what it is told into the
//! recording's files (the format is `polyzing_net::tap`'s).
//!
//! The tap offers each report to a bounded buffer and never waits: a report that does not fit is
//! dropped and counted, and the manifest marks the run truncated. One blocking thread takes the
//! reports in arrival order, names each one's source, redacts Data API bodies, and appends it to
//! `http.jsonl` or `ws.jsonl`. RPC entries keep the calls of the request body and never the URL,
//! where a provider's key lives; Polymarket entries keep the path and query, never the host.
//! Socket frames are told apart by content: JSON-RPC frames are RPC, CLOB events and its `PONG`
//! are CLOB, and a frame that says neither (a close frame, an empty array) takes the source its
//! socket's earlier frames showed.
//!
//! The writer also counts requests per budget family in 10 s windows from the start and keeps
//! each family's busiest window. A window over its family's limit, or an entry that would take
//! the files past the size asked for, halts the recording: the writer says why on [`Writer`]'s
//! halt channel, and after a size halt it writes nothing more.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_net::budget::{self, Family};
use polyzing_net::tap::{
    BudgetWindow, HTTP_FILE, HttpEntry, HttpOutcome, HttpSource, RpcCall, StreamStats, Tap,
    TappedFrame, TappedHttp, TappedOutcome, TappedPayload, WS_FILE, WsEntry, WsKind, WsSource,
    base64_encode,
};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use url::Url;

use super::redact::redact;

/// The reports the buffer holds before the tap starts dropping them.
const BUFFER: usize = 4_096;

/// The length of a budget window, in milliseconds.
const WINDOW_MS: u64 = 10_000;

/// Which requests count against a budget family.
type Counts = fn(&HttpSource, &str) -> bool;

/// The request budget families of `polyzing_net::budget` with their limits per 10 s, which the
/// tests hold to the families' own amounts, and the requests each counts. RPC compute units are
/// budgeted per provider by the chain parts and are not windowed here.
const FAMILIES: [(Family, u32, Counts); 5] = [
    (budget::DATA_API, 200, |source, path| {
        *source == HttpSource::DataApi && path.starts_with("/v2/")
    }),
    (budget::DATA_API_TRADES, 75, |source, path| {
        *source == HttpSource::DataApi && path == "/v2/trades"
    }),
    (budget::DATA_API_POSITIONS, 50, |source, path| {
        *source == HttpSource::DataApi && path == "/v2/positions"
    }),
    (budget::GAMMA_MARKETS, 75, |source, path| {
        *source == HttpSource::Gamma && path.starts_with("/markets")
    }),
    (budget::CLOB_BOOKS, 125, |source, path| {
        *source == HttpSource::ClobRest && path == "/books"
    }),
];

/// Where the app's requests go: the Polymarket origins and each RPC provider's label and HTTP
/// endpoint. Held in memory only; nothing of a URL but a Polymarket path and query is written.
#[derive(Clone)]
pub(super) struct Targets {
    /// The Data API's origin.
    pub data_api: Url,
    /// Gamma's origin.
    pub gamma: Url,
    /// The CLOB's REST origin.
    pub clob: Url,
    /// Each provider's label and HTTP endpoint.
    pub rpc: Vec<(String, Url)>,
}

impl Targets {
    /// The source of an exchange, or `None` for a URL the app was not configured with.
    fn source(&self, exchange: &TappedHttp) -> Option<HttpSource> {
        let url = &exchange.url;
        if exchange.rpc {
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
}

/// Why the writer halted the recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Halt {
    /// The files reached the size asked for.
    Size,
    /// A budget window went over its limit.
    Budget,
    /// Writing failed; [`Writer::finish`] says why.
    Failed,
}

/// One report of the tap.
enum Report {
    Http(TappedHttp),
    Frame(TappedFrame),
}

/// The tap: offers every report to the writer's buffer without waiting.
pub(super) struct Recorder {
    clock: Arc<dyn Clock>,
    reports: mpsc::Sender<Report>,
    lost: AtomicU64,
}

impl Recorder {
    /// The reports the buffer had no room for.
    pub(super) fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }

    fn offer(&self, report: Report) {
        if self.reports.try_send(report).is_err() {
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Tap for Recorder {
    fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn http(&self, exchange: TappedHttp) {
        self.offer(Report::Http(exchange));
    }

    fn frame(&self, frame: TappedFrame) {
        self.offer(Report::Frame(frame));
    }
}

/// What the writer wrote, once every report was taken.
#[derive(Debug)]
pub(super) struct Written {
    /// Each file's entries and bytes.
    pub streams: Vec<StreamStats>,
    /// Each budget family's busiest window.
    pub budgets: Vec<BudgetWindow>,
    /// Reports of no known source.
    pub unclassified: u64,
    /// Entries left out after the size halt.
    pub over_size: u64,
}

/// The writer thread and its halt channel.
pub(super) struct Writer {
    task: JoinHandle<io::Result<Written>>,
    /// Set once, when the writer halts the recording.
    pub halt: watch::Receiver<Option<Halt>>,
}

impl Writer {
    /// Waits for the writer to take every report and close its files. Every [`Recorder`] must be
    /// dropped first, or this waits for them.
    pub(super) async fn finish(self) -> io::Result<Written> {
        self.task.await.map_err(io::Error::other)?
    }
}

/// Starts the writer on new files in `out` and returns the tap that feeds it; entry times count
/// from `started_at` on `clock`.
pub(super) fn start(
    out: &Path,
    targets: Targets,
    clock: Arc<dyn Clock>,
    started_at: UtcMillis,
    max_bytes: u64,
) -> (Arc<Recorder>, Writer) {
    let (reports_tx, reports) = mpsc::channel(BUFFER);
    let (halt_tx, halt) = watch::channel(None);
    let recorder = Arc::new(Recorder {
        clock,
        reports: reports_tx,
        lost: AtomicU64::new(0),
    });
    let out = out.to_path_buf();
    let task = tokio::task::spawn_blocking(move || {
        let state = State::new(targets, started_at, max_bytes);
        let result = Files::create(&out).and_then(|files| state.run(reports, files, &halt_tx));
        if result.is_err() {
            halt_once(&halt_tx, Halt::Failed);
        }
        result
    });
    (recorder, Writer { task, halt })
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

/// One budget family's windows.
struct Window {
    family: Family,
    limit: u32,
    counts: Counts,
    window: u64,
    count: u64,
    busiest: u64,
}

/// The writer's state between reports.
struct State {
    targets: Targets,
    started_at: UtcMillis,
    max_bytes: u64,
    total: u64,
    http: Tally,
    ws: Tally,
    windows: Vec<Window>,
    /// Each open socket's source, from its frames so far.
    sockets: BTreeMap<u64, WsSource>,
    unclassified: u64,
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
    fn new(targets: Targets, started_at: UtcMillis, max_bytes: u64) -> Self {
        Self {
            targets,
            started_at,
            max_bytes,
            total: 0,
            http: Tally::default(),
            ws: Tally::default(),
            windows: FAMILIES
                .iter()
                .map(|(family, limit, counts)| Window {
                    family: *family,
                    limit: *limit,
                    counts: *counts,
                    window: 0,
                    count: 0,
                    busiest: 0,
                })
                .collect(),
            sockets: BTreeMap::new(),
            unclassified: 0,
            over_size: 0,
            full: false,
        }
    }

    /// Takes reports until every sender is gone, then flushes the files.
    fn run(
        mut self,
        mut reports: mpsc::Receiver<Report>,
        mut files: Files,
        halt: &watch::Sender<Option<Halt>>,
    ) -> io::Result<Written> {
        while let Some(report) = reports.blocking_recv() {
            let entry = match report {
                Report::Http(exchange) => self
                    .http_entry(exchange, halt)
                    .map(|entry| serde_json::to_vec(&entry).map(|line| (Stream::Http, line))),
                Report::Frame(frame) => self
                    .ws_entry(frame)
                    .map(|entry| serde_json::to_vec(&entry).map(|line| (Stream::Ws, line))),
            };
            match entry {
                None => self.unclassified = self.unclassified.saturating_add(1),
                Some(line) => {
                    let (stream, line) = line.map_err(io::Error::other)?;
                    self.append(&mut files, stream, &line, halt)?;
                }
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

    /// The entry for an exchange, or `None` when its URL is none the app was configured with.
    fn http_entry(
        &mut self,
        exchange: TappedHttp,
        halt: &watch::Sender<Option<Halt>>,
    ) -> Option<HttpEntry> {
        let source = self.targets.source(&exchange)?;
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
        if let Some(path) = &path {
            self.count_request(&source, path, t, halt);
        }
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
        };
        match exchange.outcome {
            TappedOutcome::Response {
                status,
                retry_after,
                content_type,
                body,
            } => {
                entry.outcome = HttpOutcome::Response;
                entry.status = Some(status);
                entry.retry_after = retry_after;
                entry.content_type = content_type;
                match String::from_utf8(body) {
                    Ok(text) if entry.source == HttpSource::DataApi => {
                        let redacted = match redact(&text) {
                            Cow::Owned(redacted) => Some(redacted),
                            Cow::Borrowed(_) => None,
                        };
                        entry.body = Some(redacted.unwrap_or(text));
                    }
                    Ok(text) => entry.body = Some(text),
                    Err(error) => entry.body_b64 = Some(base64_encode(error.as_bytes())),
                }
            }
            TappedOutcome::Reset => entry.outcome = HttpOutcome::Reset,
            TappedOutcome::Timeout => entry.outcome = HttpOutcome::Timeout,
            TappedOutcome::Failed => entry.outcome = HttpOutcome::Failed,
        }
        Some(entry)
    }

    /// Counts a request in its families' current windows; halts on one over its limit.
    fn count_request(
        &mut self,
        source: &HttpSource,
        path: &str,
        t: u64,
        halt: &watch::Sender<Option<Halt>>,
    ) {
        let window = t / WINDOW_MS;
        let mut over = false;
        for family in &mut self.windows {
            if !(family.counts)(source, path) {
                continue;
            }
            if family.window != window {
                family.window = window;
                family.count = 0;
            }
            family.count = family.count.saturating_add(1);
            family.busiest = family.busiest.max(family.count);
            over |= family.count > u64::from(family.limit);
        }
        if over {
            halt_once(halt, Halt::Budget);
        }
    }

    /// The entry for a frame, or `None` when neither it nor its socket says which source it is.
    fn ws_entry(&mut self, frame: TappedFrame) -> Option<WsEntry> {
        let t = self.t(frame.at);
        let (kind, data, code, by_content) = match frame.payload {
            TappedPayload::Text(text) => {
                let source = content_source(&text);
                (WsKind::Text, Some(text), None, source)
            }
            TappedPayload::Close(code) => (WsKind::Close, None, code, None),
        };
        let source = match by_content {
            Some(source) => {
                self.sockets.insert(frame.socket, source);
                source
            }
            None => *self.sockets.get(&frame.socket)?,
        };
        if kind == WsKind::Close {
            self.sockets.remove(&frame.socket);
        }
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
            budgets: self
                .windows
                .iter()
                .map(|family| BudgetWindow {
                    family: family.family.name().to_owned(),
                    limit: family.limit,
                    busiest: family.busiest,
                })
                .collect(),
            unclassified: self.unclassified,
            over_size: self.over_size,
        }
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

/// The source a text frame's content shows: a JSON-RPC message is RPC, a CLOB event (alone or
/// first of an array) or `PONG` is CLOB.
fn content_source(text: &str) -> Option<WsSource> {
    if text == "PONG" {
        return Some(WsSource::Clob);
    }
    let value: Value = serde_json::from_str(text).ok()?;
    let first = match &value {
        Value::Array(items) => items.first()?,
        other => other,
    };
    if first.get("jsonrpc").is_some() {
        Some(WsSource::Rpc)
    } else if first.get("event_type").is_some() {
        Some(WsSource::Clob)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use polyzing_net::budget::{Budget, BudgetError};
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    const T0: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

    fn targets() -> Targets {
        Targets {
            data_api: Url::parse("http://127.0.0.1:18001").unwrap(),
            gamma: Url::parse("http://127.0.0.1:18002").unwrap(),
            clob: Url::parse("http://127.0.0.1:18003").unwrap(),
            rpc: vec![(
                "rpc-1".to_owned(),
                Url::parse("http://127.0.0.1:18004/v2/SECRET-KEY").unwrap(),
            )],
        }
    }

    fn get(url: &str, at: UtcMillis, body: &str) -> TappedHttp {
        TappedHttp {
            at,
            rpc: false,
            method: "GET".to_owned(),
            url: Url::parse(url).unwrap(),
            request_body: None,
            outcome: TappedOutcome::Response {
                status: 200,
                retry_after: Some("2".to_owned()),
                content_type: Some("application/json".to_owned()),
                body: body.as_bytes().to_vec(),
            },
        }
    }

    fn frame(socket: u64, payload: TappedPayload) -> TappedFrame {
        TappedFrame {
            at: T0.saturating_add(std::time::Duration::from_millis(250)),
            socket,
            payload,
        }
    }

    /// Runs the writer over `reports` with `max_bytes`; returns what it wrote, its halt and the
    /// two files.
    async fn write_all(
        max_bytes: u64,
        reports: Vec<Report>,
    ) -> (Written, Option<Halt>, String, String) {
        let dir = TempDir::new().unwrap();
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(T0));
        let (recorder, writer) = start(dir.path(), targets(), clock, T0, max_bytes);
        for report in reports {
            match report {
                Report::Http(exchange) => recorder.http(exchange),
                Report::Frame(frame) => recorder.frame(frame),
            }
        }
        assert_eq!(recorder.lost(), 0);
        drop(recorder);
        let halt = writer.halt.clone();
        let written = writer.finish().await.unwrap();
        let read = |name| fs::read_to_string(dir.path().join(name)).unwrap();
        let halted = *halt.borrow();
        (written, halted, read(HTTP_FILE), read(WS_FILE))
    }

    #[tokio::test]
    async fn the_limits_are_the_budget_families_own_amounts() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(T0));
        for (family, limit, _) in FAMILIES {
            let budget = Budget::new(Arc::clone(&clock), [family]).unwrap();
            assert_eq!(
                budget.acquire(&family, limit + 1).await,
                Err(BudgetError::OverCapacity {
                    family: family.name(),
                    cost: limit + 1
                }),
                "{}",
                family.name()
            );
            assert_eq!(
                budget.acquire(&family, limit).await,
                Ok(()),
                "{}",
                family.name()
            );
        }
    }

    #[tokio::test]
    async fn entries_keep_paths_and_calls_but_no_host_key_or_request_id() {
        let rpc_call = TappedHttp {
            rpc: true,
            method: "POST".to_owned(),
            request_body: Some(
                br#"{"jsonrpc":"2.0","id":7,"method":"eth_getLogs","params":[{"fromBlock":"0x1"}]}"#
                    .to_vec(),
            ),
            ..get("http://127.0.0.1:18004/v2/SECRET-KEY", T0, r#"{"jsonrpc":"2.0","id":7,"result":[]}"#)
        };
        let reports = vec![
            Report::Http(get(
                "http://127.0.0.1:18001/v2/trades?user=0xabc&limit=100",
                T0.saturating_add(std::time::Duration::from_millis(1_500)),
                r#"[{"name":"Alice","size":1.50,"bio":""}]"#,
            )),
            Report::Http(rpc_call),
            Report::Http(get("http://127.0.0.1:18009/elsewhere", T0, "{}")),
            Report::Http(TappedHttp {
                outcome: TappedOutcome::Reset,
                ..get("http://127.0.0.1:18002/markets", T0, "")
            }),
            Report::Frame(frame(1, TappedPayload::Text("PONG".to_owned()))),
            Report::Frame(frame(1, TappedPayload::Close(Some(1013)))),
            Report::Frame(frame(
                2,
                TappedPayload::Text(
                    r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{}}"#.to_owned(),
                ),
            )),
            Report::Frame(frame(3, TappedPayload::Close(None))),
            Report::Frame(frame(4, TappedPayload::Text("[]".to_owned()))),
        ];
        let (written, halt, http, ws) = write_all(u64::MAX, reports).await;
        assert_eq!(halt, None);
        assert_eq!(written.unclassified, 3);
        let http: Vec<HttpEntry> = http
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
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
        let ws: Vec<WsEntry> = ws
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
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

    fn trades(count: u64, from_ms: u64) -> Vec<Report> {
        (0..count)
            .map(|n| {
                let at = T0.saturating_add(std::time::Duration::from_millis(from_ms + n));
                Report::Http(get("http://127.0.0.1:18001/v2/trades", at, "[]"))
            })
            .collect()
    }

    #[tokio::test]
    async fn a_full_window_is_within_budget_and_one_more_halts() {
        let mut reports = trades(75, 0);
        reports.extend(trades(75, 10_000));
        let (written, halt, _, _) = write_all(u64::MAX, reports).await;
        assert_eq!(halt, None);
        let trades_window = written
            .budgets
            .iter()
            .find(|window| window.family == "data_api_trades")
            .unwrap();
        assert_eq!((trades_window.limit, trades_window.busiest), (75, 75));

        let (written, halt, http, _) = write_all(u64::MAX, trades(76, 9_000)).await;
        assert_eq!(halt, Some(Halt::Budget), "76 within 9.0 s to 9.075 s");
        assert_eq!(
            http.lines().count(),
            76,
            "a budget halt still writes what comes"
        );
        let busiest: Vec<_> = written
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
        let small = || Report::Frame(frame(1, TappedPayload::Text("PONG".to_owned())));
        let line =
            r#"{"seq":0,"t":250,"source":"clob","kind":"text","data":"PONG"}"#.len() as u64 + 1;
        let (written, halt, _, ws) =
            write_all(2 * line, vec![small(), small(), small(), small()]).await;
        assert_eq!(halt, Some(Halt::Size));
        assert_eq!(ws.lines().count(), 2);
        assert_eq!(written.over_size, 2);
        assert_eq!(written.streams[1].bytes, 2 * line);

        let (_, halt, _, ws) = write_all(2 * line, vec![small(), small()]).await;
        assert_eq!(halt, None, "exactly the size asked for fits");
        assert_eq!(ws.lines().count(), 2);
    }
}
