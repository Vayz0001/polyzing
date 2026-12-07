//! U45g: `polyzing record` against fakes, with `ManualClock` and never the network.
//!
//! A book token recorded while the fake CLOB pushes a fall of its best bid is replayed into
//! fresh fakes, twice, through `record_with` again: each replay commits the alerts the recording
//! exported. Every input's rule runs, and nothing written names a host, an RPC key (the fake RPC's
//! URLs carry one), a request header or Discord. A burst of Data API requests over its 25% budget
//! stops the recording with `budget`, `--max-bytes` stops it with `size`, the stop signal and
//! the duration stop it cleanly, and each writes its manifest last.
//!
//! The tap is process-wide, so these tests take turns; it records only the app on the
//! recording's own clock, so the other tests of this binary running beside them never reach it.

#![cfg(test)]

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use polyzing::cli::UsageError;
use polyzing::cmd::record::{
    DEFAULT_DURATION, DEFAULT_MAX_BYTES, RecordArgs, RecordError, parse, record_with,
};
use polyzing_app::config::Env;
use polyzing_app::config::core::DATA_DIR;
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS,
};
use polyzing_app::run::Deps;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::seams::{StopTrigger, stop_signal};
use polyzing_e2e::scenario::wait_for;
use polyzing_net::http::{ClientKind, HttpClient, Request};
use polyzing_net::tap::{
    ALERTS_FILE, HTTP_FILE, HttpSource, MANIFEST_FILE, Manifest, Recording, StopReason, WS_FILE,
    WsKind, WsSource, load,
};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply};
use polyzing_testkit::fake_discord::FakeDiscord;
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use url::Url;

/// The recordings of this file take turns: the tap is process-wide.
static TAP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The longest a recording may take to start or stop, in real time.
const PATIENCE: Duration = Duration::from_secs(60);

/// When every recording's clock starts.
const T0: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

/// The token whose book is recorded.
const BOOK_TOKEN: &str = "12345";

/// The market the book frames name.
const BOOK_MARKET: &str = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

/// A followed wallet.
const WALLET: &str = "0x1111111111111111111111111111111111111111";

/// The key in the fake RPC's URLs.
const RPC_KEY: &str = "u45g-rpc-key-0123456789";

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn manual() -> (ManualClock, Arc<dyn Clock>) {
    let manual = ManualClock::new(T0);
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    (manual, clock)
}

async fn real_pause(duration: Duration) {
    SystemClock.sleep(duration).await;
}

/// A fake for every Polymarket URL and the RPC.
struct Fakes {
    data: FakeDataApi,
    gamma: FakeGamma,
    clob: FakeClob,
    rpc: FakeRpc,
}

impl Fakes {
    async fn spawn(clock: &Arc<dyn Clock>) -> Self {
        let gamma = FakeGamma::spawn().await.unwrap();
        gamma.set_resets(false);
        let rpc = FakeRpc::spawn(Arc::clone(clock)).await.unwrap();
        rpc.on("eth_chainId", |_| RpcReply::Result(json!("0x89")));
        rpc.on("eth_blockNumber", |_| RpcReply::Result(json!("0x42c1d80")));
        Self {
            data: FakeDataApi::spawn().await.unwrap(),
            gamma,
            clob: FakeClob::spawn(Arc::clone(clock)).await.unwrap(),
            rpc,
        }
    }

    /// The environment of a recording against the fakes, the RPC's URLs carrying [`RPC_KEY`].
    fn env(&self, data: &Path, extra: &[(&'static str, String)]) -> Env {
        let mut pairs = vec![
            (DATA_DIR, data.to_str().unwrap().to_owned()),
            (DATA_API_URL, self.data.origin()),
            (GAMMA_URL, self.gamma.origin()),
            (CLOB_URL, self.clob.rest_origin()),
            (CLOB_WS_URL, self.clob.ws_url()),
            (RPC_WSS, format!("{}/ws/{RPC_KEY}", self.rpc.ws_url())),
            (RPC_HTTPS, format!("{}/v2/{RPC_KEY}", self.rpc.http_url())),
        ];
        pairs.extend(extra.iter().cloned());
        Env::from_pairs(pairs)
    }

    /// The CLOB sockets open now that watch `token`. A `PONG` is the frame every socket takes
    /// without effect.
    fn book_sockets(&self, token: &str) -> usize {
        self.clob
            .send(|messages| subscribes(messages, token), "PONG")
    }

    /// Sends `frame` to the socket watching [`BOOK_TOKEN`].
    fn push(&self, frame: &str) {
        let sent = self
            .clob
            .send(|messages| subscribes(messages, BOOK_TOKEN), frame);
        assert_eq!(sent, 1, "one socket watches the token");
    }

    /// Waits until [`BOOK_TOKEN`] is watched; fails with the recording's outcome when it ends
    /// first.
    async fn until_watched(&self, running: &mut Running) {
        self.until_watched_as_time_passes(running, None).await;
    }

    /// [`Fakes::until_watched`], moving `manual` on a second at each look when given: a second
    /// CLOB socket to the same host waits its connect turn on the clock.
    async fn until_watched_as_time_passes(
        &self,
        running: &mut Running,
        manual: Option<&ManualClock>,
    ) {
        let ended = wait_for(PATIENCE, "the token's subscription", async || {
            if let Some(manual) = manual {
                manual.advance(Duration::from_secs(1));
            }
            Ok(if running.task.is_finished() {
                Ok(true)
            } else if self.book_sockets(BOOK_TOKEN) == 1 {
                Ok(false)
            } else {
                Err(format!("messages {:?}", self.clob.messages()))
            })
        })
        .await
        .unwrap();
        if ended {
            let outcome = (&mut running.task).await;
            assert!(!ended, "the recording ended first: {outcome:?}");
        }
    }
}

/// Whether a socket's messages so far leave `token` subscribed.
fn subscribes(messages: &[Value], token: &str) -> bool {
    let mut subscribed = false;
    for message in messages {
        let names = message["assets_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(token)));
        if names {
            subscribed = message["operation"] != "unsubscribe";
        }
    }
    subscribed
}

/// [`BOOK_TOKEN`]'s book at `at`: bids at 0.50 and 0.60, an ask at 0.70.
fn opening_book(at: UtcMillis) -> String {
    json!({
        "event_type": "book",
        "market": BOOK_MARKET,
        "asset_id": BOOK_TOKEN,
        "timestamp": at.as_millis().to_string(),
        "hash": "0",
        "bids": [{"price": "0.50", "size": "100"}, {"price": "0.60", "size": "100"}],
        "asks": [{"price": "0.70", "size": "100"}],
        "tick_size": "0.01",
        "last_trade_price": "0.6",
    })
    .to_string()
}

/// The 0.60 bid level of [`opening_book`] gone at `at`: the best bid falls to 0.50.
fn best_bid_gone(at: UtcMillis) -> String {
    json!({
        "event_type": "price_change",
        "market": BOOK_MARKET,
        "timestamp": at.as_millis().to_string(),
        "price_changes": [{
            "asset_id": BOOK_TOKEN, "price": "0.60", "size": "0", "side": "BUY", "hash": "0",
            "best_bid": "0.50", "best_ask": "0.70",
        }],
    })
    .to_string()
}

/// A recording running in a task, and its stop signal.
struct Running {
    stop: StopTrigger,
    task: JoinHandle<Result<Manifest, RecordError>>,
}

impl Running {
    fn start(env: Env, args: RecordArgs, clock: Arc<dyn Clock>) -> Self {
        let (stop, shutdown) = stop_signal();
        let task =
            tokio::spawn(async move { record_with(&env, args, Deps { clock, shutdown }).await });
        Self { stop, task }
    }

    /// Waits for the recording to end by itself.
    async fn ended(self) -> Manifest {
        let manifest = tokio::time::timeout(PATIENCE, self.task)
            .await
            .expect("the recording to end")
            .unwrap()
            .unwrap();
        drop(self.stop);
        manifest
    }

    /// Asks the recording to stop and waits for it.
    async fn stopped(self) -> Manifest {
        self.stop.stop();
        self.ended().await
    }
}

/// The args of a recording of [`BOOK_TOKEN`] into `out`.
fn book_args(out: &Path) -> RecordArgs {
    parse(&args(&[
        "--out",
        out.to_str().unwrap(),
        "--book-token",
        BOOK_TOKEN,
    ]))
    .unwrap()
}

/// Moves `manual` on a second at a time, with a real pause each, so batches commit.
async fn pass(manual: &ManualClock, seconds: u32) {
    for _ in 0..seconds {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
    }
}

/// Every file of the recording in `dir` but its scratch directory, which must be gone.
fn written(dir: &Path) -> String {
    assert!(
        !dir.join(".scratch").exists(),
        "the scratch directory is deleted"
    );
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    let shown: Vec<String> = names
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(shown, [ALERTS_FILE, HTTP_FILE, MANIFEST_FILE, WS_FILE]);
    names
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect()
}

// ---- parse ----

#[test]
fn parse_takes_every_option_and_fills_the_defaults() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("rec");
    let out_text = out.to_str().unwrap();
    let parsed = parse(&args(&["--out", out_text, "--lifecycle"])).unwrap();
    assert_eq!(parsed.out, out);
    assert_eq!(parsed.duration, DEFAULT_DURATION);
    assert_eq!(parsed.max_bytes, DEFAULT_MAX_BYTES);
    assert!(parsed.lifecycle && parsed.wallets.is_empty());

    let all = parse(&args(&[
        "--out",
        out_text,
        "--duration",
        "2h",
        "--wallet",
        WALLET,
        "--wallet",
        "0x2222222222222222222222222222222222222222",
        "--book-token",
        BOOK_TOKEN,
        "--lifecycle",
        "--large-trade",
        "2500.5",
        "--max-bytes",
        "1024",
    ]))
    .unwrap();
    assert_eq!(all.duration, Duration::from_secs(7_200));
    assert_eq!(all.wallets.len(), 2);
    assert_eq!(all.book_token.unwrap().to_string(), BOOK_TOKEN);
    assert_eq!(all.large_trade_usd.unwrap().to_string(), "2500.500000");
    assert_eq!(all.max_bytes, 1_024);
}

#[test]
fn parse_refuses_what_it_cannot_record() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("rec");
    let out = out.to_str().unwrap();
    let existing = dir.path().to_str().unwrap();
    let six: Vec<String> = (1..=6)
        .flat_map(|n| ["--wallet".to_owned(), format!("0x{:040x}", n)])
        .collect();
    let mut too_many = args(&["--out", out]);
    too_many.extend(six);
    let refused: Vec<(Vec<String>, &str)> = vec![
        (args(&["--lifecycle"]), "missing --out"),
        (
            args(&["--out", existing, "--lifecycle"]),
            "an existing --out",
        ),
        (args(&["--out", out]), "nothing to record"),
        (args(&["--out", out, "--wallet", "0x12"]), "a short wallet"),
        (
            args(&[
                "--out",
                out,
                "--wallet",
                "1111111111111111111111111111111111111111",
            ]),
            "no 0x",
        ),
        (too_many, "six wallets"),
        (
            args(&["--out", out, "--book-token", "1", "--book-token", "2"]),
            "two book tokens",
        ),
        (args(&["--out", out, "--book-token", "0x12"]), "a hex token"),
        (
            args(&["--out", out, "--lifecycle", "--duration", "3h"]),
            "over 2 h",
        ),
        (
            args(&["--out", out, "--lifecycle", "--duration", "0s"]),
            "zero duration",
        ),
        (
            args(&["--out", out, "--lifecycle", "--duration", "10"]),
            "no unit",
        ),
        (
            args(&["--out", out, "--lifecycle", "--max-bytes", "0"]),
            "zero bytes",
        ),
        (
            args(&["--out", out, "--lifecycle", "--max-bytes", "-1"]),
            "negative bytes",
        ),
        (
            args(&["--out", out, "--large-trade", "-5"]),
            "a negative threshold",
        ),
        (
            args(&["--out", out, "--large-trade", "0"]),
            "a zero threshold",
        ),
        (
            args(&["--out", out, "--lifecycle", "--lifecycle"]),
            "a repeated flag",
        ),
        (
            args(&["--out", out, "--lifecycle", "--bogus"]),
            "an unknown flag",
        ),
        (
            args(&["--out", out, "--lifecycle", "--duration"]),
            "a flag without its value",
        ),
    ];
    for (words, case) in refused {
        let error = parse(&words).unwrap_err();
        assert!(
            matches!(error, UsageError::Missing(_) | UsageError::Unexpected(_)),
            "{case}: {error:?}"
        );
    }
}

#[test]
fn the_binary_takes_record_and_refuses_it_without_an_out_directory() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_polyzing"))
        .args(["record", "--lifecycle"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("missing --out"), "{stderr}");
    assert!(!stderr.contains("not built"), "{stderr}");
}

// ---- recording against fakes ----

/// Serves the recorded HTTP answers of `source` from `fake`'s handlers by path, in order, the
/// last one again once they run out.
fn answers(
    recording: &Recording,
    source: &HttpSource,
) -> BTreeMap<String, Arc<Mutex<VecDeque<Reply>>>> {
    let mut by_path: BTreeMap<String, Arc<Mutex<VecDeque<Reply>>>> = BTreeMap::new();
    for entry in recording
        .http
        .iter()
        .filter(|entry| entry.source == *source)
    {
        let (Some(path), Some(status)) = (&entry.path, entry.status) else {
            continue;
        };
        let mut headers = Vec::new();
        if let Some(value) = &entry.content_type {
            headers.push(("content-type".to_owned(), value.clone()));
        }
        if let Some(value) = &entry.retry_after {
            headers.push(("retry-after".to_owned(), value.clone()));
        }
        let reply = Reply::Body {
            status,
            headers,
            body: entry.body_bytes().unwrap().unwrap_or_default(),
        };
        by_path
            .entry(path.clone())
            .or_default()
            .lock()
            .unwrap()
            .push_back(reply);
    }
    by_path
}

fn next(queue: &Mutex<VecDeque<Reply>>) -> Reply {
    let mut queue = queue.lock().unwrap();
    if queue.len() > 1 {
        queue.pop_front().unwrap()
    } else {
        queue.front().cloned().unwrap()
    }
}

/// Fresh fakes answering as the recording's did.
async fn replay_fakes(recording: &Recording, clock: &Arc<dyn Clock>) -> Fakes {
    let fakes = Fakes::spawn(clock).await;
    for (path, queue) in answers(recording, &HttpSource::DataApi) {
        fakes.data.on(&path, move |_| next(&queue));
    }
    for (path, queue) in answers(recording, &HttpSource::Gamma) {
        fakes.gamma.on(&path, move |_| next(&queue));
    }
    if let Some(queue) = answers(recording, &HttpSource::ClobRest).remove("/books") {
        fakes.clob.on_books(move |_| next(&queue));
    }
    fakes
}

/// Replays `recording` through `record_with` into `out`: the CLOB frames at their times once
/// the token is watched again. Returns the replay's own recording.
async fn replay(recording: &Recording, out: &Path) -> Recording {
    let manual = ManualClock::new(UtcMillis::from_millis(recording.manifest.started_at));
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let fakes = replay_fakes(recording, &clock).await;
    let dir = TempDir::new().unwrap();
    let env = fakes.env(&dir.path().join("data"), &[]);
    let mut running = Running::start(env, book_args(out), Arc::clone(&clock));
    fakes.until_watched(&mut running).await;
    let started = recording.manifest.started_at;
    for entry in &recording.ws {
        let (WsSource::Clob, WsKind::Text, Some(data)) = (entry.source, entry.kind, &entry.data)
        else {
            continue;
        };
        if data == "PONG" {
            continue;
        }
        let due = started.saturating_add(i64::try_from(entry.t).unwrap());
        let now = manual.now().as_millis();
        if due > now {
            manual.advance(Duration::from_millis(u64::try_from(due - now).unwrap()));
        }
        fakes.push(data);
    }
    pass(&manual, 20).await;
    running.stopped().await;
    load(out).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recording_replays_into_fresh_fakes_with_the_same_alerts_twice() {
    let _turn = TAP.lock().await;
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(&clock).await;
    let env = fakes.env(&dir.path().join("data"), &[]);
    let out = dir.path().join("recorded");
    let mut running = Running::start(env, book_args(&out), Arc::clone(&clock));
    fakes.until_watched(&mut running).await;
    fakes.push(&opening_book(manual.now()));
    fakes.push(&best_bid_gone(manual.now()));
    pass(&manual, 20).await;
    let manifest = running.stopped().await;
    assert_eq!(manifest.stop, StopReason::Signal);
    assert!(!manifest.truncated, "{manifest:?}");
    let recorded = load(&out).unwrap();
    assert_eq!(recorded.manifest, manifest);
    assert_eq!(recorded.alerts.len(), 1, "{:?}", recorded.alerts);
    let alert = &recorded.alerts[0];
    assert_eq!(
        (
            alert.rule.as_str(),
            alert.kind.as_str(),
            alert.transition.as_str()
        ),
        ("Recorded book", "book.price_move", "alert.fired")
    );
    assert!(!alert.fact.contains("rul_"), "no rule id: {}", alert.fact);
    let book_frames = recorded
        .ws
        .iter()
        .filter(|entry| {
            entry
                .data
                .as_deref()
                .is_some_and(|data| data.contains(BOOK_MARKET))
        })
        .count();
    assert_eq!(book_frames, 2);

    for round in ["first", "second"] {
        let replayed = replay(&recorded, &dir.path().join(round)).await;
        assert_eq!(replayed.alerts, recorded.alerts, "{round} replay");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_inputs_rule_runs_until_the_duration_and_nothing_names_a_host_key_header_or_discord()
{
    let _turn = TAP.lock().await;
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(&clock).await;
    let discord = FakeDiscord::spawn().await.unwrap();
    let env = fakes.env(
        &dir.path().join("data"),
        &[(DISCORD_PROXY, discord.origin())],
    );
    let out = dir.path().join("recorded");
    let words = [
        "--out",
        out.to_str().unwrap(),
        "--duration",
        "2m",
        "--wallet",
        WALLET,
        "--book-token",
        BOOK_TOKEN,
        "--lifecycle",
        "--large-trade",
        "1000",
    ];
    let mut running = Running::start(env, parse(&args(&words)).unwrap(), Arc::clone(&clock));
    fakes
        .until_watched_as_time_passes(&mut running, Some(&manual))
        .await;
    wait_for(PATIENCE, "an RPC call", async || {
        Ok(if fakes.rpc.calls().is_empty() {
            Err("none yet".to_owned())
        } else {
            Ok(())
        })
    })
    .await
    .unwrap();
    pass(&manual, 121).await;
    let manifest = running.ended().await;
    assert_eq!(manifest.stop, StopReason::Duration);
    assert!(manifest.duration_ms >= 120_000, "{manifest:?}");
    assert_eq!(manifest.inputs.wallets, [WALLET]);
    assert_eq!(manifest.inputs.book_token.as_deref(), Some(BOOK_TOKEN));
    assert!(manifest.inputs.lifecycle);
    assert_eq!(
        manifest.inputs.large_trade_usd.as_deref(),
        Some("1000.000000")
    );
    assert_eq!(manifest.providers.len(), 1);
    assert_eq!(
        (
            manifest.providers[0].label.as_str(),
            manifest.providers[0].https.as_str()
        ),
        ("rpc-1", "http")
    );

    let recorded = load(&out).unwrap();
    let sources: Vec<&HttpSource> = recorded.http.iter().map(|entry| &entry.source).collect();
    assert!(
        sources.contains(&&HttpSource::Rpc("rpc-1".to_owned())),
        "{sources:?}"
    );
    assert!(
        recorded
            .ws
            .iter()
            .any(|entry| entry.source == WsSource::Rpc),
        "an RPC frame"
    );
    assert!(
        recorded
            .ws
            .iter()
            .any(|entry| entry.source == WsSource::Clob),
        "a CLOB frame"
    );
    let everything = written(&out);
    let hosts = ["127.0.0.1", "localhost", "http://", "ws://"];
    let headers = ["user-agent", "polyzing/", "authorization", "x-api-key"];
    for forbidden in hosts.iter().chain(&headers).chain(&[RPC_KEY, "discord"]) {
        assert!(
            !everything.to_lowercase().contains(forbidden),
            "{forbidden} is written"
        );
    }
    assert!(discord.received().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_over_its_budget_stops_the_recording_with_budget() {
    let _turn = TAP.lock().await;
    let dir = TempDir::new().unwrap();
    let (_manual, clock) = manual();
    let fakes = Fakes::spawn(&clock).await;
    let env = fakes.env(&dir.path().join("data"), &[]);
    let out = dir.path().join("recorded");
    let mut running = Running::start(env, book_args(&out), Arc::clone(&clock));
    fakes.until_watched(&mut running).await;
    // Through a client on the recording's clock, as the app's own would: 76 trades pages within
    // one 10 s window, one over the family's 75.
    let client = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    let trades = Url::parse(&format!("{}/v2/trades", fakes.data.origin())).unwrap();
    for _ in 0..76 {
        client.send(Request::get(trades.clone())).await.unwrap();
    }
    let manifest = running.ended().await;
    assert_eq!(manifest.stop, StopReason::Budget);
    let window = manifest
        .budgets
        .iter()
        .find(|window| window.family == "data_api_trades")
        .unwrap();
    assert_eq!((window.limit, window.busiest), (75, 76));
    written(&out);
}

#[tokio::test(flavor = "multi_thread")]
async fn max_bytes_stops_the_recording_with_size_and_it_still_writes_a_manifest() {
    let _turn = TAP.lock().await;
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(&clock).await;
    let env = fakes.env(&dir.path().join("data"), &[]);
    let out = dir.path().join("recorded");
    let mut args = book_args(&out);
    args.max_bytes = 600;
    let mut running = Running::start(env, args, Arc::clone(&clock));
    fakes.until_watched(&mut running).await;
    for _ in 0..3 {
        fakes.push(&opening_book(manual.now()));
    }
    let manifest = running.ended().await;
    assert_eq!(manifest.stop, StopReason::Size);
    let bytes: u64 = manifest.streams.iter().map(|stream| stream.bytes).sum();
    assert!(bytes <= 600, "{manifest:?}");
    assert!(manifest.drops.over_size >= 1, "{manifest:?}");
    written(&out);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stop_signal_shuts_the_recording_down_cleanly() {
    let _turn = TAP.lock().await;
    let dir = TempDir::new().unwrap();
    let (_manual, clock) = manual();
    let fakes = Fakes::spawn(&clock).await;
    let env = fakes.env(&dir.path().join("data"), &[]);
    let out = dir.path().join("recorded");
    let mut running = Running::start(env, book_args(&out), Arc::clone(&clock));
    fakes.until_watched(&mut running).await;
    let manifest = running.stopped().await;
    assert_eq!(manifest.stop, StopReason::Signal);
    assert_eq!(manifest.duration_ms, 0, "the clock never moved");
    assert!(!manifest.truncated);
    written(&out);
    wait_for(PATIENCE, "the book socket to close", async || {
        Ok(if fakes.clob.send(|_| true, "PONG") == 0 {
            Ok(())
        } else {
            Err("open".to_owned())
        })
    })
    .await
    .unwrap();
}
