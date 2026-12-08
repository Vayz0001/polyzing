//! U39: live-shaped latency from block time to COMMIT. #[ignore] benchmarks.
//!
//! The app runs in-process through `run_with` on the host clock with every Polymarket URL and the
//! RPC pointed at fakes on loopback, and one trade rule on a market of the recorded Gamma page, so
//! S1 runs and the market is known from the catalogue (no `/v2/tokens` wait). A modelled chain
//! mines a block every [`BLOCK_TIME`] carrying one S1 taker fill of that market's token, sends its
//! head, then its log, as a provider's socket does, without waiting for the alert; a poller
//! records each trade's alert as it appears. A block's time is in whole seconds, rounded down, and
//! the engine records but never delivers a fact from before its rule's activation (A §3.3, §6.3),
//! so the first block is mined at the next whole second after the rule is saved and S1 has
//! subscribed. Every trade must alert. The first [`WARMUP`] blocks are reported but not timed:
//! until heads come, the chain feed is stale and the Data API failover runs beside it.
//!
//! What is measured is the part of "block time to COMMIT" this process controls, as a bracket per
//! injected trade, from the moment the fake sends its log: the lower end is the trade's alert's
//! transition time (`transition.at`, the batch time the engine stamps before COMMIT, so COMMIT
//! comes after it), the upper end the moment a poll of `/v1/alerts` first returns that alert
//! (COMMIT came before it). Each poll is matched to its trade by the `tx` in the alert's facts.
//! The network part, log arrival after block time (p50 0.83 s, p95 1.28 s in the architecture's
//! measurements), is not measured: the fakes are on loopback. No end-to-end percentile is given:
//! adding these percentiles to the arrival percentiles would not be a percentile of the sum. S1 legs never wait for a block
//! to close; a followed wallet's S2/S3 group closes on the next head, which adds one block time by
//! design and is not measured here.
//!
//! Times come from `SystemClock`, in whole milliseconds. Run with `cargo test --release -p
//! polyzing --test it u39_bench_latency -- --ignored --nocapture`.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR};
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS,
};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::ids::TokenId;
use polyzing_core::time::parse_rfc3339;
use polyzing_e2e::app::{Auth, Client, InProcess, Method, Session};
use polyzing_e2e::quiet::expect;
use polyzing_e2e::scenario::transitions;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply};
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};

use crate::u25a_skeleton::PASSWORD;

/// Blocks timed, after [`WARMUP`].
const BLOCKS: usize = 40;
/// Blocks mined first and not timed: the chain feed starts stale, with the Data API failover
/// running beside it, until heads come.
const WARMUP: usize = 10;
/// Polygon's block time.
const BLOCK_TIME: Duration = Duration::from_secs(2);
/// The longest one alert may take, in real time.
const PATIENCE: Duration = Duration::from_secs(30);
/// How often the alert poll looks.
const POLL: Duration = Duration::from_millis(10);

const FIRST_BLOCK: u64 = 70_000_000;
/// `finalized` is this many blocks behind the head.
const DEPTH: u64 = 3;
/// The CTF exchange of the built-in contract registry, which S1 watches.
const CTF_EXCHANGE: &str = "0xe111180000d2663c0091e4f400237545b87b996b";
const ORDER_FILLED: &str = "0xd543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee";
const MAKER: &str = "0x1111111111111111111111111111111111111111";
/// Two shares in micro-shares, at 0.5.
const SHARES: u64 = 2_000_000;

const GAMMA_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/gamma/markets_keyset_updated_p1.json"
));
const TRADES_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/data_api/v2_trades_taker_p1.json"
));

/// The value at `per_mille` thousandths of `sorted`, at the index `per_mille` × (len − 1) / 1000
/// rounded to the nearest whole index (not nearest rank), or zero when it is empty.
fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    let Some(last) = sorted.len().checked_sub(1) else {
        return Duration::ZERO;
    };
    sorted[((last * per_mille + 500) / 1_000).min(last)]
}

fn word(value: u64) -> String {
    format!("{value:064x}")
}

fn address_word(address: &str) -> String {
    format!("{:0>64}", address.trim_start_matches("0x"))
}

fn block_hash(n: u64) -> String {
    format!("0x{:064x}", 0xb000_0000_0000_u64 + n)
}

fn quantity(value: &Value) -> Option<u64> {
    value
        .as_str()
        .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok())
}

pub(crate) fn answer(status: u16, body: Vec<u8>) -> Reply {
    Reply::Body {
        status,
        headers: Vec::new(),
        body,
    }
}

/// The recorded Gamma page as the last one, and its first market's condition id and first token.
fn catalogue() -> (Vec<u8>, String, TokenId) {
    let mut page: Value = serde_json::from_slice(GAMMA_PAGE).unwrap();
    page["next_cursor"] = Value::Null;
    let market = &page["markets"][0];
    let condition = market["conditionId"].as_str().unwrap().to_owned();
    let tokens: Vec<String> =
        serde_json::from_str(market["clobTokenIds"].as_str().unwrap()).unwrap();
    let token = tokens[0].parse().unwrap();
    (serde_json::to_vec(&page).unwrap(), condition, token)
}

/// The recorded Data API page `fixture` with no row and no next page: an empty feed's answer.
pub(crate) fn empty_page(fixture: &[u8]) -> Vec<u8> {
    let mut page: Value = serde_json::from_slice(fixture).unwrap();
    page["data"] = json!([]);
    page["pagination"]["has_more"] = json!(false);
    page["pagination"]["next_cursor"] = Value::Null;
    serde_json::to_vec(&page).unwrap()
}

/// The modelled chain: each block's time and logs.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    head: u64,
    blocks: BTreeMap<u64, (u64, Vec<Value>)>,
}

impl Ledger {
    fn header(&self, n: u64) -> Value {
        self.blocks.get(&n).map_or(Value::Null, |(time, _)| {
            json!({
                "number": format!("{n:#x}"),
                "hash": block_hash(n),
                "parentHash": block_hash(n.saturating_sub(1)),
                "timestamp": format!("{time:#x}"),
            })
        })
    }

    fn block_of(&self, at: &Value) -> Option<u64> {
        if let Some(hash) = at.get("blockHash").and_then(Value::as_str) {
            return self.blocks.keys().copied().find(|n| block_hash(*n) == hash);
        }
        match at.as_str() {
            Some("latest" | "pending") => Some(self.head),
            Some("finalized" | "safe") => Some(self.head.saturating_sub(DEPTH)),
            _ => quantity(at),
        }
    }

    /// Every log of the blocks `filter` names: they are all S1 fills, the only filter running.
    fn logs(&self, filter: &Value) -> Value {
        let blocks: Vec<u64> = match filter.get("blockHash").and_then(Value::as_str) {
            Some(hash) => self
                .blocks
                .keys()
                .copied()
                .filter(|n| block_hash(*n) == hash)
                .collect(),
            None => {
                let from = quantity(&filter["fromBlock"]).unwrap_or(self.head);
                let to = quantity(&filter["toBlock"]).unwrap_or(self.head);
                (from..=to.min(self.head)).collect()
            }
        };
        blocks
            .into_iter()
            .filter_map(|n| self.blocks.get(&n))
            .flat_map(|(_, logs)| logs.iter().cloned())
            .collect()
    }

    /// Mines the next block at `now`, with a taker fill of `token` in transaction `tx`;
    /// returns its header and log.
    pub(crate) fn mine(&mut self, now: UtcMillis, token: &TokenId, tx: u64) -> (Value, Value) {
        let time = u64::try_from(now.as_millis() / 1_000).unwrap();
        self.head += 1;
        let n = self.head;
        let token: String = token
            .as_be_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let data: String = [
            word(0),
            token,
            word(SHARES / 2),
            word(SHARES),
            word(0),
            word(0),
            word(0),
        ]
        .concat();
        let log = json!({
            "address": CTF_EXCHANGE,
            "topics": [
                ORDER_FILLED,
                format!("0x{}", word(tx)),
                format!("0x{}", address_word(MAKER)),
                format!("0x{}", address_word(CTF_EXCHANGE)),
            ],
            "data": format!("0x{data}"),
            "blockNumber": format!("{n:#x}"),
            "blockHash": block_hash(n),
            "transactionHash": format!("0x{tx:064x}"),
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false,
        });
        self.blocks.insert(n, (time, vec![log.clone()]));
        (self.header(n), log)
    }
}

/// Serves `ledger` on `rpc`.
fn serve(rpc: &FakeRpc, ledger: &Arc<Mutex<Ledger>>) {
    let chain = Arc::clone(ledger);
    rpc.on("eth_getBlockByNumber", move |params| {
        let chain = chain.lock().unwrap();
        RpcReply::Result(
            chain
                .block_of(&params[0])
                .map_or(Value::Null, |n| chain.header(n)),
        )
    });
    let chain = Arc::clone(ledger);
    rpc.on("eth_getBlockByHash", move |params| {
        let chain = chain.lock().unwrap();
        let n = chain.block_of(&json!({"blockHash": params[0]}));
        RpcReply::Result(n.map_or(Value::Null, |n| chain.header(n)))
    });
    let chain = Arc::clone(ledger);
    rpc.on("eth_getLogs", move |params| {
        RpcReply::Result(chain.lock().unwrap().logs(&params[0]))
    });
    rpc.on("eth_getTransactionReceipt", |_| {
        RpcReply::Result(Value::Null)
    });
}

/// The first sighting of each trade's alert, by the `tx` in its facts: its transition time and
/// when a poll first returned it.
type Sightings = Arc<Mutex<BTreeMap<String, (UtcMillis, UtcMillis)>>>;

/// Polls `/v1/alerts` every [`POLL`] until `stop`, recording each trade alert's first sighting.
async fn watch_alerts(client: Client, reader: String, sightings: Sightings, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let all = transitions(&client, Auth::Key(&reader)).await.unwrap();
        let polled = SystemClock.now();
        {
            let mut sightings = sightings.lock().unwrap();
            for transition in &all {
                let Some(tx) = transition["facts"]["tx"].as_str() else {
                    continue;
                };
                let at = transition["transition"]["at"].as_str().unwrap();
                sightings
                    .entry(tx.to_owned())
                    .or_insert_with(|| (parse_rfc3339(at).unwrap(), polled));
            }
        }
        SystemClock.sleep(POLL).await;
    }
}

fn report(name: &str, times: &mut [Duration]) {
    times.sort_unstable();
    println!(
        "block_to_commit {name}: {} trades, p50 {:?}, p95 {:?}, max {:?}",
        times.len(),
        percentile(times, 500),
        percentile(times, 950),
        times.last().copied().unwrap_or_default(),
    );
}

/// Every Polymarket URL and the RPC as fakes on loopback, the recorded Gamma page as the
/// catalogue, empty trade pages, and a modelled chain of ten blocks on the RPC.
pub(crate) struct Fakes {
    pub(crate) gamma: FakeGamma,
    pub(crate) data: FakeDataApi,
    pub(crate) clob: FakeClob,
    pub(crate) rpc: FakeRpc,
    pub(crate) ledger: Arc<Mutex<Ledger>>,
    /// The first market of the catalogue: its condition id and first token.
    pub(crate) condition: String,
    pub(crate) token: TokenId,
}

impl Fakes {
    pub(crate) async fn spawn() -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let (page, condition, token) = catalogue();
        let gamma = FakeGamma::spawn().await.unwrap();
        gamma.on("/markets/keyset", move |_| answer(200, page.clone()));
        let data = FakeDataApi::spawn().await.unwrap();
        let trades = empty_page(TRADES_PAGE);
        data.on("/v2/trades", move |_| answer(200, trades.clone()));
        let clob = FakeClob::spawn(Arc::clone(&clock)).await.unwrap();
        let rpc = FakeRpc::spawn(clock).await.unwrap();
        let ledger = Arc::new(Mutex::new(Ledger {
            head: FIRST_BLOCK - 1,
            ..Ledger::default()
        }));
        for tx in 0..10 {
            ledger.lock().unwrap().mine(SystemClock.now(), &token, tx);
        }
        serve(&rpc, &ledger);
        Self {
            gamma,
            data,
            clob,
            rpc,
            ledger,
            condition,
            token,
        }
    }

    /// Starts the app on `dir` with the fakes, sets it up and logs the Owner in.
    pub(crate) async fn start(&self, dir: &Path) -> (InProcess, Client, Session) {
        let data_dir = dir.join("data");
        let env = vec![
            (DATA_DIR, data_dir.to_str().unwrap().to_owned()),
            (BIND, "127.0.0.1:0".to_owned()),
            (DATA_API_URL, self.data.origin()),
            (GAMMA_URL, self.gamma.origin()),
            (CLOB_URL, self.clob.rest_origin()),
            (CLOB_WS_URL, self.clob.ws_url()),
            (RPC_WSS, self.rpc.ws_url()),
            (RPC_HTTPS, self.rpc.http_url()),
        ];
        let app = InProcess::start(env, Arc::new(SystemClock)).await.unwrap();
        let client = Client::new(app.addr()).unwrap();
        let token = std::fs::read_to_string(data_dir.join("setup-token")).unwrap();
        client.setup(token.trim_end(), PASSWORD).await.unwrap();
        let session = client.login(PASSWORD).await.unwrap();
        (app, client, session)
    }
}

/// `POST path` of `body` as the Owner, expecting 201.
pub(crate) async fn post(client: &Client, session: &Session, path: &str, body: &Value) -> Value {
    expect(client, session, (Method::POST, path), body, 201)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: about two minutes of real time; run in release with --ignored --nocapture"]
async fn log_arrival_to_commit_of_an_s1_trade_alert() {
    let fakes = Fakes::spawn().await;
    let dir = TempDir::new().unwrap();
    let (app, client, session) = fakes.start(dir.path()).await;
    let key = post(
        &client,
        &session,
        "/v1/keys",
        &json!({"scopes": ["alerts:read"]}),
    )
    .await;
    let reader = key["key"].as_str().unwrap().to_owned();
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Market trades",
        "trigger": {"kind": "trade", "wallets": "any", "markets": {"ids": [fakes.condition]}},
        "routes": [],
    });
    post(&client, &session, "/v1/rules", &rule).await;
    let deadline = SystemClock.now().saturating_add(PATIENCE);
    while !fakes
        .rpc
        .subscriptions()
        .iter()
        .any(|params| params[0] == "logs")
    {
        assert!(SystemClock.now() < deadline, "S1 never subscribed");
        SystemClock.sleep(POLL).await;
    }

    let sightings = Sightings::default();
    let stop = Arc::new(AtomicBool::new(false));
    let watcher = tokio::spawn(watch_alerts(
        client.clone(),
        reader.clone(),
        Arc::clone(&sightings),
        Arc::clone(&stop),
    ));
    // The first block's time, rounded down to its second, must not be before the rule's
    // activation, or its trade is recorded and never alerted.
    let next_second = (SystemClock.now().as_millis() / 1_000 + 1) * 1_000;
    SystemClock
        .sleep_until(UtcMillis::from_millis(next_second))
        .await;
    let mut sent = Vec::with_capacity(WARMUP + BLOCKS);
    for step in 0..WARMUP + BLOCKS {
        let begun = SystemClock.now();
        let tx = 1_000 + u64::try_from(step).unwrap();
        let (header, log) = fakes.ledger.lock().unwrap().mine(begun, &fakes.token, tx);
        fakes.rpc.notify(|params| params[0] == "newHeads", header);
        let at = SystemClock.now();
        let carried = fakes.rpc.notify(|params| params[0] == "logs", log);
        assert!(carried > 0, "no live S1 subscription carried the log");
        sent.push((format!("0x{tx:064x}"), at));
        SystemClock
            .sleep_until(begun.saturating_add(BLOCK_TIME))
            .await;
    }
    let measured = &sent[WARMUP..];
    let deadline = SystemClock.now().saturating_add(PATIENCE);
    loop {
        let missing: Vec<usize> = {
            let sightings = sightings.lock().unwrap();
            sent.iter()
                .enumerate()
                .filter(|(_, (tx, _))| !sightings.contains_key(tx))
                .map(|(step, _)| step)
                .collect()
        };
        if missing.is_empty() {
            break;
        }
        assert!(
            SystemClock.now() < deadline,
            "trades of these blocks never alerted, counted from 0 with {WARMUP} warm-up blocks: {missing:?}"
        );
        SystemClock.sleep(POLL).await;
    }
    stop.store(true, Ordering::Relaxed);
    watcher.await.unwrap();

    let sightings = sightings.lock().unwrap().clone();
    let bracket = |(tx, at): &(String, UtcMillis)| {
        sightings.get(tx).map(|(stamped, polled)| {
            (
                stamped.saturating_duration_since(*at),
                polled.saturating_duration_since(*at),
            )
        })
    };
    let ms = |bracket: Option<(Duration, Duration)>| {
        bracket.map_or_else(
            || "none".to_owned(),
            |(low, high)| format!("[{}, {}]", low.as_millis(), high.as_millis()),
        )
    };
    let warmup: Vec<_> = sent[..WARMUP]
        .iter()
        .map(|sent| ms(bracket(sent)))
        .collect();
    let brackets: Vec<_> = measured.iter().filter_map(bracket).collect();
    println!(
        "block_to_commit: warm-up trades, ms from the log sent to [transition time, first seen by a poll]: {}",
        warmup.join(" ")
    );
    println!(
        "block_to_commit: per trade, ms from the log sent to [transition time, first seen by a poll]: {}",
        brackets
            .iter()
            .map(|bracket| ms(Some(*bracket)))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let mut lower: Vec<_> = brackets.iter().map(|(low, _)| *low).collect();
    let mut upper: Vec<_> = brackets.iter().map(|(_, high)| *high).collect();
    report(
        "lower end, log sent to transition time (before COMMIT)",
        &mut lower,
    );
    report(
        "upper end, log sent to the alert first seen (after COMMIT)",
        &mut upper,
    );
    app.stop().await.unwrap().unwrap();
}
