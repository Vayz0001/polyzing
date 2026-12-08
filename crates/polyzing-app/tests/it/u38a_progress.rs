//! U38A: a running app hands out live progress watches: the chain task's stats and the engine's.
//! One S1 log fed to the fake RPC moves the chain's `frames_read` and `facts_sent` and the
//! engine's `facts_done`, which a harness waits on instead of time. The clock is a
//! `ManualClock`; every wait is on a watch, bounded by a real-time patience only to fail.

#![cfg(test)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS,
};
use polyzing_app::config::{Config, Env};
use polyzing_app::run::{Deps, RunningApp, run_with};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::entitlements::Limits;
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::seams::stop_signal;
use polyzing_sources::chain::pipeline::ChainStats;
use polyzing_store::rules::RuleStore as _;
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::FakeDataApi;
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::timeout;

/// 2025-11-30T12:00:00Z.
const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
const SECOND: Duration = Duration::from_secs(1);
/// How long a tick waits in real time for the chain task's check before it moves on.
const CHECK: Duration = Duration::from_secs(2);
/// How long, in real time, the test waits for what it watches before it fails: the engine's
/// commits run on real threads, however fast the clock is moved.
const PATIENCE: Duration = Duration::from_secs(60);
/// Steps a fill waits to be read before another goes: past S1's silence limit, so a
/// subscription that lost it is renewed meanwhile.
const FILL_STEPS: u32 = 8;
/// The virtual time each shutdown step moves on, and the real time it gives the app to end.
const STOP_STEP: Duration = Duration::from_millis(100);
const STOP_TURN: Duration = Duration::from_millis(20);
/// The modelled chain's first block.
const FIRST_BLOCK: u64 = 70_000_000;
/// Blocks `finalized` stays behind the head.
const DEPTH: u64 = 3;
/// The CTF Exchange: it emits `OrderFilled`, and is the taker of every S1 fill.
const CTF_EXCHANGE: &str = "0xe111180000d2663c0091e4f400237545b87b996b";
/// `OrderFilled`'s topic0.
const ORDER_FILLED: &str = "0xd543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee";
/// The wallet whose order the fill matches.
const MAKER: &str = "0x1111111111111111111111111111111111111111";

/// `value` as a 32-byte word, hex without `0x`.
fn word(value: u64) -> String {
    format!("{value:064x}")
}

/// `address` as a 32-byte word, hex without `0x`.
fn address_word(address: &str) -> String {
    format!("{:0>64}", address.trim_start_matches("0x"))
}

fn quantity(value: &Value) -> Option<u64> {
    u64::from_str_radix(value.as_str()?.trim_start_matches("0x"), 16).ok()
}

fn block_hash(n: u64) -> String {
    format!("0x{:016x}{n:048x}", 0xb10c_u64)
}

/// A taker buy of 2 shares at 0.5 matching `MAKER`'s order in transaction `tx`: an S1 fill.
fn fill(n: u64, tx: u64) -> Value {
    let data: String = [0, 7, 1_000_000, 2_000_000, 0, 0, 0]
        .into_iter()
        .map(word)
        .collect();
    json!({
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
    })
}

/// The chain the fake RPC serves: each block's time in seconds, and its logs.
#[derive(Default)]
struct Blocks {
    head: u64,
    blocks: BTreeMap<u64, (u64, Vec<Value>)>,
}

impl Blocks {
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

    fn number(&self, at: &Value) -> Option<u64> {
        match at.as_str() {
            Some("latest" | "pending") => Some(self.head),
            Some("finalized" | "safe") => Some(self.head.saturating_sub(DEPTH)),
            _ => quantity(at),
        }
    }

    /// Every log of the blocks `filter` names: the only logs mined are S1 fills.
    fn logs(&self, filter: &Value) -> Value {
        let found = match filter.get("blockHash").and_then(Value::as_str) {
            Some(hash) => self
                .blocks
                .iter()
                .filter(|(n, _)| block_hash(**n) == hash)
                .flat_map(|(_, (_, logs))| logs.clone())
                .collect(),
            None => {
                let from = quantity(&filter["fromBlock"]).unwrap_or(self.head);
                let to = quantity(&filter["toBlock"]).unwrap_or(self.head);
                self.blocks
                    .range(from..=to)
                    .flat_map(|(_, (_, logs))| logs.clone())
                    .collect()
            }
        };
        Value::Array(found)
    }
}

fn lock(blocks: &Mutex<Blocks>) -> std::sync::MutexGuard<'_, Blocks> {
    blocks.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fakes behind every source URL, and the chain on the RPC.
struct Fakes {
    data: FakeDataApi,
    gamma: FakeGamma,
    clob: FakeClob,
    rpc: FakeRpc,
    blocks: Arc<Mutex<Blocks>>,
    manual: ManualClock,
}

impl Fakes {
    async fn spawn(manual: &ManualClock) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        let rpc = FakeRpc::spawn(Arc::clone(&clock)).await.unwrap();
        let blocks = Arc::new(Mutex::new(Blocks {
            head: FIRST_BLOCK - 1,
            ..Blocks::default()
        }));
        let served = Arc::clone(&blocks);
        rpc.on("eth_getBlockByNumber", move |params| {
            let blocks = lock(&served);
            RpcReply::Result(
                blocks
                    .number(&params[0])
                    .map_or(Value::Null, |n| blocks.header(n)),
            )
        });
        let served = Arc::clone(&blocks);
        rpc.on("eth_getBlockByHash", move |params| {
            let blocks = lock(&served);
            let n = blocks
                .blocks
                .keys()
                .copied()
                .find(|n| params[0].as_str() == Some(block_hash(*n).as_str()));
            RpcReply::Result(n.map_or(Value::Null, |n| blocks.header(n)))
        });
        let served = Arc::clone(&blocks);
        rpc.on("eth_getLogs", move |params| {
            RpcReply::Result(lock(&served).logs(&params[0]))
        });
        rpc.on("eth_getTransactionReceipt", |_| {
            RpcReply::Result(Value::Null)
        });
        let fakes = Self {
            data: FakeDataApi::spawn().await.unwrap(),
            gamma: FakeGamma::spawn().await.unwrap(),
            clob: FakeClob::spawn(clock).await.unwrap(),
            rpc,
            blocks,
            manual: manual.clone(),
        };
        for _ in 0..10 {
            fakes.mine(Vec::new());
        }
        fakes
    }

    fn env(&self, data: &std::path::Path) -> Env {
        Env::from_pairs([
            (DATA_DIR, data.to_str().unwrap().to_owned()),
            (BIND, "127.0.0.1:0".to_owned()),
            (DATA_API_URL, self.data.origin()),
            (GAMMA_URL, self.gamma.origin()),
            (CLOB_URL, self.clob.rest_origin()),
            (CLOB_WS_URL, self.clob.ws_url()),
            (RPC_WSS, self.rpc.ws_url()),
            (RPC_HTTPS, self.rpc.http_url()),
        ])
    }

    /// Mines the next block with `logs` at the clock's second; returns its number.
    fn mine(&self, logs: Vec<Value>) -> u64 {
        let now = u64::try_from(self.manual.now().as_millis() / 1_000).unwrap();
        let mut blocks = lock(&self.blocks);
        let time = blocks
            .blocks
            .last_key_value()
            .map_or(now, |(_, (last, _))| now.max(last + 1));
        blocks.head += 1;
        let head = blocks.head;
        blocks.blocks.insert(head, (time, logs));
        head
    }

    /// Sends head `n` to the heads subscriptions; says how many got it.
    fn announce(&self, n: u64) -> u64 {
        let header = lock(&self.blocks).header(n);
        u64::try_from(self.rpc.notify(|params| params[0] == "newHeads", header)).unwrap()
    }

    /// Whether S1's log subscription is live.
    fn s1_subscribed(&self) -> bool {
        self.rpc
            .subscriptions()
            .iter()
            .any(|params| params[0] == "logs" && params[1].to_string().contains(ORDER_FILLED))
    }
}

/// Seeds a rule on taker trades of any market, which needs S1, before the app starts. Its floor
/// is above the fill this test feeds: the engine is done with a fact that fires nothing too.
async fn taker_rule(data: &std::path::Path, clock: &Arc<dyn Clock>) {
    std::fs::create_dir_all(data).unwrap();
    // First boot creates the master key only with no database yet.
    polyzing_app::keys::load_or_create(data).unwrap();
    let store = SqliteStore::open(&data.join(DATABASE_FILE), Arc::clone(clock))
        .await
        .unwrap();
    let tenant = store.ensure_default_tenant(START).await.unwrap();
    let body: RuleBody = serde_json::from_value(json!({
        "schema": "polyzing.rule/v1",
        "name": "Takers",
        "trigger": {"kind": "trade"},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "1000000"},
        "routes": [],
    }))
    .unwrap();
    store
        .create_rule(tenant, &body, RuleStatus::Active, &Limits::default(), START)
        .await
        .unwrap();
    store.close().await.unwrap();
}

/// Mines and announces an empty block, then ticks.
async fn step(fakes: &Fakes, chain: &mut watch::Receiver<ChainStats>) {
    let n = fakes.mine(Vec::new());
    fakes.announce(n);
    tick(fakes, chain).await;
}

/// Moves the clock a second on, so whatever waits on it (the providers' request budget, a
/// retry) goes on, and gives the chain task a moment to check at the new time. A task still
/// waiting on a request budget past it checks at a later tick.
async fn tick(fakes: &Fakes, chain: &mut watch::Receiver<ChainStats>) {
    fakes.manual.advance(SECOND);
    let now = fakes.manual.now();
    // Bounded by real time only so a budget wait cannot stall the test; it ends at the check.
    let checked = timeout(CHECK, chain.wait_for(|stats| stats.checked_at >= Some(now))).await;
    assert!(!matches!(checked, Ok(Err(_))), "the chain task ended");
}

/// Ticks until `done` holds of what `watch` shows, waiting after each tick for `watch` to change
/// (up to [`CHECK`]), for at most [`PATIENCE`] of real time; returns what it shows then.
async fn ticking<T: Clone + std::fmt::Debug>(
    fakes: &Fakes,
    chain: &mut watch::Receiver<ChainStats>,
    watch: &watch::Receiver<T>,
    what: &str,
    done: impl Fn(&T) -> bool,
) -> T {
    let mut watch = watch.clone();
    let reached = timeout(PATIENCE, async {
        loop {
            // A clone, not the watch's read guard, which would block its next publish.
            let seen = watch.borrow_and_update().clone();
            if done(&seen) {
                return seen;
            }
            tick(fakes, chain).await;
            // Real work, as the engine's commit, moves no matter the clock: give it the time.
            let _changed = timeout(CHECK, watch.changed()).await;
        }
    })
    .await;
    // The snapshot that met `done`: a later one may show another producer's work.
    assert!(
        reached.is_ok(),
        "never: {what}; {:?}",
        watch.borrow().clone()
    );
    reached.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_running_app_hands_out_live_chain_and_engine_progress() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let manual = ManualClock::new(START);
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let fakes = Fakes::spawn(&manual).await;
    taker_rule(&data, &clock).await;
    let (stop, shutdown) = stop_signal();
    let app: RunningApp = run_with(
        Config::from_env(&fakes.env(&data)).unwrap(),
        Deps {
            clock: Arc::clone(&clock),
            shutdown,
        },
    )
    .await
    .unwrap();
    let mut chain = app
        .chain_stats()
        .expect("the sources component runs the chain task");
    let engine = app.engine_stats();

    // Subscribing takes real socket work: bounded by real time, not by a count of steps.
    let subscribed = timeout(PATIENCE, async {
        while !fakes.s1_subscribed() {
            step(&fakes, &mut chain).await;
        }
    })
    .await;
    assert!(subscribed.is_ok(), "the taker rule never subscribed S1");
    let chain_before = chain.borrow().clone();
    let engine_before = *engine.borrow();

    // A block, its head first, then its S1 fill: the leg goes out as the fill is read. The fake
    // lists a subscription before its client knows the id, so a fill can be lost: each waits a
    // few steps, whose heads let S1's silence watchdog renew a subscription that lost it, and
    // another goes until one is read.
    let fill_read = timeout(PATIENCE, async {
        for tx in 0xf100_u64.. {
            let next = lock(&fakes.blocks).head + 1;
            let n = fakes.mine(vec![fill(next, tx)]);
            assert_eq!(n, next);
            fakes.announce(n);
            fakes.rpc.notify(
                |params| params[0] == "logs" && params[1].to_string().contains(ORDER_FILLED),
                fill(n, tx),
            );
            for _ in 0..FILL_STEPS {
                if chain.borrow().logs_read > chain_before.logs_read {
                    return;
                }
                step(&fakes, &mut chain).await;
            }
        }
    })
    .await;
    assert!(
        fill_read.is_ok(),
        "never: the fill read; {:?}",
        chain.borrow().clone()
    );
    let watched = chain.clone();
    let read = ticking(
        &fakes,
        &mut chain,
        &watched,
        "the fill's leg sent",
        |stats| {
            stats.logs_read > chain_before.logs_read && stats.facts_sent > chain_before.facts_sent
        },
    )
    .await;
    assert!(
        read.frames_read > chain_before.frames_read,
        "the head and the fill were read: {read:?}"
    );
    let watched = engine.clone();
    let done = ticking(
        &fakes,
        &mut chain,
        &watched,
        "the engine done with what it was sent",
        |stats| {
            stats.facts_done > engine_before.facts_done && stats.facts_done >= stats.facts_submitted
        },
    )
    .await;
    assert!(
        done.facts_submitted > engine_before.facts_submitted,
        "{done:?}"
    );

    // The supervisor's stop limit, and any wait a component's stop makes, run on the clock:
    // it moves on while the app stops.
    stop.stop();
    let mut stopping = tokio::spawn(app.wait());
    let stopped = timeout(PATIENCE, async {
        loop {
            if let Ok(stopped) = timeout(STOP_TURN, &mut stopping).await {
                return stopped;
            }
            fakes.manual.advance(STOP_STEP);
        }
    })
    .await;
    assert!(stopped.is_ok(), "the app never stopped");
    stopped.unwrap().unwrap().unwrap();
}
