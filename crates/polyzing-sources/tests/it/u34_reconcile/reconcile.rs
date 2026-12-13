//! U34b: the 15 s reconciler, end to end over U31's chain rig.
//!
//! The rig's fakes, model and SQLite store serve a real chain task, which this module starts
//! itself so the reconciler can ask it for receipts. The fakes answer `eth_getTransactionReceipt`
//! from the blocks mined here, whether or not the fill was left out of `eth_getLogs`: a fill the
//! chain missed is one the model omits and no subscription hears. The engine is a fake that
//! commits seen facts, finality steps and source cursors to the store, the way the engine dedups
//! them, and books alerts, retractions and the order of what it took. The trade feeds are
//! in memory, one page each.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, Sleep, UtcMillis};
use polyzing_core::event::envelope::{Finality, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{RetractReason, Role};
use polyzing_core::ids::{BlockNumber, TxHash, Wallet};
use polyzing_core::money::Shares;
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{
    ChainFilter, FactSink, FactsItem, FinalizedPosition, SourceCursor, StopTrigger, TradeFeed,
    stop_signal,
};
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::DecodedLog;
use polyzing_sources::chain::pipeline::{ChainTask, WalletLedger};
use polyzing_sources::chain::sequencer::LogKey;
use polyzing_sources::data_api::client::PageLimit;
use polyzing_sources::data_api::feeds::{
    Fills, LegBuilder, MAX_WALK_BACK, RowGroup, RowKey, Seen, TradePages,
};
use polyzing_sources::data_api::reconcile::{self, ReconcileDeps, ReconcileStats, Reconciler};
use polyzing_sources::data_api::types::TradeRow;
use polyzing_store::chain::{ChainStore, Gap, GapReason};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use serde_json::{Value, json};
use tokio::sync::watch;

use super::support::{
    Feeds, Lane, NoMarkets, Took, block_time, leg_in, lock, quantity, row_of, start_chain,
};
use crate::u31_pipeline::{
    FIRST_BLOCK, Model, PATIENCE, Rig, Spec, following, interest, is_logs, matches, trades, wallet,
};

const SECOND: Duration = Duration::from_secs(1);
const TURN: Duration = Duration::from_secs(15);

/// The reconciler's clock: the rig's, read `back` behind once the host clock steps back. Its
/// waits end on the rig's time, as a tick that fired before the step would.
#[derive(Clone, Debug)]
struct Stepped {
    clock: ManualClock,
    back: Arc<Mutex<Duration>>,
}

impl Clock for Stepped {
    fn now(&self) -> UtcMillis {
        self.clock.now().saturating_sub(*lock(&self.back))
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        self.clock.sleep_until(deadline)
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(self.clone()), period)
    }
}

fn tx_hash(tx: u64) -> String {
    format!("0x{tx:064x}")
}

/// A ledger that records the logs that reached it as arrived late.
struct LateLogs(Arc<Mutex<Vec<LogKey>>>);

impl WalletLedger for LateLogs {
    fn covered(&mut self, _wallet: Wallet, _from: BlockNumber) {}

    fn dropped(&mut self, _wallet: Wallet) {}

    fn arrived_late(&mut self, log: &DecodedLog) {
        lock(&self.0).push(log.key);
    }

    fn stalled(&mut self, _wallet: Wallet) {}

    fn finalize(&mut self, _through: BlockNumber) -> Vec<FinalizedPosition> {
        Vec::new()
    }
}

/// Mined blocks by number, for the receipts the fakes serve.
type Mined = Arc<Mutex<BTreeMap<u64, Vec<Spec>>>>;

/// The receipt of `tx` from the blocks mined here, `null` for one never mined; a transaction
/// in `odd` carries a copy of its first log cut short, which the decoder cannot fit.
fn receipt_json(
    model: &Model,
    mined: &BTreeMap<u64, Vec<Spec>>,
    odd: &BTreeSet<String>,
    tx: &str,
) -> Value {
    for (n, specs) in mined {
        let hash = model.hash_of(*n);
        let mut logs: Vec<Value> = specs
            .iter()
            .enumerate()
            .filter(|(_, spec)| tx_hash(spec.tx) == tx)
            .map(|(index, spec)| model.log_json(*n, index, spec, false, &hash))
            .collect();
        if logs.is_empty() {
            continue;
        }
        if odd.contains(tx) {
            let mut cut = logs[0].clone();
            cut["data"] = json!("0x00");
            cut["logIndex"] = json!(quantity(99));
            logs.push(cut);
        }
        return json!({
            "transactionHash": tx,
            "blockNumber": quantity(*n),
            "blockHash": hash,
            "status": "0x1",
            "logs": logs,
        });
    }
    Value::Null
}

fn number_of(value: &Value) -> Option<u64> {
    u64::from_str_radix(value.as_str()?.trim_start_matches("0x"), 16).ok()
}

/// Block `n`'s header as the model has it, `null` past the head.
fn header_json(model: &Model, n: u64) -> Value {
    if n > model.head || n < FIRST_BLOCK {
        return Value::Null;
    }
    let parent = if n > FIRST_BLOCK {
        model.hash_of(n - 1)
    } else {
        format!("0x{:064x}", 0)
    };
    json!({
        "number": quantity(n),
        "hash": model.hash_of(n),
        "parentHash": parent,
        "timestamp": quantity(model.time_of(n)),
    })
}

fn header_unavailable() -> RpcReply {
    RpcReply::Error {
        code: -32_000,
        message: "header unavailable".to_owned(),
    }
}

struct Harness {
    rig: Rig,
    interest: watch::Sender<Arc<SourceInterest>>,
    lane: Arc<Lane>,
    feeds: Arc<Feeds>,
    mined: Mined,
    odd: Arc<Mutex<BTreeSet<String>>>,
    /// While set, every provider refuses receipts.
    refuse: Arc<Mutex<bool>>,
    /// Transactions whose receipts every provider refuses.
    refused: Arc<Mutex<BTreeSet<String>>>,
    /// Blocks whose header no provider serves, by number, tag or hash, once `hide_headers` ran.
    hidden: Arc<Mutex<BTreeSet<u64>>>,
    hiding: bool,
    late: Arc<Mutex<Vec<LogKey>>>,
    chain: Option<(ChainTask, StopTrigger)>,
    reconciler: Option<(Reconciler, StopTrigger)>,
    next_turn: Option<UtcMillis>,
    /// Log notifications sent to the current chain task.
    sent: u64,
    /// How far the reconciler's clock reads behind the rig's.
    back: Arc<Mutex<Duration>>,
    /// Where the reconciler reads its pages, when not straight from `feeds`.
    pager: Option<Arc<dyn TradePages>>,
}

impl Harness {
    /// The rig with `wanted`, its clock past the blocks it mined, and nothing started.
    async fn new(wanted: SourceInterest) -> Self {
        let rig = Rig::new(wanted.clone()).await;
        rig.clock.advance(Duration::from_secs(30));
        let mined: Mined = Arc::new(Mutex::new(BTreeMap::new()));
        let odd = Arc::new(Mutex::new(BTreeSet::new()));
        let refuse = Arc::new(Mutex::new(false));
        let refused = Arc::new(Mutex::new(BTreeSet::new()));
        for fake in [&rig.hot, &rig.standby] {
            let (model, mined, odd, refuse, refused) = (
                Arc::clone(&rig.model),
                Arc::clone(&mined),
                Arc::clone(&odd),
                Arc::clone(&refuse),
                Arc::clone(&refused),
            );
            fake.on("eth_getTransactionReceipt", move |params| {
                let tx = params[0].as_str().unwrap_or_default();
                if *lock(&refuse) || lock(&refused).contains(tx) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "receipts unavailable".to_owned(),
                    };
                }
                RpcReply::Result(receipt_json(&lock(&model), &lock(&mined), &lock(&odd), tx))
            });
        }
        let shared: Arc<dyn Clock> = Arc::new(rig.clock.clone());
        let lane = Arc::new(Lane::new(Arc::clone(&rig.store), shared));
        Self {
            rig,
            interest: watch::Sender::new(Arc::new(wanted)),
            lane,
            feeds: Arc::new(Feeds::default()),
            mined,
            odd,
            refuse,
            refused,
            hidden: Arc::new(Mutex::new(BTreeSet::new())),
            hiding: false,
            late: Arc::new(Mutex::new(Vec::new())),
            chain: None,
            reconciler: None,
            next_turn: None,
            sent: 0,
            back: Arc::new(Mutex::new(Duration::ZERO)),
            pager: None,
        }
    }

    fn now(&self) -> UtcMillis {
        self.rig.clock.now()
    }

    async fn start_chain(&mut self) {
        let ledger = Box::new(LateLogs(Arc::clone(&self.late)));
        let chain = start_chain(&self.rig, &self.lane, self.interest.subscribe(), ledger).await;
        self.sent = 0;
        self.chain = Some(chain);
    }

    fn start_reconciler(&mut self) {
        let builder = LegBuilder::new(&ContractRegistry::polygon(), Arc::new(NoMarkets)).unwrap();
        let (stop, signal) = stop_signal();
        let chain = &self.chain.as_ref().unwrap().0;
        let reconciler = reconcile::spawn(
            ReconcileDeps {
                clock: Arc::new(Stepped {
                    clock: self.rig.clock.clone(),
                    back: Arc::clone(&self.back),
                }),
                feeds: self
                    .pager
                    .clone()
                    .unwrap_or_else(|| Arc::clone(&self.feeds) as Arc<dyn TradePages>),
                limit: PageLimit::MAX,
                store: Arc::clone(&self.rig.store),
                facts: Arc::clone(&self.lane) as Arc<dyn FactSink>,
                interest: self.interest.subscribe(),
                builder,
            },
            chain,
            signal,
        );
        self.next_turn = Some(self.now().saturating_add(TURN));
        self.reconciler = Some((reconciler, stop));
    }

    /// Starts the chain task, lets it subscribe and read a few blocks, then the reconciler.
    async fn start(&mut self) {
        self.start_chain().await;
        self.until("the chain task subscribes", 20, |h| {
            h.rig.hot.subscriptions().iter().any(is_logs)
        })
        .await;
        for _ in 0..3 {
            self.block(Vec::new(), true).await;
        }
        self.start_reconciler();
    }

    /// Stops both tasks as a shutdown would.
    async fn stop(&mut self) {
        if let Some((reconciler, stop)) = self.reconciler.take() {
            stop.stop();
            let ended = tokio::time::timeout(PATIENCE, reconciler.task).await;
            assert!(matches!(ended, Ok(Ok(()))), "the reconciler did not stop");
        }
        let (chain, stop) = self.chain.take().unwrap();
        stop.stop();
        let ended = tokio::time::timeout(PATIENCE, chain.task).await;
        assert!(
            matches!(ended, Ok(Ok(Ok(())))),
            "the chain task did not stop"
        );
        for fake in [&self.rig.hot, &self.rig.standby] {
            fake.drop_connections();
        }
        crate::u31_pipeline::eventually("the fakes' sockets close", || {
            self.rig.hot.subscriptions().is_empty() && self.rig.standby.subscriptions().is_empty()
        })
        .await;
        self.next_turn = None;
    }

    fn stats(&self) -> ReconcileStats {
        *self.reconciler.as_ref().unwrap().0.stats.borrow()
    }

    /// The chain cursor's time, as the engine committed it.
    fn cursor_time(&self) -> Option<UtcMillis> {
        lock(&self.lane.book).cursor.map(|cursor| cursor.time)
    }

    /// One virtual second; waits for the reconciler's turn when one fell due, then until the
    /// chain task has checked, read every log sent and finished its jobs.
    async fn second(&mut self) {
        self.rig.clock.advance(SECOND);
        let now = self.now();
        if let (Some((reconciler, _)), Some(turn)) = (&self.reconciler, self.next_turn)
            && now >= turn
        {
            let mut stats = reconciler.stats.clone();
            let turned = tokio::time::timeout(
                PATIENCE,
                stats.wait_for(|stats| stats.checked_at >= Some(turn)),
            )
            .await;
            assert!(
                matches!(turned, Ok(Ok(_))),
                "the reconciler never turned at {turn:?}: ended {} stats {:?} chain {:?}",
                reconciler.task.is_finished(),
                *reconciler.stats.borrow(),
                *self.chain.as_ref().unwrap().0.stats.borrow()
            );
            self.next_turn = Some(turn.saturating_add(TURN));
        }
        let sent = self.sent;
        let mut stats = self.chain.as_ref().unwrap().0.stats.clone();
        let settled = tokio::time::timeout(
            PATIENCE,
            stats.wait_for(|stats| {
                stats.checked_at >= Some(now) && stats.logs_read >= sent && stats.jobs == 0
            }),
        )
        .await;
        assert!(settled.is_ok(), "the chain task never settled at {now:?}");
    }

    /// Seconds pass until the reconciler's next turn has ended and the chain has settled.
    async fn turn(&mut self) {
        let due = self.next_turn.unwrap();
        while self.now() < due {
            self.second().await;
        }
        self.second().await;
    }

    /// Mines a block with `logs`, announces its head, and its logs when `live`, and lets two
    /// seconds pass.
    async fn block(&mut self, logs: Vec<Spec>, live: bool) -> u64 {
        let (n, head, notes) = {
            let mut model = self.rig.model();
            let n = model.mine(logs.clone());
            let hash = model.hash_of(n);
            let notes: Vec<(Spec, Value)> = logs
                .iter()
                .enumerate()
                .map(|(index, spec)| (spec.clone(), model.log_json(n, index, spec, false, &hash)))
                .collect();
            let head = json!({
                "number": quantity(n),
                "hash": hash,
                "parentHash": model.hash_of(n - 1),
                "timestamp": quantity(model.time_of(n)),
            });
            (n, head, notes)
        };
        lock(&self.mined).insert(n, logs);
        if self.rig.hot.notify(|params| params[0] == "newHeads", head) > 0 {
            let mut stats = self.chain.as_ref().unwrap().0.stats.clone();
            let read = tokio::time::timeout(
                PATIENCE,
                stats.wait_for(|stats| stats.head >= Some(BlockNumber::new(n))),
            )
            .await;
            assert!(read.is_ok(), "the chain task never read head {n}");
        }
        if live {
            for (spec, note) in notes {
                self.sent += u64::try_from(
                    self.rig
                        .hot
                        .notify(|params| is_logs(params) && matches(&params[1], &spec), note),
                )
                .unwrap();
            }
        }
        self.second().await;
        self.second().await;
        n
    }

    /// Mines a block holding `logs` that no provider's `eth_getLogs` or subscription shows:
    /// only its receipt has them.
    async fn missed(&mut self, logs: Vec<Spec>) -> u64 {
        {
            let mut model = self.rig.model();
            for spec in &logs {
                model.omit.insert(spec.tx);
            }
        }
        self.block(logs, false).await
    }

    /// Empty blocks until `check` holds, at most `blocks` of them.
    async fn until(&mut self, what: &str, blocks: u32, check: impl Fn(&Self) -> bool) {
        for _ in 0..blocks {
            if check(self) {
                return;
            }
            self.block(Vec::new(), true).await;
        }
        assert!(check(self), "never: {what}");
    }

    /// Empty blocks until the committed chain cursor's time is at least 2 s past `at`.
    async fn cursor_past(&mut self, at: UtcMillis) {
        let eligible = at.saturating_add(Duration::from_secs(2));
        self.until("the cursor passes the row", 60, |h| {
            h.cursor_time().is_some_and(|time| time >= eligible)
        })
        .await;
    }

    fn receipts_asked(&self) -> usize {
        [&self.rig.hot, &self.rig.standby]
            .into_iter()
            .flat_map(FakeRpc::calls)
            .filter(|call| call.method == "eth_getTransactionReceipt")
            .count()
    }
}

#[tokio::test]
async fn a_followed_wallets_maker_fill_the_chain_missed_is_found_within_one_turn() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let fill = Spec::fill(3_401, followed, Some(wallet(0x0e)), 7, 2_000_000);
    let n = h.missed(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 2_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "the chain never saw it");
    h.turn().await;
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        1,
        "found within one turn: {:?} row at {:?} cursor {:?} now {:?} took {:?}",
        h.stats(),
        row.at,
        h.cursor_time(),
        h.now(),
        h.lane.took()
    );
    assert_eq!(h.lane.alerts(&leg_in(&fill, Role::Taker)), 0);
    let stats = h.stats();
    assert_eq!(
        (stats.found, stats.api_only, stats.receipts),
        (1, 0, 1),
        "{stats:?}"
    );
    assert!(h.lane.took().iter().any(|took| matches!(
        took,
        Took::Leg { key, source: SourceRef::Chain { .. }, finality: Finality::Final, delayed: true }
            if *key == fill.leg()
    )));
    // reconciled_through passes the row only after its leg, once the leg is in seen_facts and
    // the reads are a publication lag past the row.
    h.turns(3).await;
    let (leg, cursor) = h.lane.order(&fill.leg(), TradeFeed::Full, row.at);
    assert!(
        leg.is_some() && cursor.is_some() && leg < cursor,
        "{:?}",
        h.lane.took()
    );
    h.turn().await;
    assert_eq!(h.stats().receipts, 1, "asked once");
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    h.stop().await;
}

impl Harness {
    async fn stop_reconciler(&mut self) {
        let (reconciler, stop) = self.reconciler.take().unwrap();
        stop.stop();
        let ended = tokio::time::timeout(PATIENCE, reconciler.task).await;
        assert!(matches!(ended, Ok(Ok(()))), "the reconciler did not stop");
        self.next_turn = None;
    }

    /// Turns pass, `n` of them.
    async fn turns(&mut self, n: u32) {
        for _ in 0..n {
            self.turn().await;
        }
    }

    /// Data API legs the engine took.
    fn api_legs(&self) -> Vec<FactKey> {
        self.lane
            .took()
            .into_iter()
            .filter_map(|took| match took {
                Took::Leg {
                    key,
                    source: SourceRef::DataApi,
                    ..
                } => Some(key),
                _ => None,
            })
            .collect()
    }

    /// Makes both fakes serve block headers from the model, leaving out those of `hidden`.
    fn hide_headers(&mut self) {
        if self.hiding {
            return;
        }
        self.hiding = true;
        for fake in [&self.rig.hot, &self.rig.standby] {
            let (model, hidden) = (Arc::clone(&self.rig.model), Arc::clone(&self.hidden));
            fake.on("eth_getBlockByNumber", move |params| {
                let model = lock(&model);
                let n = match params[0].as_str() {
                    Some("latest") => Some(model.head),
                    Some("finalized") => Some(model.finalized()),
                    _ => number_of(&params[0]),
                };
                match n {
                    Some(n) if lock(&hidden).contains(&n) => header_unavailable(),
                    Some(n) => RpcReply::Result(header_json(&model, n)),
                    None => RpcReply::Result(Value::Null),
                }
            });
            let (model, hidden) = (Arc::clone(&self.rig.model), Arc::clone(&self.hidden));
            fake.on("eth_getBlockByHash", move |params| {
                let model = lock(&model);
                let hash = params[0].as_str().unwrap_or_default();
                let n = hash
                    .trim_start_matches("0x")
                    .get(48..)
                    .and_then(|n| u64::from_str_radix(n, 16).ok());
                match n {
                    Some(n) if lock(&hidden).contains(&n) => header_unavailable(),
                    Some(n) if n <= model.head && model.hash_of(n) == hash => {
                        RpcReply::Result(header_json(&model, n))
                    }
                    Some(_) | None => RpcReply::Result(Value::Null),
                }
            });
        }
    }

    /// Mines a block holding `logs` that no provider's `eth_getLogs` or subscription shows and
    /// whose header no provider serves: only its receipt has the logs, and a leg it makes waits
    /// for the header.
    async fn missed_unheard(&mut self, logs: Vec<Spec>) -> u64 {
        self.hide_headers();
        let n = {
            let mut model = self.rig.model();
            lock(&self.hidden).insert(model.head + 1);
            for spec in &logs {
                model.omit.insert(spec.tx);
            }
            model.mine(logs.clone())
        };
        lock(&self.mined).insert(n, logs);
        self.second().await;
        self.second().await;
        n
    }

    /// Sends a provisional Data API leg of `row` in `role`, as failover would, at the cursor.
    async fn seed_provisional(&mut self, row: &TradeRow, role: Role) -> FactKey {
        self.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        let (taker, seen) = match role {
            Role::Taker => (vec![row.clone()], Seen::TakerAndFull),
            Role::Maker => (Vec::new(), Seen::FullOnly),
        };
        let group = RowGroup {
            key: RowKey::of(row),
            taker,
            full: vec![row.clone()],
            taker_fills: Fills::Whole,
            full_fills: Fills::Whole,
            seen,
        };
        let builder = LegBuilder::new(&ContractRegistry::polygon(), Arc::new(NoMarkets)).unwrap();
        let reference = lock(&self.lane.book).cursor.unwrap();
        let built = builder
            .build(&[group], Some(reference), self.now())
            .await
            .unwrap();
        let leg = built.legs.into_iter().next().unwrap();
        let key = leg.envelope.fact_key.clone();
        self.lane
            .send(FactsItem::Fact(Box::new(leg.envelope)))
            .await
            .unwrap();
        assert_eq!(self.lane.alerts(&key), 1);
        key
    }
}

#[tokio::test]
async fn an_api_only_rows_receipt_brings_in_only_covered_logs_and_its_transfers_arrive_late() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let mine = Spec::fill(3_501, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let theirs = Spec::fill(3_501, wallet(0x0d), Some(wallet(0x0e)), 7, 1_000_000);
    let moved = Spec::transfer(3_501, wallet(0x0e), followed, 7, 1_000_000);
    let n = h.missed(vec![theirs.clone(), mine.clone(), moved]).await;
    let row = row_of(&mine, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    // Another wallet's row in the full feed is not followed: never compared.
    h.feeds.add(TradeFeed::Full, row_of(&theirs, n, 1_000_000));
    h.cursor_past(row.at).await;
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&mine.leg()), 1);
    let taken: Vec<FactKey> = h
        .lane
        .took()
        .into_iter()
        .filter_map(|took| match took {
            Took::Leg { key, .. } => Some(key),
            _ => None,
        })
        .collect();
    assert!(
        !taken.contains(&theirs.leg()),
        "another wallet's log stays out: {taken:?}"
    );
    assert_eq!(
        lock(&h.late).len(),
        1,
        "the followed wallet's transfer arrived late"
    );
    assert_eq!(h.stats().receipts, 1);
    h.stop().await;
}

#[tokio::test]
async fn a_taker_projection_lagging_the_full_one_never_yields_a_second_alert() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // Seen live by the chain; the taker feed has not caught up with it.
    let live = Spec::fill(3_601, followed, None, 7, 1_000_000);
    let n = h.block(vec![live.clone()], true).await;
    h.feeds.add(TradeFeed::Full, row_of(&live, n, 1_000_000));
    // Missed by the chain, and missing from the taker feed too.
    let missed = Spec::fill(3_602, followed, None, 7, 1_000_000);
    let m = h.missed(vec![missed.clone()]).await;
    let row = row_of(&missed, m, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(2).await;
    // The taker feed catches up.
    h.feeds.add(TradeFeed::Taker, row_of(&live, n, 1_000_000));
    h.feeds.add(TradeFeed::Taker, row.clone());
    h.turns(2).await;
    for fill in [&live, &missed] {
        assert_eq!(h.lane.alerts(&leg_in(fill, Role::Taker)), 1);
        assert_eq!(h.lane.alerts(&leg_in(fill, Role::Maker)), 0);
    }
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    let stats = h.stats();
    assert_eq!(
        (stats.confirmed, stats.found, stats.receipts),
        (1, 1, 1),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_row_whose_receipt_is_not_found_goes_out_from_the_api_and_is_counted() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c)])).await;
    h.start().await;
    let ghost = Spec::fill(3_701, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Taker, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.api_legs(), [ghost.leg()]);
    assert_eq!(h.lane.alerts(&ghost.leg()), 1);
    let stats = h.stats();
    assert_eq!((stats.api_only, stats.receipts), (1, 1), "{stats:?}");
    h.stop().await;
}

#[tokio::test]
async fn a_provisional_maker_whose_chain_leg_is_a_taker_is_retracted_once_and_the_chain_leg_alerts_once()
 {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let fill = Spec::fill(3_801, followed, None, 7, 1_000_000);
    let n = {
        let model = h.rig.model();
        model.head + 1
    };
    let row = row_of(&fill, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    assert_eq!(maker, leg_in(&fill, Role::Maker));
    assert_eq!(h.block(vec![fill.clone()], true).await, n);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(h.lane.alerts(&leg_in(&fill, Role::Taker)), 1);
    assert!(h.lane.took().iter().any(|took| matches!(
        took,
        Took::Retraction { of, source: SourceRef::DataApi, .. } if *of == maker
    )));
    assert_eq!(h.stats().role_mismatches, 1);
    h.stop().await;
}

#[tokio::test]
async fn not_on_chain_needs_a_found_wholly_decoded_receipt_that_lacks_the_leg() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // Each transaction holds another wallet's fill only, or does not exist.
    let lacking = Spec::fill(3_901, wallet(0x0d), Some(wallet(0x0e)), 7, 1_000_000);
    let odd = Spec::fill(3_902, wallet(0x0d), Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.odd).insert(tx_hash(odd.tx));
    let n = h.missed(vec![lacking.clone(), odd.clone()]).await;
    let ghost = Spec::fill(3_903, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let ours = |tx: u64| Spec::fill(tx, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let mut keys = Vec::new();
    for spec in [ours(lacking.tx), ours(odd.tx), ghost] {
        let row = row_of(&spec, n, 1_000_000);
        keys.push(h.seed_provisional(&row, Role::Maker).await);
        h.feeds.add(TradeFeed::Full, row);
    }
    h.cursor_past(block_time(n)).await;
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&keys[0]), [RetractReason::NotOnChain]);
    assert!(
        h.lane.retractions(&keys[1]).is_empty(),
        "a receipt with an odd log is no evidence"
    );
    assert!(
        h.lane.retractions(&keys[2]).is_empty(),
        "a receipt not found retracts nothing"
    );
    let stats = h.stats();
    assert_eq!((stats.not_on_chain, stats.api_only), (1, 1), "{stats:?}");
    assert_eq!(
        h.lane.alerts(&lacking.leg()),
        0,
        "another wallet's leg stays out"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_missed_fill_through_three_minutes_of_stalled_finality_and_a_restart_is_still_compared() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.turns(2).await;
    h.rig.model().fail_sweeps = true;
    let fill = Spec::fill(4_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    let stalled_from = h.now();
    while h.now() < stalled_from.saturating_add(Duration::from_secs(180)) {
        h.block(Vec::new(), true).await;
    }
    assert!(h.cursor_time().is_some_and(|time| time < row.at));
    assert_eq!(h.stats().receipts, 0, "not compared above the cursor");
    h.stop().await;
    h.rig.model().fail_sweeps = false;
    h.start().await;
    h.cursor_past(row.at).await;
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.stats().found, 1);
    h.stop().await;
}

#[tokio::test]
async fn a_restart_counts_no_rows_api_only_and_asks_no_receipts() {
    let mut h = Harness::new(trades()).await;
    h.start().await;
    let mut rows = Vec::new();
    for tx in 0..6 {
        let fill = Spec::fill(
            4_100 + tx,
            wallet(0x10 + u8::try_from(tx).unwrap()),
            None,
            7,
            1_000_000,
        );
        let n = h.block(vec![fill.clone()], true).await;
        let row = row_of(&fill, n, 1_000_000);
        h.feeds.add(TradeFeed::Taker, row.clone());
        rows.push(row);
        if tx == 2 {
            h.turn().await;
            h.stop_reconciler().await;
            h.start_reconciler();
        }
    }
    h.cursor_past(rows[5].at).await;
    h.turns(2).await;
    h.stop_reconciler().await;
    h.start_reconciler();
    h.turns(2).await;
    let stats = h.stats();
    assert_eq!((stats.api_only, stats.receipts), (0, 0), "{stats:?}");
    assert_eq!(h.receipts_asked(), 0);
    assert!(h.api_legs().is_empty());
    h.stop().await;
}

#[tokio::test]
async fn rows_in_a_recorded_s1_gap_cost_no_receipt_and_count_nothing() {
    let mut h = Harness::new(trades()).await;
    h.start().await;
    let n = h.block(Vec::new(), true).await;
    let m = h.block(Vec::new(), true).await;
    h.rig
        .store
        .record_gap(Gap {
            filter: ChainFilter::Trades,
            from: BlockNumber::new(n),
            through: BlockNumber::new(n),
            reason: GapReason::BackfillCap,
            recorded_at: h.now(),
        })
        .await
        .unwrap();
    let in_gap = Spec::fill(4_201, wallet(0x0c), None, 7, 1_000_000);
    h.feeds.add(TradeFeed::Taker, row_of(&in_gap, n, 1_000_000));
    for _ in 0..40 {
        h.block(Vec::new(), true).await;
    }
    // Past the gap's estimated end and margin, a row costs a receipt again.
    let after = Spec::fill(4_202, wallet(0x0c), None, 7, 1_000_000);
    let late = h.block(Vec::new(), true).await;
    h.feeds
        .add(TradeFeed::Taker, row_of(&after, late, 1_000_000));
    h.cursor_past(block_time(late)).await;
    h.turns(2).await;
    // S1 is not reconciled (U56): neither row, in the gap or past it, costs a receipt.
    let stats = h.stats();
    assert_eq!((stats.receipts, stats.api_only), (0, 0), "{stats:?}");
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    assert!(m > n);
    h.stop().await;
}

#[tokio::test]
async fn a_chain_leg_no_row_shows_within_two_minutes_counts_as_chain_only() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c), wallet(0x0d)])).await;
    h.start().await;
    h.turn().await;
    let shown = Spec::fill(4_301, wallet(0x0c), None, 7, 1_000_000);
    let unshown = Spec::fill(4_302, wallet(0x0d), None, 7, 1_000_000);
    let n = h.block(vec![shown.clone(), unshown], true).await;
    h.feeds.add(TradeFeed::Taker, row_of(&shown, n, 1_000_000));
    h.cursor_past(block_time(n)).await;
    let noted = h.now();
    while h.now() < noted.saturating_add(Duration::from_secs(100)) {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.stats().chain_only, 0, "not before 2 min");
    while h.now() < noted.saturating_add(Duration::from_secs(180)) {
        h.block(Vec::new(), true).await;
    }
    let stats = h.stats();
    assert_eq!((stats.chain_only, stats.confirmed), (1, 1), "{stats:?}");
    h.stop().await;
}

#[tokio::test]
async fn a_followed_wallets_leg_with_other_shares_than_its_rows_counts_a_mismatch() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let same = Spec::fill(4_401, followed, Some(wallet(0x0e)), 7, 2_000_000);
    let other = Spec::fill(4_402, followed, Some(wallet(0x0e)), 8, 2_000_000);
    let n = h.block(vec![same.clone(), other.clone()], true).await;
    h.feeds.add(TradeFeed::Full, row_of(&same, n, 2_000_000));
    h.feeds.add(TradeFeed::Full, row_of(&other, n, 3_000_000));
    h.cursor_past(block_time(n)).await;
    h.turns(2).await;
    let stats = h.stats();
    assert_eq!((stats.confirmed, stats.mismatched), (2, 1), "{stats:?}");
    assert_eq!(h.lane.alerts(&other.leg()), 1, "the chain's values stay");
    h.stop().await;
}

#[tokio::test]
async fn a_row_whose_receipt_fails_holds_reconciled_through_below_it_until_it_is_answered() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    *lock(&h.refuse) = true;
    let fill = Spec::fill(4_501, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    for _ in 0..30 {
        h.block(Vec::new(), true).await;
    }
    assert!(
        h.stats().receipts >= 3,
        "asked again each turn: {:?}",
        h.stats()
    );
    assert_eq!(h.lane.alerts(&fill.leg()), 0);
    assert_eq!(
        h.lane.order(&fill.leg(), TradeFeed::Full, row.at).1,
        None,
        "held below the row: {:?}",
        h.lane.took()
    );
    *lock(&h.refuse) = false;
    for _ in 0..20 {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    let (leg, cursor) = h.lane.order(&fill.leg(), TradeFeed::Full, row.at);
    assert!(
        leg.is_some() && cursor.is_some() && leg < cursor,
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_holds_reconciled_through_until_its_delayed_leg_is_in_seen_facts() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let fill = Spec::fill(4_601, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed_unheard(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    let stats = h.stats();
    assert_eq!((stats.found, stats.receipts), (1, 1), "{stats:?}");
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        0,
        "its header is not served yet"
    );
    assert_eq!(
        h.lane.order(&fill.leg(), TradeFeed::Full, row.at).1,
        None,
        "held below the row while its leg waits: {:?}",
        h.lane.took()
    );
    lock(&h.hidden).clear();
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    let (leg, cursor) = h.lane.order(&fill.leg(), TradeFeed::Full, row.at);
    assert!(
        leg.is_some() && cursor.is_some() && leg < cursor,
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_whose_leg_never_lands_holds_reconciled_through_for_found_wait_only() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let fill = Spec::fill(4_651, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed_unheard(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(4).await;
    assert_eq!(
        h.lane.order(&fill.leg(), TradeFeed::Full, row.at).1,
        None,
        "{:?}",
        h.lane.took()
    );
    // Two minutes more, past FOUND_WAIT since the receipt was found.
    h.turns(8).await;
    assert!(
        h.lane
            .order(&fill.leg(), TradeFeed::Full, row.at)
            .1
            .is_some(),
        "moved on after FOUND_WAIT: {:?}",
        h.lane.took()
    );
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "the leg never landed");
    let stats = h.stats();
    assert_eq!((stats.found, stats.receipts), (1, 1), "{stats:?}");
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_with_a_provisional_leg_in_the_other_role_holds_until_the_chain_leg_lands() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    // The followed wallet is the maker on chain; failover inferred a taker.
    let fill = Spec::fill(4_701, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.rig.model().head + 1;
    let row = row_of(&fill, n, 1_000_000);
    let taker = h.seed_provisional(&row, Role::Taker).await;
    assert_eq!(taker, leg_in(&fill, Role::Taker));
    assert_eq!(h.missed_unheard(vec![fill.clone()]).await, n);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&taker), [RetractReason::RoleMismatch]);
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        0,
        "its header is not served yet"
    );
    assert_eq!(
        h.lane.order(&fill.leg(), TradeFeed::Full, row.at).1,
        None,
        "a crash now must not lose the maker leg: {:?}",
        h.lane.took()
    );
    lock(&h.hidden).clear();
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    let (leg, cursor) = h.lane.order(&fill.leg(), TradeFeed::Full, row.at);
    assert!(
        leg.is_some() && cursor.is_some() && leg < cursor,
        "{:?}",
        h.lane.took()
    );
    assert_eq!(h.lane.retractions(&taker), [RetractReason::RoleMismatch]);
    h.stop().await;
}

#[tokio::test]
async fn while_finality_stalls_the_feeds_are_not_read_once_reconciled_through_reaches_the_cursor() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c)])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    h.turns(2).await;
    h.rig.model().fail_sweeps = true;
    let stalled = h.cursor_time();
    // A minute for reconciled_through to reach the stalled cursor's time.
    for _ in 0..30 {
        h.block(Vec::new(), true).await;
    }
    let (reads, pages) = (h.stats().reads, h.feeds.pages());
    for _ in 0..60 {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.cursor_time(), stalled, "finality stalled");
    assert_eq!(
        (h.stats().reads, h.feeds.pages()),
        (reads, pages),
        "nothing newer is eligible: {:?}",
        h.stats()
    );
    h.rig.model().fail_sweeps = false;
    h.until("finality resumes", 30, |h| h.cursor_time() > stalled)
        .await;
    h.turns(2).await;
    assert!(h.stats().reads > reads, "read again: {:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn an_api_only_row_whose_role_cannot_be_told_yet_holds_reconciled_through_until_its_leg_goes()
{
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // The taker walk cannot show the row absent, so its role is unknown.
    *lock(&h.feeds.unparsed) = Some(TradeFeed::Taker);
    let ghost = Spec::fill(4_801, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    assert_eq!(
        h.lane.order(&ghost.leg(), TradeFeed::Full, row.at).1,
        None,
        "held below a row whose leg was never sent: {:?}",
        h.lane.took()
    );
    *lock(&h.feeds.unparsed) = None;
    h.turns(2).await;
    assert_eq!(
        h.api_legs(),
        [ghost.leg()],
        "a maker: not in the taker feed"
    );
    let (leg, cursor) = h.lane.order(&ghost.leg(), TradeFeed::Full, row.at);
    assert!(
        leg.is_some() && cursor.is_some() && leg < cursor,
        "{:?}",
        h.lane.took()
    );
    let stats = h.stats();
    assert_eq!(
        (stats.api_only, stats.receipts),
        (1, 1),
        "asked and counted once: {stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_row_the_api_publishes_late_within_the_publication_lag_is_still_compared() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c)])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    // Blocks from here on are stamped a minute ahead of the clock, so the cursor's time passes
    // the reads and only the publication lag keeps reconciled_through behind them.
    {
        let mut model = h.rig.model();
        let head = model.head;
        let now = u64::try_from(h.rig.clock.now().as_millis() / 1_000).unwrap();
        model.shift = Some((head + 1, now - Model::time(head) + 60));
    }
    let now = h.now();
    h.until("the cursor's time passes the clock", 30, |h| {
        h.cursor_time().is_some_and(|time| time > now)
    })
    .await;
    h.turn().await;
    // Ten seconds old when the API first serves it, after a read that did not have it.
    let ghost = Spec::fill(4_901, wallet(0x0c), None, 7, 1_000_000);
    let mut row = row_of(&ghost, h.rig.model().head, 1_000_000);
    row.at = h.now().saturating_sub(Duration::from_secs(10));
    h.feeds.add(TradeFeed::Taker, row);
    h.turns(2).await;
    assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
    h.stop().await;
}

impl Harness {
    /// Stamps the blocks mined from here on `seconds` ahead of the clock and mines until the
    /// cursor's time passes the clock, so only the publication lag keeps reconciled_through
    /// behind the reads.
    async fn blocks_ahead(&mut self, seconds: u64) {
        self.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        {
            let mut model = self.rig.model();
            let head = model.head;
            let now = u64::try_from(self.now().as_millis() / 1_000).unwrap();
            model.shift = Some((head + 1, now - Model::time(head) + seconds));
        }
        let now = self.now();
        self.until("the cursor's time passes the clock", 30, |h| {
            h.cursor_time().is_some_and(|time| time > now)
        })
        .await;
    }

    /// Block `n`'s time, its shift included.
    fn time_of(&self, n: u64) -> UtcMillis {
        UtcMillis::from_millis(i64::try_from(self.rig.model().time_of(n)).unwrap() * 1_000)
    }
}

#[tokio::test]
async fn a_chain_legs_row_the_api_publishes_45_s_late_is_still_compared_not_counted_chain_only() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c)])).await;
    h.start().await;
    h.blocks_ahead(60).await;
    h.turn().await;
    let fill = Spec::fill(5_801, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(vec![fill.clone()], true).await;
    let mut row = row_of(&fill, n, 1_000_000);
    row.at = h.time_of(n);
    // Reads go on while the API has not published the row yet.
    while h.now() < row.at.saturating_add(Duration::from_secs(45)) {
        h.block(Vec::new(), true).await;
    }
    h.feeds.add(TradeFeed::Taker, row);
    let published = h.now();
    while h.now() < published.saturating_add(Duration::from_secs(180)) {
        h.block(Vec::new(), true).await;
    }
    let stats = h.stats();
    assert_eq!(
        (stats.confirmed, stats.chain_only),
        (1, 0),
        "{stats:?} took {:?}",
        h.lane.took()
    );
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    h.stop().await;
}

#[tokio::test]
async fn after_a_malformed_receipt_the_other_roles_chain_leg_in_seen_facts_still_retracts_the_provisional_leg()
 {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    // The followed wallet is the taker on chain; failover inferred a maker. The receipt carries a
    // log the decoder cannot fit, so it is no evidence against the maker.
    let fill = Spec::fill(5_901, followed, None, 7, 1_000_000);
    lock(&h.odd).insert(tx_hash(fill.tx));
    let n = h.rig.model().head + 1;
    let row = row_of(&fill, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    assert_eq!(maker, leg_in(&fill, Role::Maker));
    assert_eq!(h.missed_unheard(vec![fill.clone()]).await, n);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.stats().found, 1, "{:?}", h.stats());
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        0,
        "its header is not served yet"
    );
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "no chain leg in the other role yet: {:?}",
        h.lane.took()
    );
    // The taker leg lands in seen_facts.
    lock(&h.hidden).clear();
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    let stats = h.stats();
    assert_eq!(
        (stats.role_mismatches, stats.not_on_chain),
        (1, 0),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn while_the_cursor_stands_and_every_held_row_waits_on_its_receipt_no_page_is_read() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    *lock(&h.refuse) = true;
    let fill = Spec::fill(6_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    // A walk at the stalled cursor holds the row; its receipt fails.
    h.rig.model().fail_sweeps = true;
    h.turns(2).await;
    let stalled = h.cursor_time();
    let (pages, reads, receipts) = (h.feeds.pages(), h.stats().reads, h.stats().receipts);
    h.turns(4).await;
    assert_eq!(h.cursor_time(), stalled, "finality stalled");
    assert_eq!(
        (h.feeds.pages(), h.stats().reads),
        (pages, reads),
        "no walk: {:?}",
        h.stats()
    );
    assert_eq!(
        h.stats().receipts,
        receipts + 4,
        "its receipt is asked each turn"
    );
    // The cursor moves: the walk resumes.
    h.rig.model().fail_sweeps = false;
    h.until("finality resumes", 30, |h| h.cursor_time() > stalled)
        .await;
    h.turn().await;
    assert!(h.feeds.pages() > pages, "{:?}", h.stats());
    // It stalls again, then the receipt answers: the walk resumes at the same cursor.
    h.rig.model().fail_sweeps = true;
    h.turns(2).await;
    let stalled = h.cursor_time();
    let pages = h.feeds.pages();
    h.turns(2).await;
    assert_eq!(h.feeds.pages(), pages, "no walk: {:?}", h.stats());
    *lock(&h.refuse) = false;
    h.turns(2).await;
    assert_eq!(h.cursor_time(), stalled, "finality still stalled");
    assert!(h.feeds.pages() > pages, "{:?}", h.stats());
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.stats().found, 1, "{:?}", h.stats());
    h.stop().await;
}

impl Harness {
    /// Stalls finality and lets two turns pass, so the cursor stands from here on. Returns it.
    async fn stall(&mut self) -> UtcMillis {
        self.rig.model().fail_sweeps = true;
        self.turns(2).await;
        self.cursor_time().unwrap()
    }
}

#[tokio::test]
async fn a_receipt_that_answers_while_another_still_fails_resumes_the_walk() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    *lock(&h.refuse) = true;
    // A: missed by the chain; its receipt keeps failing.
    let pending = Spec::fill(6_102, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(pending.tx));
    let n = h.missed(vec![pending.clone()]).await;
    h.feeds.add(TradeFeed::Full, row_of(&pending, n, 1_000_000));
    // B: not on chain, with failover's provisional leg; its answer settles it.
    let ghost = Spec::fill(6_101, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let ghost_row = row_of(&ghost, n, 1_000_000);
    h.seed_provisional(&ghost_row, Role::Maker).await;
    h.feeds.add(TradeFeed::Full, ghost_row.clone());
    h.cursor_past(ghost_row.at).await;
    let stalled = h.stall().await;
    let (pages, receipts) = (h.feeds.pages(), h.stats().receipts);
    h.turns(2).await;
    assert_eq!(
        (h.feeds.pages(), h.stats().receipts),
        (pages, receipts + 4),
        "both wait on receipts, asked each turn: {:?}",
        h.stats()
    );
    *lock(&h.refuse) = false;
    h.turn().await;
    assert_eq!(h.stats().api_only, 1, "B answered: {:?}", h.stats());
    let pages = h.feeds.pages();
    h.turn().await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stalled");
    assert!(
        h.feeds.pages() > pages,
        "B answered while A still fails: the walk resumes: {:?}",
        h.stats()
    );
    assert_eq!(h.lane.alerts(&pending.leg()), 0, "A still waits");
    h.stop().await;
}

#[tokio::test]
async fn a_row_not_found_while_the_walk_is_skipped_goes_out_in_the_role_the_feeds_show_by_then() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    *lock(&h.refuse) = true;
    // The followed wallet took this fill; the taker feed has not shown it yet.
    let ghost = Spec::fill(6_201, followed, None, 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    let stalled = h.stall().await;
    let pages = h.feeds.pages();
    h.turns(2).await;
    assert_eq!(h.feeds.pages(), pages, "its receipt fails: {:?}", h.stats());
    // The taker feed catches up while the walk is skipped; then the receipt answers.
    h.feeds.add(TradeFeed::Taker, row.clone());
    h.turn().await;
    let receipts = h.stats().receipts;
    *lock(&h.refuse) = false;
    h.turns(3).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stalled");
    assert_eq!(
        h.api_legs(),
        [leg_in(&ghost, Role::Taker)],
        "{:?}",
        h.stats()
    );
    let stats = h.stats();
    assert_eq!(
        (stats.receipts, stats.api_only),
        (receipts + 1, 1),
        "asked and counted once: {stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_row_found_not_on_chain_while_the_walk_is_skipped_stays_held_through_a_walk_that_rejects_it()
 {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    *lock(&h.refuse) = true;
    // The followed wallet's maker fill, not on chain, in the full feed only.
    let ghost = Spec::fill(6_401, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    let stalled = h.stall().await;
    h.turns(2).await;
    let receipts = h.stats().receipts;
    // Its receipt answers while the walk is skipped: its leg waits for the walk.
    *lock(&h.refuse) = false;
    h.turn().await;
    assert_eq!(h.stats().api_only, 1, "{:?}", h.stats());
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    // That walk cannot parse the row, once, though the row is past the publication lag.
    assert!(
        h.now()
            > row
                .at
                .saturating_add(reconcile::PUBLICATION_LAG)
                .saturating_add(TURN)
    );
    *lock(&h.feeds.rejecting) = Some((TradeFeed::Full, row.tx));
    let pages = h.feeds.pages();
    h.turn().await;
    assert!(h.feeds.pages() > pages, "walked: {:?}", h.stats());
    *lock(&h.feeds.rejecting) = None;
    h.turns(3).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stalled");
    assert_eq!(
        h.api_legs(),
        [leg_in(&ghost, Role::Maker)],
        "{:?} took {:?}",
        h.stats(),
        h.lane.took()
    );
    let stats = h.stats();
    assert_eq!(
        (stats.receipts, stats.api_only, stats.role_unknown),
        (receipts + 1, 1, 0),
        "asked and counted once: {stats:?}"
    );
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        let (leg, cursor) = h.lane.order(&ghost.leg(), feed, row.at);
        assert!(
            leg.is_some() && cursor.is_some() && leg < cursor,
            "{feed:?} passed the row only after its leg: {:?}",
            h.lane.took()
        );
    }
    h.stop().await;
}

impl Harness {
    /// Mines empty blocks until the row at `at` is a publication lag and a turn old, so a walk
    /// that misses it would reconcile past it.
    async fn past_the_lag(&mut self, at: UtcMillis) {
        let old = at
            .saturating_add(reconcile::PUBLICATION_LAG)
            .saturating_add(TURN);
        self.until("the row is past the publication lag", 60, |h| h.now() > old)
            .await;
    }

    /// One walk of the feeds in which `feed` cannot parse `tx`'s rows, the cursor moving.
    async fn walk_rejecting(&mut self, feed: TradeFeed, tx: TxHash) {
        *lock(&self.feeds.rejecting) = Some((feed, tx));
        let reads = self.stats().reads;
        self.until("a walk", 30, |h| h.stats().reads > reads).await;
        *lock(&self.feeds.rejecting) = None;
    }
}

#[tokio::test]
async fn a_row_held_for_its_receipt_stays_held_through_a_walk_that_rejects_it() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let fill = Spec::fill(6_501, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(fill.tx));
    let n = h.missed(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.past_the_lag(row.at).await;
    assert!(h.stats().receipts >= 2, "{:?}", h.stats());
    h.walk_rejecting(TradeFeed::Full, row.tx).await;
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert_eq!(
            h.lane.order(&fill.leg(), feed, row.at).1,
            None,
            "{feed:?} still held below the row: {:?}",
            h.lane.took()
        );
    }
    lock(&h.refused).clear();
    let receipts = h.stats().receipts;
    h.until("its leg", 30, |h| h.lane.alerts(&fill.leg()) > 0)
        .await;
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    let stats = h.stats();
    assert_eq!(
        (stats.receipts, stats.found, stats.api_only),
        (receipts + 1, 1, 0),
        "{stats:?}"
    );
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        let (leg, cursor) = h.lane.order(&fill.leg(), feed, row.at);
        assert!(
            leg.is_some() && cursor.is_some() && leg < cursor,
            "{feed:?} passed the row only after its leg: {:?}",
            h.lane.took()
        );
    }
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_stays_held_through_a_walk_that_rejects_it_until_its_leg_lands() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let fill = Spec::fill(6_601, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed_unheard(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.past_the_lag(row.at).await;
    assert_eq!(h.stats().found, 1, "{:?}", h.stats());
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        0,
        "its header is not served yet"
    );
    h.walk_rejecting(TradeFeed::Full, row.tx).await;
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert_eq!(
            h.lane.order(&fill.leg(), feed, row.at).1,
            None,
            "{feed:?} still held below the row: {:?}",
            h.lane.took()
        );
    }
    lock(&h.hidden).clear();
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    let stats = h.stats();
    assert_eq!((stats.receipts, stats.found), (1, 1), "{stats:?}");
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        let (leg, cursor) = h.lane.order(&fill.leg(), feed, row.at);
        assert!(
            leg.is_some() && cursor.is_some() && leg < cursor,
            "{feed:?} passed the row only after its leg: {:?}",
            h.lane.took()
        );
    }
    h.stop().await;
}

#[tokio::test]
async fn rows_of_a_wallet_no_longer_followed_drop_their_holds_at_once() {
    let kept = wallet(0x0f);
    let (asking, waiting, deferred) = (wallet(0x1a), wallet(0x1b), wallet(0x1c));
    let mut h = Harness::new(following(&[kept, asking, waiting, deferred])).await;
    h.start().await;
    // The deferred wallet's leg waits on its role: the taker walk cannot tell it.
    *lock(&h.feeds.unparsed) = Some(TradeFeed::Taker);
    let refused = Spec::fill(6_701, asking, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(refused.tx));
    let found = Spec::fill(6_702, waiting, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed_unheard(vec![refused.clone(), found.clone()]).await;
    let ghost = Spec::fill(6_703, deferred, Some(wallet(0x0e)), 7, 1_000_000);
    for spec in [&refused, &found, &ghost] {
        h.feeds.add(TradeFeed::Full, row_of(spec, n, 1_000_000));
    }
    let at = block_time(n);
    h.cursor_past(at).await;
    h.turns(2).await;
    let stats = h.stats();
    assert_eq!((stats.found, stats.api_only), (1, 1), "{stats:?}");
    assert_eq!(
        h.lane.order(&found.leg(), TradeFeed::Full, at).1,
        None,
        "held below the rows: {:?}",
        h.lane.took()
    );
    h.interest.send_replace(Arc::new(following(&[kept])));
    h.turns(2).await;
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert!(
            h.lane.order(&found.leg(), feed, at).1.is_some(),
            "{feed:?} no longer held below rows no rule wants: {:?} took {:?}",
            h.stats(),
            h.lane.took()
        );
    }
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    h.stop().await;
}

#[tokio::test]
async fn a_found_taker_row_keeps_its_full_hold_through_a_walk_that_rejects_only_its_full_row() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let fill = Spec::fill(6_801, followed, None, 7, 1_000_000);
    let n = h.missed_unheard(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.taker(&row);
    h.cursor_past(row.at).await;
    h.past_the_lag(row.at).await;
    assert_eq!(h.stats().found, 1, "{:?}", h.stats());
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        0,
        "its header is not served yet"
    );
    h.walk_rejecting(TradeFeed::Full, row.tx).await;
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert_eq!(
            h.lane.order(&fill.leg(), feed, row.at).1,
            None,
            "{feed:?} still held below the row: {:?}",
            h.lane.took()
        );
    }
    lock(&h.hidden).clear();
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    let stats = h.stats();
    assert_eq!((stats.receipts, stats.found), (1, 1), "{stats:?}");
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        let (leg, cursor) = h.lane.order(&fill.leg(), feed, row.at);
        assert!(
            leg.is_some() && cursor.is_some() && leg < cursor,
            "{feed:?} passed the row only after its leg: {:?}",
            h.lane.took()
        );
    }
    h.stop().await;
}

impl Harness {
    /// The receipt calls the fakes took for `tx`.
    fn receipts_of(&self, tx: u64) -> usize {
        let wanted = tx_hash(tx);
        [&self.rig.hot, &self.rig.standby]
            .into_iter()
            .flat_map(FakeRpc::calls)
            .filter(|call| {
                call.method == "eth_getTransactionReceipt"
                    && call.params[0].as_str() == Some(&wanted)
            })
            .count()
    }

    fn set_interest(&self, wanted: SourceInterest) {
        self.interest.send_replace(Arc::new(wanted));
    }
}

/// `wallets` and enough others that the followed set passes [`reconcile::PER_WALLET_MAX`]: the
/// reconciler then walks the global feeds, every followed wallet's rows under one pair of marks.
fn global(wallets: &[Wallet]) -> Vec<Wallet> {
    let others = reconcile::PER_WALLET_MAX + 1 - wallets.len();
    let mut all = wallets.to_vec();
    all.extend((0..others).map(|i| wallet(0xa0 + u8::try_from(i).unwrap())));
    all
}

fn takers_and(wallets: &[Wallet]) -> SourceInterest {
    interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        wallets,
    )
}

#[tokio::test]
async fn a_found_row_the_taker_feed_shows_late_stays_wanted_when_its_wallet_is_unfollowed() {
    let (followed, other) = (wallet(0x0f), wallet(0x1b));
    // Another followed wallet keeps the walks going once this one is unfollowed: S1 alone no
    // longer walks (U56).
    let mut h = Harness::new(takers_and(&[followed, other])).await;
    h.start().await;
    // The followed wallet took this fill; the taker feed has not shown it yet.
    let fill = Spec::fill(7_201, followed, None, 7, 1_000_000);
    let n = h.missed_unheard(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("its receipt finds it", 30, |h| h.stats().found == 1)
        .await;
    h.feeds.add(TradeFeed::Taker, row.clone());
    h.past_the_lag(row.at).await;
    // S1 is not reconciled (U56): once its wallet is unfollowed no rule wants it as a taker's
    // fill, and its holds go, so the hold assertions this test made are obsolete.
    h.set_interest(takers_and(&[other]));
    lock(&h.hidden).clear();
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.stats().found, 1, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_absent_when_its_wait_ends_is_settled_and_not_asked_again() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // An older row whose receipt keeps failing pins both marks below it.
    let older = Spec::fill(6_901, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(older.tx));
    let m = h.missed(vec![older.clone()]).await;
    h.feeds.add(TradeFeed::Full, row_of(&older, m, 1_000_000));
    let fill = Spec::fill(6_902, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    // The engine lags: the leg its receipt finds is not in seen_facts while this runs.
    *lock(&h.lane.lagging) = true;
    h.cursor_past(row.at).await;
    h.until("its receipt finds it", 30, |h| h.stats().found == 1)
        .await;
    // The walks miss it until its wait is over.
    *lock(&h.feeds.rejecting) = Some((TradeFeed::Full, row.tx));
    let found_at = h.now();
    h.until("its wait ends", 120, |h| {
        h.now()
            > found_at
                .saturating_add(reconcile::FOUND_WAIT)
                .saturating_add(TURN)
    })
    .await;
    *lock(&h.feeds.rejecting) = None;
    // The cursor moves on, so the walks read it again.
    let reads = h.stats().reads;
    h.until("three more walks", 40, |h| h.stats().reads >= reads + 3)
        .await;
    assert_eq!(h.receipts_of(fill.tx), 1, "asked once: {:?}", h.stats());
    assert_eq!(h.stats().found, 1, "counted once: {:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_row_held_for_its_receipt_is_no_longer_asked_once_older_than_a_walk_reaches() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    h.stop_reconciler().await;
    let ghost = Spec::fill(7_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(ghost.tx));
    let n = h.block(Vec::new(), true).await;
    let mut row = row_of(&ghost, n, 1_000_000);
    // A minute and a half short of the furthest back a walk reaches.
    row.at = h
        .now()
        .saturating_sub(MAX_WALK_BACK)
        .saturating_add(Duration::from_secs(90));
    h.feeds.add(TradeFeed::Full, row.clone());
    for feed in [TradeFeed::Taker, TradeFeed::Full] {
        h.lane
            .send(FactsItem::Cursor(SourceCursor::ReconciledThrough {
                feed,
                through: row.at.saturating_sub(SECOND),
            }))
            .await
            .unwrap();
    }
    h.rig.model().fail_sweeps = true;
    h.block(Vec::new(), true).await;
    let stalled = h.cursor_time();
    h.start_reconciler();
    h.turns(2).await;
    assert!(h.stats().receipts >= 1, "{:?}", h.stats());
    assert_eq!(h.lane.order(&ghost.leg(), TradeFeed::Full, row.at).1, None);
    let reads = h.stats().reads;
    // Past the walk's reach, its receipt is no longer asked and the walk resumes.
    h.turns(8).await;
    let receipts = h.stats().receipts;
    h.turns(2).await;
    assert_eq!(h.cursor_time(), stalled, "finality stalled");
    assert_eq!(h.stats().receipts, receipts, "{:?}", h.stats());
    assert!(h.stats().reads > reads, "{:?}", h.stats());
    assert!(
        h.lane
            .order(&ghost.leg(), TradeFeed::Full, row.at)
            .1
            .is_some(),
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_full_only_row_held_for_its_receipt_lets_go_when_its_wallet_is_unfollowed_with_s1_on() {
    let (followed, other) = (wallet(0x0f), wallet(0x1b));
    // Another followed wallet keeps the walks going once this one is unfollowed: S1 alone no
    // longer walks (U56).
    let mut h = Harness::new(takers_and(&[followed, other])).await;
    h.start().await;
    let ghost = Spec::fill(7_101, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(ghost.tx));
    let n = h.missed(vec![ghost.clone()]).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.past_the_lag(row.at).await;
    let stalled = h.stall().await;
    let pages = h.feeds.pages();
    h.turns(2).await;
    assert_eq!(h.feeds.pages(), pages, "its receipt fails: {:?}", h.stats());
    let reads = h.stats().reads;
    h.set_interest(takers_and(&[other]));
    h.turns(2).await;
    let receipts = h.stats().receipts;
    h.turns(2).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality stalled");
    assert_eq!(
        h.stats().receipts,
        receipts,
        "no rule wants it: {:?}",
        h.stats()
    );
    assert!(h.stats().reads > reads, "the walk resumes: {:?}", h.stats());
    assert!(
        h.lane
            .order(&ghost.leg(), TradeFeed::Full, row.at)
            .1
            .is_some(),
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_row_held_for_another_reason_keeps_the_walk_going_beside_one_waiting_on_its_receipt() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // U: not on chain, and the taker walk cannot tell its role, so its leg waits.
    *lock(&h.feeds.unparsed) = Some(TradeFeed::Taker);
    // A: missed by the chain; its receipt keeps failing.
    let pending = Spec::fill(6_302, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(pending.tx));
    let n = h.missed(vec![pending.clone()]).await;
    h.feeds.add(TradeFeed::Full, row_of(&pending, n, 1_000_000));
    let ghost = Spec::fill(6_301, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    let stalled = h.stall().await;
    let receipts = h.stats().receipts;
    let pages = h.feeds.pages();
    for turn in 1..=3 {
        h.turn().await;
        assert!(
            h.feeds.pages() >= pages + 2 * turn,
            "turn {turn}: U waits on no receipt, so the walk goes on: {:?}",
            h.stats()
        );
    }
    assert_eq!(
        h.stats().receipts,
        receipts + 3,
        "only A's receipt is asked again: {:?}",
        h.stats()
    );
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stalled");
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    h.stop().await;
}

#[tokio::test]
async fn followed_wallets_and_provisional_legs_in_a_recorded_s1_gap_still_ask_their_receipts() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        &[followed],
    ))
    .await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let n = h.rig.model().head + 1;
    // A taker leg failover inferred for a wallet not followed, whose transaction holds another
    // wallet's fill only.
    let theirs = Spec::fill(5_002, wallet(0x0c), None, 7, 1_000_000);
    let lacking = Spec::fill(5_002, wallet(0x0d), Some(wallet(0x0e)), 7, 1_000_000);
    let theirs_row = row_of(&theirs, n, 1_000_000);
    let provisional = h.seed_provisional(&theirs_row, Role::Taker).await;
    let mine = Spec::fill(5_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
    assert_eq!(h.missed(vec![mine.clone(), lacking]).await, n);
    h.rig
        .store
        .record_gap(Gap {
            filter: ChainFilter::Trades,
            from: BlockNumber::new(n),
            through: BlockNumber::new(n),
            reason: GapReason::BackfillCap,
            recorded_at: h.now(),
        })
        .await
        .unwrap();
    h.feeds.add(TradeFeed::Full, row_of(&mine, n, 1_000_000));
    h.feeds.add(TradeFeed::Taker, theirs_row);
    h.cursor_past(block_time(n)).await;
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&mine.leg()), 1, "found in the gap");
    // S1 is not reconciled (U56): the unfollowed wallet's provisional taker leg is left to the
    // chain backfill, and its row costs no receipt.
    assert!(h.lane.retractions(&provisional).is_empty());
    let stats = h.stats();
    assert_eq!(
        (stats.receipts, stats.found, stats.not_on_chain),
        (1, 1, 0),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn chain_legs_below_the_cursor_when_the_reconciler_starts_never_count_as_chain_only() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c), wallet(0x0d)])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    h.stop_reconciler().await;
    let before = Spec::fill(5_101, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(vec![before], true).await;
    h.cursor_past(block_time(n)).await;
    h.start_reconciler();
    h.turn().await;
    let after = Spec::fill(5_102, wallet(0x0d), None, 7, 1_000_000);
    let m = h.block(vec![after], true).await;
    h.cursor_past(block_time(m)).await;
    let noted = h.now();
    while h.now() < noted.saturating_add(Duration::from_secs(180)) {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(
        h.stats().chain_only,
        1,
        "only the leg after the start: {:?}",
        h.stats()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_chain_leg_counts_as_chain_only_only_once_reconciled_through_passes_it() {
    let mut h = Harness::new(takers_and(&[wallet(0x0c), wallet(0x0d)])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    h.turn().await;
    // A row whose receipt fails holds reconciled_through below it, and below the leg after it.
    *lock(&h.refuse) = true;
    let ghost = Spec::fill(5_201, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    h.feeds.taker(&row_of(&ghost, n, 1_000_000));
    let unshown = Spec::fill(5_202, wallet(0x0d), None, 7, 1_000_000);
    let m = h.block(vec![unshown], true).await;
    h.cursor_past(block_time(m)).await;
    let noted = h.now();
    while h.now() < noted.saturating_add(Duration::from_secs(180)) {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.stats().chain_only, 0, "{:?}", h.stats());
    *lock(&h.refuse) = false;
    for _ in 0..20 {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.stats().chain_only, 1, "{:?}", h.stats());
    assert_eq!(h.api_legs(), [ghost.leg()]);
    h.stop().await;
}

#[tokio::test]
async fn a_receipt_above_the_chain_cursor_retracts_nothing_until_the_cursor_passes_it() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let n = h.rig.model().head + 1;
    // The row is timed where the cursor stops, four blocks below the head; its transaction, which
    // holds another wallet's fill only, is in the head.
    let lacking = Spec::fill(5_301, wallet(0x0d), Some(wallet(0x0e)), 7, 1_000_000);
    let ours = Spec::fill(5_301, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let mut row = row_of(&ours, n, 1_000_000);
    row.at = block_time(n - 4).saturating_sub(Duration::from_secs(2));
    let provisional = h.seed_provisional(&row, Role::Maker).await;
    h.feeds.add(TradeFeed::Full, row);
    assert_eq!(h.block(vec![lacking], true).await, n);
    h.turns(2).await;
    assert!(h.stats().receipts >= 1, "{:?}", h.stats());
    assert!(
        h.lane.retractions(&provisional).is_empty(),
        "its block may still be reorged away: {:?}",
        h.lane.took()
    );
    h.cursor_past(block_time(n)).await;
    h.turns(2).await;
    assert_eq!(
        h.lane.retractions(&provisional),
        [RetractReason::NotOnChain]
    );
    h.stop().await;
}

#[tokio::test]
async fn a_followed_full_only_row_whose_receipt_fails_for_a_while_still_goes_out_as_a_maker() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    *lock(&h.refuse) = true;
    let ghost = Spec::fill(5_401, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(4).await;
    assert!(h.stats().receipts >= 2, "{:?}", h.stats());
    *lock(&h.refuse) = false;
    h.turns(3).await;
    assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
    let (leg, cursor) = h.lane.order(&ghost.leg(), TradeFeed::Full, row.at);
    assert!(
        leg.is_some() && cursor.is_some() && leg < cursor,
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn followed_full_only_rows_past_the_receipts_one_read_asks_still_go_out_as_makers() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // Eligible only a minute after they were published, so the publication lag no longer keeps
    // the taker feed below them.
    h.rig.model().fail_sweeps = true;
    let n = h.block(Vec::new(), true).await;
    for _ in 0..30 {
        h.block(Vec::new(), true).await;
    }
    h.rig.model().fail_sweeps = false;
    let count = u64::try_from(reconcile::RECEIPTS_PER_READ).unwrap() + 2;
    let ghosts: Vec<Spec> = (0..count)
        .map(|i| Spec::fill(5_500 + i, followed, Some(wallet(0x0e)), 7, 1_000_000))
        .collect();
    for ghost in &ghosts {
        h.feeds.add(TradeFeed::Full, row_of(ghost, n, 1_000_000));
    }
    h.cursor_past(block_time(n)).await;
    h.turns(3).await;
    let mut sent = h.api_legs();
    sent.sort();
    let mut wanted: Vec<FactKey> = ghosts.iter().map(Spec::leg).collect();
    wanted.sort();
    assert_eq!(sent, wanted, "{:?}", h.stats());
    assert_eq!(h.stats().receipts, count, "each asked once");
    assert!(
        h.lane
            .order(&ghosts[0].leg(), TradeFeed::Full, block_time(n))
            .1
            .is_some(),
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_row_whose_role_the_taker_mark_has_passed_is_settled_and_counted_not_held() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.stop_reconciler().await;
    let ghost = Spec::fill(5_601, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    // A crash between the two cursors left the taker feed reconciled past the row and the full
    // feed below it: no taker walk can show the row absent any more.
    for (feed, through) in [
        (TradeFeed::Taker, row.at),
        (TradeFeed::Full, row.at.saturating_sub(SECOND)),
    ] {
        h.lane
            .send(FactsItem::Cursor(SourceCursor::ReconciledThrough {
                feed,
                through,
            }))
            .await
            .unwrap();
    }
    h.start_reconciler();
    h.turns(3).await;
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    let stats = h.stats();
    assert_eq!(
        (stats.role_unknown, stats.api_only, stats.receipts),
        (1, 1, 1),
        "{stats:?}"
    );
    assert!(
        h.lane
            .order(&ghost.leg(), TradeFeed::Full, row.at)
            .1
            .is_some(),
        "settled, not held: {:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn more_held_rows_than_one_read_asks_take_turns_so_an_answerable_tail_is_asked() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let n = h.block(Vec::new(), true).await;
    // The cursor stands before the API publishes the rows, so the walk that first reads them asks
    // a read's worth and receipts-only turns ask the rest.
    h.cursor_past(block_time(n)).await;
    let stalled = h.stall().await;
    // Twice a read's receipts at one time fail for good; one more, not on chain, answers.
    let failing: Vec<Spec> = (0..40)
        .map(|i| Spec::fill(7_301 + i, followed, Some(wallet(0x0e)), 7, 1_000_000))
        .collect();
    let tail = Spec::fill(7_401, followed, Some(wallet(0x0e)), 7, 1_000_000);
    for spec in &failing {
        lock(&h.refused).insert(tx_hash(spec.tx));
        h.feeds.add(TradeFeed::Full, row_of(spec, n, 1_000_000));
    }
    let row = row_of(&tail, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    assert_eq!(h.stats().receipts, 0, "{:?}", h.stats());
    h.turn().await;
    assert_eq!(h.stats().receipts, 20, "{:?}", h.stats());
    assert_eq!(
        h.receipts_of(tail.tx),
        0,
        "the walk asked the rows it read first"
    );
    let (pages, reads) = (h.feeds.pages(), h.stats().reads);
    for _ in 0..4 {
        if h.receipts_of(tail.tx) > 0 {
            break;
        }
        h.turn().await;
    }
    assert!(h.receipts_of(tail.tx) > 0, "{:?}", h.stats());
    assert_eq!(
        (h.feeds.pages(), h.stats().reads),
        (pages, reads),
        "the tail was first asked in a receipts-only turn: {:?}",
        h.stats()
    );
    h.turns(2).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality stalled");
    let unasked: Vec<u64> = failing
        .iter()
        .chain([&tail])
        .map(|spec| spec.tx)
        .filter(|tx| h.receipts_of(*tx) == 0)
        .collect();
    assert!(unasked.is_empty(), "never asked: {unasked:?}");
    assert_eq!(h.lane.alerts(&tail.leg()), 1, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_found_full_only_rows_taker_leg_keeps_its_hold_when_its_wallet_is_unfollowed_with_s1_on()
{
    let (followed, other) = (wallet(0x0f), wallet(0x1b));
    // Another followed wallet keeps the walks going once this one is unfollowed: S1 alone no
    // longer walks (U56).
    let mut h = Harness::new(takers_and(&[followed, other])).await;
    h.start().await;
    // The followed wallet took this fill; no taker feed shows it.
    let fill = Spec::fill(7_501, followed, None, 7, 1_000_000);
    let n = h.missed_unheard(vec![fill.clone()]).await;
    let row = row_of(&fill, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("its receipt finds it", 30, |h| h.stats().found == 1)
        .await;
    h.past_the_lag(row.at).await;
    // Only its receipt shows it is a taker's fill. S1 is not reconciled (U56), so once its wallet
    // is unfollowed no rule wants it, and its holds go: the hold assertions this test made while
    // S1 kept it wanted are obsolete.
    h.set_interest(takers_and(&[other]));
    lock(&h.hidden).clear();
    h.turns(10).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.stats().found, 1, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_row_whose_receipt_failed_is_asked_again_ahead_of_rows_read_after_it() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let older = Spec::fill(7_601, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(older.tx));
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&older, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.past_the_lag(row.at).await;
    h.until("its receipt is asked", 30, |h| h.receipts_of(older.tx) > 0)
        .await;
    // Its receipt would answer now. Five reads' worth of rows the API publishes late come in
    // after it, while the cursor keeps moving.
    lock(&h.refused).clear();
    let asked = h.receipts_of(older.tx);
    let later: Vec<Spec> = (0..100)
        .map(|i| Spec::fill(7_701 + i, followed, Some(wallet(0x0e)), 7, 1_000_000))
        .collect();
    for spec in &later {
        h.feeds.add(TradeFeed::Full, row_of(spec, n, 1_000_000));
    }
    h.until("its receipt is asked again", 90, |h| {
        h.receipts_of(older.tx) > asked
    })
    .await;
    let unasked = later
        .iter()
        .filter(|spec| h.receipts_of(spec.tx) == 0)
        .count();
    assert!(
        unasked > 0,
        "asked again only after every row read after it: {:?}",
        h.stats()
    );
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&older.leg()), 1, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_row_whose_receipt_failed_is_asked_again_ahead_of_rows_read_after_the_clock_steps_back() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let older = Spec::fill(7_901, followed, Some(wallet(0x0e)), 7, 1_000_000);
    lock(&h.refused).insert(tx_hash(older.tx));
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&older, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.past_the_lag(row.at).await;
    h.until("its receipt is asked", 30, |h| h.receipts_of(older.tx) > 0)
        .await;
    // Its receipt would answer now. Before the next walk the host clock steps back past the time
    // it was asked, and a read's worth of rows the API publishes late come in.
    lock(&h.refused).clear();
    *lock(&h.back) = TURN.saturating_add(SECOND);
    let asked = h.receipts_of(older.tx);
    let later: Vec<Spec> = (0..20)
        .map(|i| Spec::fill(7_911 + i, followed, Some(wallet(0x0e)), 7, 1_000_000))
        .collect();
    for spec in &later {
        h.feeds.add(TradeFeed::Full, row_of(spec, n, 1_000_000));
    }
    let reads = h.stats().reads;
    h.until("a walk", 30, |h| h.stats().reads > reads).await;
    assert!(
        h.receipts_of(older.tx) > asked,
        "the walk gave every receipt to rows read after it: {:?}",
        h.stats()
    );
    h.turns(2).await;
    assert_eq!(h.lane.alerts(&older.leg()), 1, "{:?}", h.stats());
    h.stop().await;
}

/// The chain-first race (U13h, G1): the engine saw a followed wallet's taker leg, but a rule's
/// gate stopped it, a cooldown say; failover's provisional leg of the same fill then alerted in
/// the maker role. Returns the fill, its row and the maker leg's key.
async fn chain_first_race(h: &mut Harness, tx: u64, followed: Wallet) -> (Spec, TradeRow, FactKey) {
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let fill = Spec::fill(tx, followed, None, 7, 1_000_000);
    lock(&h.lane.suppressed).insert(fill.leg());
    let n = h.block(vec![fill.clone()], true).await;
    // Final before the maker alerts: a pending leg's final sighting is a replay that could
    // replace the maker by itself.
    h.until_final(&fill.leg()).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "a cooldown stopped it");
    let row = row_of(&fill, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    assert_eq!(maker, leg_in(&fill, Role::Maker));
    (fill, row, maker)
}

impl Harness {
    /// Empty blocks until the chain has sent its leg of `key` as final.
    async fn until_final(&mut self, key: &FactKey) {
        self.until("the chain's leg is final", 60, |h| {
            h.lane.took().iter().any(|took| {
                matches!(
                    took,
                    Took::Leg { key: taken, source: SourceRef::Chain { .. }, finality: Finality::Final, .. }
                        if taken == key
                )
            })
        })
        .await;
    }

    /// The chain's legs of `key` taken from a receipt, delayed.
    fn delayed_chain_legs(&self, key: &FactKey) -> usize {
        self.lane
            .took()
            .iter()
            .filter(|took| {
                matches!(
                    took,
                    Took::Leg { key: taken, source: SourceRef::Chain { .. }, delayed: true, .. }
                        if taken == key
                )
            })
            .count()
    }
}

#[tokio::test]
async fn a_stopped_chain_taker_leg_goes_again_with_its_provisional_makers_role_mismatch_and_alerts_once()
 {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 8_101, followed).await;
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(
        h.delayed_chain_legs(&fill.leg()),
        1,
        "the taker leg goes again from its receipt: {:?}",
        h.lane.took()
    );
    assert_eq!(h.lane.alerts(&fill.leg()), 1, "the replacement fires");
    // A second pass, and one after a restart, send it no more.
    h.turns(3).await;
    h.stop_reconciler().await;
    h.start_reconciler();
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 1, "{:?}", h.lane.took());
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_receipt_fails_still_retracts_and_sends_the_chain_leg_no_more() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 8_201, followed).await;
    lock(&h.refused).insert(tx_hash(fill.tx));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(
        h.lane.retractions(&maker),
        [RetractReason::RoleMismatch],
        "seen_facts is evidence enough to retract"
    );
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 0);
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "no receipt, no replacement");
    // The row is settled: the receipt is not asked again once providers serve it.
    lock(&h.refused).clear();
    h.turns(3).await;
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 0);
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    let stats = h.stats();
    assert_eq!(
        (stats.receipts, stats.role_mismatches, stats.found),
        (1, 1, 0),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_receipt_has_a_log_that_does_not_fit_still_alerts_the_taker_once() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 8_301, followed).await;
    lock(&h.odd).insert(tx_hash(fill.tx));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    // The chain task sends the fills it decoded; they make the leg the engine recorded.
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 1, "{:?}", h.lane.took());
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.stats().role_mismatches, 1, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_chain_leg_already_alerted_alerts_it_no_more() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let fill = Spec::fill(8_401, followed, None, 7, 1_000_000);
    let n = h.block(vec![fill.clone()], true).await;
    h.until("the chain's taker leg alerts", 10, |h| {
        h.lane.alerts(&fill.leg()) == 1
    })
    .await;
    let row = row_of(&fill, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(6).await;
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(h.lane.alerts(&fill.leg()), 1, "{:?}", h.lane.took());
    assert!(
        h.delayed_chain_legs(&fill.leg()) <= 1,
        "{:?}",
        h.lane.took()
    );
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_of_a_wallet_unfollowed_meanwhile_sends_nothing() {
    let (followed, kept) = (wallet(0x0f), wallet(0x1a));
    let mut h = Harness::new(following(&[followed, kept])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 8_501, followed).await;
    h.set_interest(following(&[kept]));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "no rule wants the row"
    );
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 0);
    assert_eq!(h.lane.alerts(&fill.leg()), 0);
    assert_eq!(h.stats().receipts, 0, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_past_a_reads_receipts_keeps_its_taker_demand_when_its_wallet_is_unfollowed_with_s1_on()
 {
    // Per-wallet reads judge same-time rows in wallet order, so the fillers' wallet sorts first.
    let (followed, kept) = (wallet(0x0f), wallet(0x0a));
    let mut h = Harness::new(takers_and(&[followed, kept])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 8_601, followed).await;
    // A read's worth of rows at the same time go first, and their receipts fail.
    let count = u64::try_from(reconcile::RECEIPTS_PER_READ).unwrap();
    for i in 0..count {
        let spec = Spec::fill(8_610 + i, kept, Some(wallet(0x0e)), 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(spec.tx));
        let mut filler = row.clone();
        filler.tx = tx_hash(spec.tx).parse().unwrap();
        filler.wallet = kept;
        h.feeds.add(TradeFeed::Full, filler);
    }
    // Only the full feed shows it: only seen_facts tells it is a taker's fill.
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("a read asks its receipts", 10, |h| h.stats().receipts > 0)
        .await;
    assert_eq!(h.stats().receipts, count, "{:?}", h.stats());
    assert_eq!(h.receipts_of(fill.tx), 0, "past the read's receipts");
    h.set_interest(takers_and(&[kept]));
    h.turns(3).await;
    // S1 is not reconciled (U56): no rule wants the taker's fill once its wallet is unfollowed,
    // so, as for any unfollowed wallet, nothing is retracted or sent.
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "no taker demand: {:?}",
        h.stats()
    );
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 0, "{:?}", h.lane.took());
    assert_eq!(h.lane.alerts(&fill.leg()), 0);
    h.stop().await;
}

#[tokio::test]
async fn a_receipt_with_the_provisional_role_too_retracts_nothing_and_brings_in_that_leg() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    // The followed wallet took one fill and made another of the same token and side in one
    // transaction. The chain heard only the taker's; the receipt has both.
    let took = Spec::fill(8_701, followed, None, 7, 1_000_000);
    let made = Spec::fill(8_701, followed, Some(wallet(0x0e)), 7, 1_000_000);
    assert_eq!(leg_in(&took, Role::Maker), made.leg());
    let n = h.block(vec![took.clone()], true).await;
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&took.leg()).await;
    let row = row_of(&made, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    h.feeds.taker(&row_of(&took, n, 1_000_000));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "the receipt shows the maker's fill: {:?}",
        h.lane.took()
    );
    assert!(h.lane.chain_leg(&maker), "{:?}", h.lane.took());
    assert_eq!(h.lane.alerts(&maker), 1, "the chain leg confirms it");
    assert_eq!(h.stats().role_mismatches, 0, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_counts_its_chain_leg_confirmed_and_compares_its_shares() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let (_, mut row, maker) = chain_first_race(&mut h, 8_801, followed).await;
    row.size.value = Shares::from_micros(2_000_000).unwrap();
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    let stats = h.stats();
    assert_eq!(
        (stats.role_mismatches, stats.confirmed, stats.mismatched),
        (1, 1, 1),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_past_a_reads_receipts_is_asked_by_walks_while_the_cursor_moves_after_an_unfollow()
 {
    // Per-wallet reads judge same-time rows in wallet order, so the fillers' wallet sorts first.
    let (followed, kept) = (wallet(0x0f), wallet(0x0a));
    let mut h = Harness::new(takers_and(&[followed, kept])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 8_901, followed).await;
    let count = u64::try_from(reconcile::RECEIPTS_PER_READ).unwrap();
    for i in 0..count {
        let spec = Spec::fill(8_910 + i, kept, Some(wallet(0x0e)), 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(spec.tx));
        let mut filler = row.clone();
        filler.tx = tx_hash(spec.tx).parse().unwrap();
        filler.wallet = kept;
        h.feeds.add(TradeFeed::Full, filler);
    }
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("a read asks its receipts", 10, |h| h.stats().receipts > 0)
        .await;
    assert_eq!(h.receipts_of(fill.tx), 0, "past the read's receipts");
    h.set_interest(takers_and(&[kept]));
    // The cursor moves before every turn, so every turn walks: no walk reads the row now.
    for _ in 0..3 {
        let cursor = h.cursor_time();
        h.until("the cursor moves", 10, |h| h.cursor_time() > cursor)
            .await;
        h.turn().await;
    }
    // S1 is not reconciled (U56): no rule wants the row once its wallet is unfollowed, so no walk
    // asks it, and nothing is retracted or sent.
    assert!(h.lane.retractions(&maker).is_empty(), "{:?}", h.stats());
    assert_eq!(h.delayed_chain_legs(&fill.leg()), 0, "{:?}", h.lane.took());
    assert_eq!(h.lane.alerts(&fill.leg()), 0);
    h.stop().await;
}

#[tokio::test]
async fn a_receipt_that_showed_the_provisional_role_keeps_it_from_retraction_while_its_leg_lags() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let took = Spec::fill(9_001, followed, None, 7, 1_000_000);
    let made = Spec::fill(9_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(vec![took.clone()], true).await;
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&took.leg()).await;
    let row = row_of(&made, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    // The engine lags: the maker leg the receipt brings in is not in seen_facts yet.
    *lock(&h.lane.lagging) = true;
    h.feeds.taker(&row_of(&took, n, 1_000_000));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("its receipt shows both roles", 10, |h| h.stats().found == 1)
        .await;
    assert!(h.lane.chain_leg(&maker), "{:?}", h.lane.took());
    // Its receipt is unavailable from now on.
    lock(&h.refused).insert(tx_hash(made.tx));
    for _ in 0..4 {
        h.block(Vec::new(), true).await;
        h.turn().await;
    }
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "the first receipt showed the maker's fill: {:?}",
        h.lane.took()
    );
    assert_eq!(h.stats().role_mismatches, 0, "{:?}", h.stats());
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_asked_from_kept_rows_compares_no_sizes_after_an_unfollow() {
    // Per-wallet reads judge same-time rows in wallet order, so the fillers' wallet sorts first.
    let (followed, kept) = (wallet(0x0f), wallet(0x0a));
    let mut h = Harness::new(takers_and(&[followed, kept])).await;
    h.start().await;
    let (fill, mut row, maker) = chain_first_race(&mut h, 9_201, followed).await;
    let count = u64::try_from(reconcile::RECEIPTS_PER_READ).unwrap();
    for i in 0..count {
        let spec = Spec::fill(9_210 + i, kept, Some(wallet(0x0e)), 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(spec.tx));
        let mut filler = row.clone();
        filler.tx = tx_hash(spec.tx).parse().unwrap();
        filler.wallet = kept;
        h.feeds.add(TradeFeed::Full, filler);
    }
    // The followed wallet's row shows other shares than its chain leg.
    row.size.value = Shares::from_micros(2_000_000).unwrap();
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("a read asks its receipts", 10, |h| h.stats().receipts > 0)
        .await;
    assert_eq!(h.receipts_of(fill.tx), 0, "past the read's receipts");
    h.set_interest(takers_and(&[kept]));
    for _ in 0..3 {
        let cursor = h.cursor_time();
        h.until("the cursor moves", 10, |h| h.cursor_time() > cursor)
            .await;
        h.turn().await;
    }
    // S1 is not reconciled (U56): unfollowed, the row is not asked or retracted at all.
    assert!(h.lane.retractions(&maker).is_empty());
    let stats = h.stats();
    assert_eq!(
        (stats.role_mismatches, stats.mismatched),
        (0, 0),
        "no walk read its row since its wallet was unfollowed: {stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_holds_both_marks_until_every_leg_its_receipt_found_lands() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let took = Spec::fill(9_301, followed, None, 7, 1_000_000);
    let made = Spec::fill(9_301, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(vec![took.clone()], true).await;
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&took.leg()).await;
    let row = row_of(&made, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    // The engine lags: the maker leg the receipt brings in is not in seen_facts yet.
    *lock(&h.lane.lagging) = true;
    h.feeds.taker(&row_of(&took, n, 1_000_000));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("its receipt shows both roles", 10, |h| h.stats().found == 1)
        .await;
    for _ in 0..3 {
        h.block(Vec::new(), true).await;
        h.turn().await;
    }
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert_eq!(
            h.lane.order(&maker, feed, row.at).1,
            None,
            "{feed:?} passed the row before its maker leg landed: {:?}",
            h.lane.took()
        );
    }
    // The engine catches up: the maker leg it took lands.
    *lock(&h.lane.lagging) = false;
    let leg = lock(&h.lane.book)
        .legs
        .iter()
        .find(|leg| leg.fact_key == maker && matches!(leg.source, SourceRef::Chain { .. }))
        .cloned()
        .unwrap();
    h.lane.send(FactsItem::Fact(Box::new(leg))).await.unwrap();
    h.block(Vec::new(), true).await;
    h.turns(2).await;
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert!(
            h.lane.order(&maker, feed, row.at).1.is_some(),
            "{feed:?} still held below the row: {:?}",
            h.lane.took()
        );
    }
    assert!(h.lane.retractions(&maker).is_empty(), "{:?}", h.lane.took());
    h.stop().await;
}

#[tokio::test]
async fn a_found_row_whose_leg_never_lands_lets_its_marks_go_once_found_wait_ends() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let took = Spec::fill(9_401, followed, None, 7, 1_000_000);
    let made = Spec::fill(9_401, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.block(vec![took.clone()], true).await;
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&took.leg()).await;
    let row = row_of(&made, n, 1_000_000);
    let maker = h.seed_provisional(&row, Role::Maker).await;
    *lock(&h.lane.lagging) = true;
    h.feeds.taker(&row_of(&took, n, 1_000_000));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.until("its receipt shows both roles", 10, |h| h.stats().found == 1)
        .await;
    let found_at = h.now();
    while h.now().saturating_duration_since(found_at) < reconcile::FOUND_WAIT + TURN {
        h.block(Vec::new(), true).await;
        h.turn().await;
    }
    h.turns(2).await;
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        assert!(
            h.lane.order(&maker, feed, row.at).1.is_some(),
            "{feed:?} still held below the row: {:?}",
            h.lane.took()
        );
    }
    assert!(h.lane.retractions(&maker).is_empty(), "{:?}", h.lane.took());
    h.stop().await;
}

#[tokio::test]
async fn a_removed_log_in_a_receipt_is_no_evidence_against_a_role_mismatch() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    let (fill, row, maker) = chain_first_race(&mut h, 9_501, followed).await;
    // The receipt also carries a removed log of the followed wallet's maker fill at the key.
    let made = Spec::fill(fill.tx, followed, Some(wallet(0x0e)), 7, 1_000_000);
    assert_eq!(made.leg(), maker);
    for fake in [&h.rig.hot, &h.rig.standby] {
        let (model, mined, made) = (Arc::clone(&h.rig.model), Arc::clone(&h.mined), made.clone());
        fake.on("eth_getTransactionReceipt", move |params| {
            let tx = params[0].as_str().unwrap_or_default();
            let model = lock(&model);
            let mut receipt = receipt_json(&model, &lock(&mined), &BTreeSet::new(), tx);
            let block = number_of(&receipt["blockNumber"]);
            let hash = receipt["blockHash"].as_str().map(str::to_owned);
            if let (Some(n), Some(hash), Some(logs)) = (block, hash, receipt["logs"].as_array_mut())
            {
                logs.push(model.log_json(n, 1, &made, true, &hash));
            }
            RpcReply::Result(receipt)
        });
    }
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(
        h.lane.retractions(&maker),
        [RetractReason::RoleMismatch],
        "{:?}",
        h.lane.took()
    );
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_leg_an_earlier_receipt_of_its_transaction_handed_on_still_alerts_once()
 {
    let (followed, other) = (wallet(0x0f), wallet(0x1a));
    let mut h = Harness::new(following(&[followed, other])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let fill = Spec::fill(9_601, followed, None, 7, 1_000_000);
    lock(&h.lane.suppressed).insert(fill.leg());
    let n = h.block(vec![fill.clone()], true).await;
    // Its receipt also has the other wallet's maker fill, which no subscription heard.
    let made = Spec::fill(9_601, other, Some(wallet(0x0e)), 8, 1_000_000);
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&fill.leg()).await;
    let row = row_of(&fill, n, 1_000_000);
    h.cursor_past(row.at).await;
    // At a cursor that stands, the other wallet's row brings in the transaction's covered legs,
    // the taker leg among them, before failover's maker leg alerts.
    let stalled = h.stall().await;
    h.feeds.add(TradeFeed::Full, row_of(&made, n, 1_000_000));
    h.until("the other wallet's receipt is found", 10, |h| {
        h.stats().found == 1
    })
    .await;
    assert_eq!(h.lane.alerts(&made.leg()), 1);
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "a cooldown stopped it");
    let maker = h.seed_provisional(&row, Role::Maker).await;
    assert_eq!(maker, leg_in(&fill, Role::Maker));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.turns(3).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stands");
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        1,
        "the replacement fires: {:?}",
        h.lane.took()
    );
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_leg_an_earlier_receipt_of_its_transaction_handed_on_still_alerts_once_on_the_global_walk()
 {
    let (followed, other) = (wallet(0x0f), wallet(0x1a));
    let mut h = Harness::new(following(&global(&[followed, other]))).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let fill = Spec::fill(9_601, followed, None, 7, 1_000_000);
    lock(&h.lane.suppressed).insert(fill.leg());
    let n = h.block(vec![fill.clone()], true).await;
    // Its receipt also has the other wallet's maker fill, which no subscription heard.
    let made = Spec::fill(9_601, other, Some(wallet(0x0e)), 8, 1_000_000);
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&fill.leg()).await;
    let row = row_of(&fill, n, 1_000_000);
    h.cursor_past(row.at).await;
    // At a cursor that stands, the other wallet's row brings in the transaction's covered legs,
    // the taker leg among them, before failover's maker leg alerts.
    let stalled = h.stall().await;
    h.feeds.add(TradeFeed::Full, row_of(&made, n, 1_000_000));
    h.until("the other wallet's receipt is found", 10, |h| {
        h.stats().found == 1
    })
    .await;
    assert_eq!(h.lane.alerts(&made.leg()), 1);
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "a cooldown stopped it");
    let maker = h.seed_provisional(&row, Role::Maker).await;
    assert_eq!(maker, leg_in(&fill, Role::Maker));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.turns(3).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stands");
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        1,
        "the replacement fires: {:?}",
        h.lane.took()
    );
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_is_not_settled_before_its_chain_leg_went_again_so_a_crash_loses_no_replacement()
 {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // A crash resumes from the reconciled_through committed before it.
    h.until("a reconciled_through is committed", 30, |h| {
        h.lane
            .took()
            .iter()
            .any(|took| matches!(took, Took::Cursor(_)))
    })
    .await;
    let (fill, row, maker) = chain_first_race(&mut h, 9_701, followed).await;
    let n = h.rig.model().head;
    // A chain task started afresh knows no header of the fill's block, and no provider serves
    // it: the leg its receipt sends again waits for it.
    h.stop().await;
    h.hide_headers();
    let block = (FIRST_BLOCK..=n)
        .find(|n| {
            lock(&h.mined)
                .get(n)
                .is_some_and(|specs| specs.iter().any(|spec| spec.tx == fill.tx))
        })
        .unwrap();
    lock(&h.hidden).insert(block);
    h.start().await;
    // The reconciler's turns are not awaited from here: its read may wait on the chain task.
    h.next_turn = None;
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    for _ in 0..60 {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "its header is not served");
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "no retraction before the chain leg went again: {:?}",
        h.lane.took()
    );
    // A crash; the header is served after it.
    h.stop().await;
    lock(&h.hidden).clear();
    h.start().await;
    h.turns(4).await;
    assert_eq!(
        h.lane.retractions(&maker),
        [RetractReason::RoleMismatch],
        "{:?}",
        h.lane.took()
    );
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        1,
        "the replacement fires: {:?}",
        h.lane.took()
    );
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_recorded_legs_cannot_be_read_is_not_settled_before_its_chain_leg_went_again()
 {
    let followed = wallet(0x0f);
    let mut h = Harness::new(following(&[followed])).await;
    h.start().await;
    // A crash resumes from the reconciled_through committed before it.
    h.until("a reconciled_through is committed", 30, |h| {
        h.lane
            .took()
            .iter()
            .any(|took| matches!(took, Took::Cursor(_)))
    })
    .await;
    let (fill, row, maker) = chain_first_race(&mut h, 9_801, followed).await;
    // The chain task cannot read what the engine recorded, so it cannot tell whether the
    // reconciler would see the leg land, and its batch waits on the same read.
    h.rig.faults().lookup = true;
    h.next_turn = None;
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    for _ in 0..60 {
        h.block(Vec::new(), true).await;
    }
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "its batch waits");
    assert!(
        h.lane.retractions(&maker).is_empty(),
        "no retraction before the chain leg went again: {:?}",
        h.lane.took()
    );
    // A crash; the reads work after it.
    h.stop().await;
    h.rig.faults().lookup = false;
    h.start().await;
    h.turns(4).await;
    assert_eq!(
        h.lane.retractions(&maker),
        [RetractReason::RoleMismatch],
        "{:?}",
        h.lane.took()
    );
    assert_eq!(h.lane.alerts(&fill.leg()), 1, "{:?}", h.lane.took());
    h.stop().await;
}

/// U54: rows from before the chain covered them, and walks that stay bounded while a held row
/// keeps `reconciled_through` back.
mod coverage_and_bounds {
    use futures_util::future::BoxFuture;
    use polyzing_sources::data_api::client::{ApiError, TradesQuery};
    use polyzing_sources::data_api::types::{DataCursor, Page, Rows};
    use polyzing_store::markets::SourceCursors as _;

    use crate::u31_pipeline::DEPTH;

    use super::*;

    /// `feeds` served `size` rows a page, newest first, counting every row served.
    struct Paged {
        feeds: Arc<Feeds>,
        size: usize,
        served: Mutex<usize>,
    }

    impl Paged {
        fn served(&self) -> usize {
            *lock(&self.served)
        }
    }

    impl TradePages for Paged {
        fn trades<'a>(
            &'a self,
            query: &'a TradesQuery,
            cursor: Option<&'a DataCursor>,
        ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
            Box::pin(async move {
                let whole = self.feeds.trades(query, None).await?;
                let from: usize = cursor.map_or(0, |cursor| cursor.as_str().parse().unwrap());
                let to = whole.rows.parsed.len().min(from + self.size);
                let mut rows = Rows::new();
                rows.parsed = whole.rows.parsed[from..to].to_vec();
                if from == 0 {
                    rows.rejected = whole.rows.rejected;
                }
                *lock(&self.served) += rows.parsed.len();
                let next = (to < whole.rows.parsed.len())
                    .then(|| DataCursor::new(&to.to_string()).unwrap());
                Ok(Page { rows, next })
            })
        }
    }

    /// The newest `reconciled_through` of `feed` the engine took.
    fn reconciled(h: &Harness, feed: TradeFeed) -> Option<UtcMillis> {
        h.lane
            .took()
            .into_iter()
            .filter_map(|took| match took {
                Took::Cursor(SourceCursor::ReconciledThrough { feed: of, through })
                    if of == feed =>
                {
                    Some(through)
                }
                _ => None,
            })
            .max()
    }

    /// The stall of live run 1: the reconciler first started 60 s back, before the chain covered
    /// anything, so every row of that minute looked API only. Asking their receipts 20 a read,
    /// it held `reconciled_through` below the rows still waiting, for minutes, and each walk read
    /// back to it again.
    #[tokio::test]
    async fn rows_from_before_the_chain_covered_their_wallet_cost_no_receipt_and_hold_nothing() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        // A busy wallet's fills in the half minute before the app started: on chain, but before
        // any filter covered the wallet.
        let mut early = Vec::new();
        for block in 0..4_u64 {
            let specs: Vec<Spec> = (0..50)
                .map(|i| {
                    Spec::fill(
                        5_000 + block * 100 + i,
                        followed,
                        Some(wallet(0x0e)),
                        7,
                        1_000_000,
                    )
                })
                .collect();
            let n = h.rig.model().mine(specs.clone());
            lock(&h.mined).insert(n, specs.clone());
            early.extend(specs.iter().map(|spec| row_of(spec, n, 1_000_000)));
        }
        for _ in 0..2 {
            h.rig.model().mine(Vec::new());
        }
        for row in &early {
            h.feeds.add(TradeFeed::Full, row.clone());
        }
        let newest = early.iter().map(|row| row.at).max().unwrap();
        // As in the app, the reconciler starts with the chain task, before the cursor reaches
        // the wallet's first block: that cursor places the block's time.
        let from = h.start_covering(ChainFilter::Wallet(followed)).await;
        h.reconciler_reads_coverage_from(from).await;
        h.cursor_past(newest).await;
        // Until the reads are a publication lag and a turn past the early rows.
        while h.now() < newest.saturating_add(Duration::from_secs(80)) {
            h.turn().await;
        }
        assert!(
            reconciled(&h, TradeFeed::Full).is_some_and(|through| through >= newest),
            "reconciled_through passed the early rows: {:?} rows to {newest:?}, stats {:?}",
            reconciled(&h, TradeFeed::Full),
            h.stats()
        );
        assert_eq!(h.receipts_asked(), 0, "{:?}", h.stats());
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        // A fill the chain misses once it covers the wallet is still found.
        let fill = Spec::fill(5_901, followed, Some(wallet(0x0e)), 7, 2_000_000);
        let n = h.missed(vec![fill.clone()]).await;
        let row = row_of(&fill, n, 2_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.cursor_past(row.at).await;
        h.turn().await;
        assert_eq!(h.lane.alerts(&fill.leg()), 1, "{:?}", h.stats());
        let stats = h.stats();
        assert_eq!((stats.found, stats.receipts), (1, 1), "{stats:?}");
        h.stop().await;
    }

    /// A held row keeps `reconciled_through` below it, so a restart reads it again, but the
    /// walks read back only past what this run read already: they do not grow while it waits.
    #[tokio::test]
    async fn a_row_held_for_its_receipt_keeps_reconciled_through_but_walks_do_not_grow() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let paged = Arc::new(Paged {
            feeds: Arc::clone(&h.feeds),
            size: 5,
            served: Mutex::new(0),
        });
        h.pager = Some(Arc::clone(&paged) as Arc<dyn TradePages>);
        h.start().await;
        let stuck = Spec::fill(6_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(stuck.tx));
        let n = h.missed(vec![stuck.clone()]).await;
        let held = row_of(&stuck, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, held.clone());
        // The wallet then fills every block, each seen live: about 210 rows in 7 minutes.
        let mut per_block = Vec::new();
        for i in 0..210_u64 {
            let fill = Spec::fill(6_100 + i, followed, Some(wallet(0x0e)), 7, 1_000_000);
            let before = paged.served();
            let n = h.block(vec![fill.clone()], true).await;
            h.feeds.add(TradeFeed::Full, row_of(&fill, n, 1_000_000));
            per_block.push(paged.served() - before);
        }
        assert!(
            reconciled(&h, TradeFeed::Full).is_some_and(|through| through < held.at),
            "the held row keeps reconciled_through below it: {:?}",
            reconciled(&h, TradeFeed::Full)
        );
        // A walk reads the 15 s since the last one and the 60 s publication lag again: about
        // 38 rows, in pages of 5.
        let late = per_block[per_block.len() - 60..]
            .iter()
            .copied()
            .max()
            .unwrap();
        assert!(late <= 50, "a late walk read {late} rows: {per_block:?}");
        // Its receipt answers: the row is found from the rows held, and the marks move on.
        lock(&h.refused).clear();
        for i in 0..20_u64 {
            let fill = Spec::fill(6_400 + i, followed, Some(wallet(0x0e)), 7, 1_000_000);
            let n = h.block(vec![fill.clone()], true).await;
            h.feeds.add(TradeFeed::Full, row_of(&fill, n, 1_000_000));
        }
        assert_eq!(h.lane.alerts(&stuck.leg()), 1, "{:?}", h.stats());
        assert!(
            reconciled(&h, TradeFeed::Full).is_some_and(|through| through >= held.at),
            "{:?}",
            reconciled(&h, TradeFeed::Full)
        );
        h.stop().await;
    }

    impl Harness {
        /// Starts the chain task and waits until it subscribes, starting no reconciler.
        async fn start_subscribed(&mut self) {
            self.start_chain().await;
            self.until("the chain task subscribes", 20, |h| {
                h.rig.hot.subscriptions().iter().any(is_logs)
            })
            .await;
        }

        /// Starts the chain task and mines blocks until it subscribed, published a chain cursor
        /// and stored where `filter` begins covering, which it returns. Finality reaches that
        /// block at most, and holds until [`Self::release_finality`].
        async fn start_covering(&mut self, filter: ChainFilter) -> BlockNumber {
            self.start_chain().await;
            for _ in 0..30 {
                let from = self.covered_from(filter).await;
                if let Some(from) = from
                    && self.rig.hot.subscriptions().iter().any(is_logs)
                    && self.cursor_number().is_some()
                {
                    return from;
                }
                {
                    let mut model = self.rig.model();
                    model.finalized_lag = match from {
                        // Finality may reach the filter's first block, not pass it.
                        Some(from) => (model.head + 1 - DEPTH).saturating_sub(from.get()),
                        None => model.finalized_lag + 1,
                    };
                }
                self.block(Vec::new(), true).await;
            }
            let from = self.covered_from(filter).await;
            assert!(
                from.is_some() && self.cursor_number().is_some(),
                "the chain task never began covering {filter:?}: cursor {:?} covered {from:?}",
                self.cursor_number()
            );
            from.unwrap()
        }

        /// Lets finality follow the head again.
        fn release_finality(&self) {
            self.rig.model().finalized_lag = 0;
        }

        async fn covered_from(&self, filter: ChainFilter) -> Option<BlockNumber> {
            let key = polyzing_core::seams::CursorKey::CoveredFrom(filter);
            self.rig
                .store
                .source_cursors(&[key])
                .await
                .unwrap()
                .into_iter()
                .find_map(|cursor| match cursor {
                    SourceCursor::CoveredFrom { from, .. } => Some(from),
                    _ => None,
                })
        }

        /// The chain cursor as the chain task last published it, as the reconciler reads it.
        fn cursor_number(&self) -> Option<BlockNumber> {
            let (chain, _) = self.chain.as_ref().unwrap();
            chain.health.borrow().cursor.map(|cursor| cursor.number)
        }

        /// Starts the reconciler while finality still holds at `from` at most, and lets it turn
        /// once, mining no block: its first read of coverage sees a cursor that places `from`'s
        /// time. Then finality follows the head again.
        async fn reconciler_reads_coverage_from(&mut self, from: BlockNumber) {
            let cursor = self.cursor_number();
            assert!(
                cursor.is_some_and(|cursor| cursor <= from),
                "finality held at {from:?}: {cursor:?}"
            );
            self.start_reconciler();
            self.turn().await;
            assert_eq!(self.cursor_number(), cursor, "no block was mined");
            self.release_finality();
        }
    }

    /// S1's side of the live run 1 stall: on a first start, the taker rows of the minute before
    /// S1 began at the head cost no receipt.
    #[tokio::test]
    async fn taker_rows_from_before_s1_covered_them_cost_no_receipt_on_a_first_start() {
        let mut h = Harness::new(trades()).await;
        let mut early = Vec::new();
        for block in 0..4_u64 {
            let specs: Vec<Spec> = (0..50)
                .map(|i| Spec::fill(9_000 + block * 100 + i, wallet(0x0c), None, 7, 1_000_000))
                .collect();
            let n = h.rig.model().mine(specs.clone());
            lock(&h.mined).insert(n, specs.clone());
            early.extend(specs.iter().map(|spec| row_of(spec, n, 1_000_000)));
        }
        for _ in 0..2 {
            h.rig.model().mine(Vec::new());
        }
        for row in &early {
            h.feeds.add(TradeFeed::Taker, row.clone());
        }
        let newest = early.iter().map(|row| row.at).max().unwrap();
        let from = h.start_covering(ChainFilter::Trades).await;
        h.reconciler_reads_coverage_from(from).await;
        h.cursor_past(newest).await;
        while h.now() < newest.saturating_add(Duration::from_secs(80)) {
            h.turn().await;
        }
        // S1 is not reconciled (U56): no taker walk reads them at all.
        assert_eq!(
            (reconciled(&h, TradeFeed::Taker), h.feeds.pages()),
            (None, 0),
            "rows to {newest:?}, stats {:?}",
            h.stats()
        );
        assert_eq!(h.receipts_asked(), 0, "{:?}", h.stats());
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        h.stop().await;
    }

    /// A reconciler that first reads coverage with the cursor past the wallet's first block
    /// learns nothing of that block's time, whatever the blocks between: a fill the filter
    /// covered is compared as usual.
    #[tokio::test]
    async fn a_fill_the_wallet_filter_covered_before_a_run_of_slow_blocks_still_gets_its_receipt() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let fill = Spec::fill(7_401, followed, Some(wallet(0x0e)), 7, 2_000_000);
        let n = {
            let mut model = h.rig.model();
            model.omit.insert(fill.tx);
            let n = model.mine(vec![fill.clone()]);
            // The blocks after it come 7 s late, as after missed slots.
            model.shift = Some((n + 1, 7));
            n
        };
        lock(&h.mined).insert(n, vec![fill.clone()]);
        let row = row_of(&fill, n, 2_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        // The fill's block is not final when the chain task starts, so the wallet's filter covers
        // it; the reconciler first starts once the cursor is past the slow blocks.
        h.start_subscribed().await;
        for _ in 0..6 {
            h.block(Vec::new(), true).await;
        }
        h.start_reconciler();
        h.cursor_past(row.at).await;
        h.turns(2).await;
        let stats = h.stats();
        assert_eq!(h.lane.alerts(&fill.leg()), 1, "{stats:?}");
        assert_eq!((stats.receipts, stats.found), (1, 1), "{stats:?}");
        h.stop().await;
    }

    /// A row from before coverage whose provisional leg failover sent is still checked: the
    /// leg may be wrong, whatever the chain covered.
    #[tokio::test]
    async fn a_row_from_before_coverage_with_a_provisional_leg_is_still_checked() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        // A maker fill before any filter covered the wallet, which failover took for a taker's.
        let early = Spec::fill(7_501, followed, Some(wallet(0x0e)), 7, 1_000_000);
        let n = {
            let mut model = h.rig.model();
            let n = model.mine(vec![early.clone()]);
            // The wallet's filter begins well after it, past any slow blocks an estimate allows.
            model.shift = Some((n + 1, 40));
            for _ in 0..4 {
                model.mine(Vec::new());
            }
            n
        };
        lock(&h.mined).insert(n, vec![early.clone()]);
        let row = row_of(&early, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        let from = h.start_covering(ChainFilter::Wallet(followed)).await;
        let provisional = h.seed_provisional(&row, Role::Taker).await;
        h.reconciler_reads_coverage_from(from).await;
        h.cursor_past(row.at).await;
        h.turns(2).await;
        assert_eq!(
            h.lane.retractions(&provisional),
            [RetractReason::RoleMismatch],
            "{:?}",
            h.stats()
        );
        h.stop().await;
    }

    /// The taker feed stays blind for two minutes, past what the walks read, before it shows the
    /// row's role: the walks still read the row again, and its leg goes before
    /// `reconciled_through` passes it.
    #[tokio::test]
    async fn an_api_only_row_whose_role_the_taker_feed_tells_only_after_two_minutes_still_goes() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        *lock(&h.feeds.unparsed) = Some(TradeFeed::Taker);
        let ghost = Spec::fill(7_201, followed, Some(wallet(0x0e)), 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.cursor_past(row.at).await;
        h.turns(8).await;
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        *lock(&h.feeds.unparsed) = None;
        h.turns(3).await;
        assert_eq!(
            h.api_legs(),
            [ghost.leg()],
            "a maker: not in the taker feed: {:?}",
            h.stats()
        );
        let (leg, cursor) = h.lane.order(&ghost.leg(), TradeFeed::Full, row.at);
        assert!(
            leg.is_some() && cursor.is_some() && leg < cursor,
            "{:?}",
            h.lane.took()
        );
        assert_eq!(h.stats().role_unknown, 0, "{:?}", h.stats());
        h.stop().await;
    }

    /// A row whose receipt fails until the walks read past it, and that the taker feed shows only
    /// then: once its receipt finds nothing, its leg goes in the role the taker feed shows, not
    /// the one the rows it was held with told.
    #[tokio::test]
    async fn a_row_whose_receipt_answers_past_the_read_goes_out_in_the_role_the_taker_feed_shows() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        let ghost = Spec::fill(7_301, followed, None, 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(100)) {
            h.block(Vec::new(), true).await;
        }
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        h.feeds.add(TradeFeed::Taker, row.clone());
        lock(&h.refused).clear();
        for _ in 0..30 {
            h.block(Vec::new(), true).await;
        }
        assert_eq!(
            h.api_legs(),
            [leg_in(&ghost, Role::Taker)],
            "{:?}",
            h.stats()
        );
        h.stop().await;
    }

    /// A receipt that fails for minutes and then finds its row on chain does not make the next
    /// walk read back to the row: it is judged from the rows it was held with.
    #[tokio::test]
    async fn a_receipt_that_finds_its_row_long_after_does_not_make_the_next_walk_read_back_to_it() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let paged = Arc::new(Paged {
            feeds: Arc::clone(&h.feeds),
            size: 5,
            served: Mutex::new(0),
        });
        h.pager = Some(Arc::clone(&paged) as Arc<dyn TradePages>);
        h.start().await;
        let stuck = Spec::fill(8_001, followed, Some(wallet(0x0e)), 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(stuck.tx));
        let n = h.missed(vec![stuck.clone()]).await;
        let held = row_of(&stuck, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, held.clone());
        for i in 0..210_u64 {
            let fill = Spec::fill(8_100 + i, followed, Some(wallet(0x0e)), 7, 1_000_000);
            let n = h.block(vec![fill.clone()], true).await;
            h.feeds.add(TradeFeed::Full, row_of(&fill, n, 1_000_000));
        }
        lock(&h.refused).clear();
        let mut recovery = Vec::new();
        for i in 0..20_u64 {
            let fill = Spec::fill(8_400 + i, followed, Some(wallet(0x0e)), 7, 1_000_000);
            let before = paged.served();
            let n = h.block(vec![fill.clone()], true).await;
            h.feeds.add(TradeFeed::Full, row_of(&fill, n, 1_000_000));
            recovery.push(paged.served() - before);
        }
        // As while it waited: the 15 s since the last walk and the 60 s publication lag.
        let deepest = recovery.iter().copied().max().unwrap();
        assert!(
            deepest <= 50,
            "a walk after the receipt answered read {deepest} rows: {recovery:?}"
        );
        assert_eq!(h.lane.alerts(&stuck.leg()), 1, "{:?}", h.stats());
        assert!(
            reconciled(&h, TradeFeed::Full).is_some_and(|through| through >= held.at),
            "{:?}",
            reconciled(&h, TradeFeed::Full)
        );
        h.stop().await;
    }

    /// A cursor at the wallet's first block shows that block's time. A later cursor, past a slow
    /// block, shows nothing more of it: the fill in that block, judged only then, still gets its
    /// receipt and its leg.
    #[tokio::test]
    async fn a_fill_in_the_wallets_first_block_judged_after_a_slow_block_still_gets_its_receipt() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let fill = Spec::fill(7_701, followed, Some(wallet(0x0e)), 7, 2_000_000);
        let n = {
            let mut model = h.rig.model();
            model.omit.insert(fill.tx);
            let n = model.mine(vec![fill.clone()]);
            // The next block comes 10 s after it.
            model.shift = Some((n + 1, 8));
            for _ in 0..3 {
                model.mine(Vec::new());
            }
            n
        };
        lock(&h.mined).insert(n, vec![fill.clone()]);
        let row = row_of(&fill, n, 2_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        let from = h.start_covering(ChainFilter::Wallet(followed)).await;
        assert_eq!(
            from,
            BlockNumber::new(n),
            "the filter begins at the fill's block"
        );
        // Finality reaches that block, and the reconciler first reads coverage there, before the
        // fill is due.
        assert_eq!(h.cursor_number(), Some(from));
        h.reconciler_reads_coverage_from(from).await;
        assert_eq!(h.stats().receipts, 0, "not due yet: {:?}", h.stats());
        h.cursor_past(row.at).await;
        h.turns(2).await;
        let stats = h.stats();
        assert_eq!(h.lane.alerts(&fill.leg()), 1, "{stats:?}");
        assert_eq!((stats.receipts, stats.found), (1, 1), "{stats:?}");
        h.stop().await;
    }

    /// Finality stands just past a row whose role the blind taker feed cannot tell, while the
    /// feeds keep growing: the walks read back to the row only for a while, then it is settled
    /// with its role unknown and they stop, rather than each paging back to it from a newer head.
    #[tokio::test]
    async fn while_finality_stands_past_a_row_whose_role_is_unknown_the_walks_do_not_grow() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let paged = Arc::new(Paged {
            feeds: Arc::clone(&h.feeds),
            size: 5,
            served: Mutex::new(0),
        });
        h.pager = Some(Arc::clone(&paged) as Arc<dyn TradePages>);
        h.start().await;
        *lock(&h.feeds.unparsed) = Some(TradeFeed::Taker);
        let ghost = Spec::fill(7_801, followed, Some(wallet(0x0e)), 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.cursor_past(row.at).await;
        // Finality stands from here, no block mined, while another wallet fills every 2 s.
        let mut per_turn = Vec::new();
        for turn in 0..40_u64 {
            let now = h.now();
            for k in 0..8_u64 {
                let spec = Spec::fill(8_000 + turn * 10 + k, wallet(0x0c), None, 7, 1_000_000);
                let mut busy = row_of(&spec, n, 1_000_000);
                busy.at = now.saturating_sub(Duration::from_secs(2 * k));
                h.feeds.add(TradeFeed::Full, busy);
            }
            let before = paged.served();
            h.turn().await;
            per_turn.push(paged.served() - before);
        }
        let deepest = per_turn.iter().copied().max().unwrap();
        assert!(deepest <= 150, "a walk read {deepest} rows: {per_turn:?}");
        let stats = h.stats();
        assert_eq!(
            stats.role_unknown,
            1,
            "{stats:?} per turn {per_turn:?} marks {:?} cursor {:?} row {:?}",
            reconciled(&h, TradeFeed::Full),
            h.cursor_time(),
            row.at
        );
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        assert!(
            reconciled(&h, TradeFeed::Full).is_some_and(|through| through >= row.at),
            "{:?}",
            reconciled(&h, TradeFeed::Full)
        );
        h.stop().await;
    }

    /// The taker feed shows a row soon after the walks read past it, while its receipt keeps
    /// failing for minutes more: the walks read it again meanwhile, so its leg goes in the role
    /// the taker feed shows, however late the receipt answers.
    #[tokio::test]
    async fn a_row_the_taker_feed_shows_while_its_receipt_fails_goes_out_in_that_role_later() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        let ghost = Spec::fill(7_901, followed, None, 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(100)) {
            h.block(Vec::new(), true).await;
        }
        h.feeds.add(TradeFeed::Taker, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(400)) {
            h.block(Vec::new(), true).await;
        }
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        lock(&h.refused).clear();
        for _ in 0..30 {
            h.block(Vec::new(), true).await;
        }
        assert_eq!(
            h.api_legs(),
            [leg_in(&ghost, Role::Taker)],
            "{:?}",
            h.stats()
        );
        h.stop().await;
    }

    /// A row from before the wallet's filter began that the API publishes only after the
    /// reconciler first read coverage: a later cursor, past the filter's first block, shows
    /// nothing of that block's time, but what the first one showed stays, so the row still costs
    /// no receipt.
    #[tokio::test]
    async fn a_row_from_before_coverage_published_after_the_first_read_still_costs_no_receipt() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let early = Spec::fill(7_951, followed, Some(wallet(0x0e)), 7, 1_000_000);
        let n = h.rig.model().mine(vec![early.clone()]);
        lock(&h.mined).insert(n, vec![early.clone()]);
        for _ in 0..4 {
            h.rig.model().mine(Vec::new());
        }
        let row = row_of(&early, n, 1_000_000);
        let from = h.start_covering(ChainFilter::Wallet(followed)).await;
        assert!(BlockNumber::new(n) < from, "{n} before {from:?}");
        h.reconciler_reads_coverage_from(from).await;
        h.until("the cursor passes the filter's first block", 20, |h| {
            h.cursor_number().is_some_and(|cursor| cursor > from)
        })
        .await;
        // Published late, within the publication lag.
        h.feeds.add(TradeFeed::Full, row.clone());
        for _ in 0..15 {
            h.block(Vec::new(), true).await;
        }
        assert_eq!(h.receipts_asked(), 0, "{:?}", h.stats());
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        assert!(
            reconciled(&h, TradeFeed::Full).is_some_and(|through| through >= row.at),
            "{:?} row {:?}",
            reconciled(&h, TradeFeed::Full),
            row.at
        );
        h.stop().await;
    }

    /// A row both feeds showed, held for its receipt, whose taker row the later walks within
    /// its rereads reject: what an earlier walk saw of it stays, so the late answer that it is
    /// not on chain builds its leg in the role the taker feed showed, not one of unknown role.
    #[tokio::test]
    async fn a_taker_row_a_later_reread_rejects_still_tells_the_role_of_a_late_answer() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        let ghost = Spec::fill(8_901, followed, None, 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.feeds.add(TradeFeed::Taker, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(60)) {
            h.block(Vec::new(), true).await;
        }
        *lock(&h.feeds.rejecting) = Some((TradeFeed::Taker, row.tx));
        while h.now() < row.at.saturating_add(Duration::from_secs(400)) {
            h.block(Vec::new(), true).await;
        }
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        lock(&h.refused).clear();
        for _ in 0..30 {
            h.block(Vec::new(), true).await;
        }
        let stats = h.stats();
        assert_eq!(h.api_legs(), [leg_in(&ghost, Role::Taker)], "{stats:?}");
        assert_eq!(stats.role_unknown, 0, "{stats:?}");
        h.stop().await;
    }

    /// Finality stands just past a row held for its receipt for ten minutes while the feeds
    /// grow, and the taker feed reads blind; then the receipt answers that it is not on chain.
    /// The row's rereads count from when it was first held, not from the answer: one last look
    /// reads back to it, it is settled with its role unknown, and the walks stop, rather than
    /// each paging back to it from a newer head for minutes more. Until then the durable mark
    /// stays below it.
    #[tokio::test]
    async fn a_late_answer_after_finality_stood_for_minutes_does_not_restart_the_rereads() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let paged = Arc::new(Paged {
            feeds: Arc::clone(&h.feeds),
            size: 5,
            served: Mutex::new(0),
        });
        h.pager = Some(Arc::clone(&paged) as Arc<dyn TradePages>);
        h.start().await;
        *lock(&h.feeds.unparsed) = Some(TradeFeed::Taker);
        let ghost = Spec::fill(8_801, followed, Some(wallet(0x0e)), 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.cursor_past(row.at).await;
        let stalled = h.cursor_time();
        // Blocks keep coming every 2 s, finality standing, and another wallet fills each one.
        let mut spec = 0_u64;
        let mut busy_block = async |h: &mut Harness| {
            h.rig.model().finalized_lag += 1;
            let fill = Spec::fill(9_000 + spec, wallet(0x0c), None, 7, 1_000_000);
            spec += 1;
            let mut busy = row_of(&fill, n, 1_000_000);
            busy.at = h.now();
            h.feeds.add(TradeFeed::Full, busy);
            h.block(Vec::new(), true).await;
        };
        let below = |h: &Harness| reconciled(h, TradeFeed::Full).is_none_or(|at| at < row.at);
        for _ in 0..300 {
            busy_block(&mut h).await;
            assert!(below(&h), "{:?}", reconciled(&h, TradeFeed::Full));
        }
        assert_eq!(h.cursor_time(), stalled, "finality still stalled");
        lock(&h.refused).clear();
        let mut recovery = Vec::new();
        for _ in 0..150 {
            let before = paged.served();
            busy_block(&mut h).await;
            recovery.push(paged.served() - before);
            assert!(
                h.stats().role_unknown > 0 || below(&h),
                "the mark passed an unresolved row: {:?}",
                reconciled(&h, TradeFeed::Full)
            );
        }
        assert_eq!(h.cursor_time(), stalled, "finality still stalled");
        // Each walk at the standing cursor pages from the head back to it, through every row
        // published since: the row's two rereads after it was first held, the second its last
        // look, and the walk that settles it, then none.
        let walks = recovery.iter().filter(|rows| **rows > 0).count();
        assert!(walks <= 3, "{walks} walks read {recovery:?}");
        let stats = h.stats();
        assert_eq!(stats.role_unknown, 1, "{stats:?} walks {recovery:?}");
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        assert!(!below(&h), "{:?}", reconciled(&h, TradeFeed::Full));
        h.stop().await;
    }

    /// The taker feed shows a row, held for its receipt, while finality stands and no walk
    /// reads the feeds; finality resumes only after the row's rereads ended, and the receipt
    /// answers later still. The row's last look reads the taker row, so its leg goes in the
    /// role the taker feed showed, not as the maker's fill the full feed alone suggested.
    #[tokio::test]
    async fn a_taker_row_published_while_walks_were_skipped_is_read_by_the_rows_last_look() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        let ghost = Spec::fill(8_701, followed, None, 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(100)) {
            h.block(Vec::new(), true).await;
        }
        let stalled = h.stall().await;
        let pages = h.feeds.pages();
        h.feeds.add(TradeFeed::Taker, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(400)) {
            h.turn().await;
        }
        assert_eq!(h.cursor_time(), Some(stalled), "finality still stalled");
        assert_eq!(
            h.feeds.pages(),
            pages,
            "no walk while it stood: {:?}",
            h.stats()
        );
        h.rig.model().fail_sweeps = false;
        while h.now() < row.at.saturating_add(Duration::from_secs(700)) {
            h.block(Vec::new(), true).await;
        }
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        lock(&h.refused).clear();
        for _ in 0..30 {
            h.block(Vec::new(), true).await;
        }
        assert_eq!(
            h.api_legs(),
            [leg_in(&ghost, Role::Taker)],
            "{:?}",
            h.stats()
        );
        h.stop().await;
    }

    /// As above with blocks still coming while finality stands, as on Polygon: the taker row
    /// shown during receipts-only turns, past the row's rereads by the time finality resumes,
    /// is still read by its last look.
    #[tokio::test]
    async fn a_taker_row_shown_while_finality_stands_and_blocks_come_is_read_by_the_last_look() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        let ghost = Spec::fill(7_993, followed, None, 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(90)) {
            h.block(Vec::new(), true).await;
        }
        for _ in 0..10 {
            h.rig.model().finalized_lag += 1;
            h.block(Vec::new(), true).await;
        }
        let stalled = h.cursor_time();
        let (pages, reads) = (h.feeds.pages(), h.stats().reads);
        while h.now() < row.at.saturating_add(Duration::from_secs(150)) {
            h.rig.model().finalized_lag += 1;
            h.block(Vec::new(), true).await;
        }
        h.feeds.add(TradeFeed::Taker, row.clone());
        while h.now() < row.at.saturating_add(Duration::from_secs(330)) {
            h.rig.model().finalized_lag += 1;
            h.block(Vec::new(), true).await;
        }
        assert_eq!(h.cursor_time(), stalled, "finality stood");
        assert_eq!(
            (h.feeds.pages(), h.stats().reads),
            (pages, reads),
            "no walk while it stood: {:?}",
            h.stats()
        );
        h.rig.model().finalized_lag = 0;
        for _ in 0..3 {
            h.block(Vec::new(), true).await;
        }
        lock(&h.refused).clear();
        for _ in 0..30 {
            h.block(Vec::new(), true).await;
        }
        assert_eq!(
            h.api_legs(),
            [leg_in(&ghost, Role::Taker)],
            "{:?}",
            h.stats()
        );
        h.stop().await;
    }

    /// A clean first read shows only the full row, and the receipt fails. On the next walk the
    /// taker feed has the row but it does not parse, and the receipt answers that it is not on
    /// chain. That earlier absence is no evidence the rejected taker row is not its own: the row
    /// waits, and goes out in the role the next clean read of the taker feed shows.
    #[tokio::test]
    async fn an_earlier_absence_from_the_taker_feed_does_not_outweigh_a_rejected_taker_row() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        h.start().await;
        let ghost = Spec::fill(8_601, followed, None, 7, 1_000_000);
        lock(&h.refused).insert(tx_hash(ghost.tx));
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.until("its receipt is asked", 30, |h| h.receipts_asked() > 0)
            .await;
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        lock(&h.refused).clear();
        h.feeds.add(TradeFeed::Taker, row.clone());
        h.walk_rejecting(TradeFeed::Taker, row.tx).await;
        for _ in 0..30 {
            h.block(Vec::new(), true).await;
        }
        let stats = h.stats();
        assert_eq!(h.api_legs(), [leg_in(&ghost, Role::Taker)], "{stats:?}");
        assert_eq!(stats.role_unknown, 0, "{stats:?}");
        h.stop().await;
    }

    /// The Data API fails for five minutes while finality moves on; the walk that catches up reads
    /// back past a row published early in the outage, whose taker row does not parse, and the
    /// row is not on chain. what this run read then jumps minutes past the row, but a row is read
    /// again at least twice after it is first held: the next walk parses its taker row, and its
    /// leg goes out as the taker's before the durable mark passes it. Only those walks read back
    /// that far; the walks after read the usual 15 s and the publication lag.
    #[tokio::test]
    async fn a_row_first_held_by_a_catch_up_walk_is_read_again_however_far_the_read_jumped() {
        let followed = wallet(0x0f);
        let mut h = Harness::new(following(&[followed])).await;
        let paged = Arc::new(Paged {
            feeds: Arc::clone(&h.feeds),
            size: 5,
            served: Mutex::new(0),
        });
        h.pager = Some(Arc::clone(&paged) as Arc<dyn TradePages>);
        h.start().await;
        let mut spec = 0_u64;
        // Another wallet fills every block.
        let mut busy_block = async |h: &mut Harness| {
            let fill = Spec::fill(9_500 + spec, wallet(0x0c), None, 7, 1_000_000);
            spec += 1;
            let n = h.block(Vec::new(), true).await;
            h.feeds.add(TradeFeed::Full, row_of(&fill, n, 1_000_000));
            n
        };
        *lock(&h.feeds.failing) = Some(TradeFeed::Taker);
        let down = h.now();
        while h.now() < down.saturating_add(Duration::from_secs(30)) {
            busy_block(&mut h).await;
        }
        let ghost = Spec::fill(8_501, followed, None, 7, 1_000_000);
        let n = busy_block(&mut h).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.feeds.add(TradeFeed::Taker, row.clone());
        while h.now() < down.saturating_add(Duration::from_secs(300)) {
            busy_block(&mut h).await;
        }
        assert!(
            reconciled(&h, TradeFeed::Taker).is_none_or(|at| at < row.at),
            "{:?}",
            reconciled(&h, TradeFeed::Taker)
        );
        *lock(&h.feeds.failing) = None;
        let before = paged.served();
        h.walk_rejecting(TradeFeed::Taker, row.tx).await;
        let catch_up = paged.served() - before;
        let taker = [leg_in(&ghost, Role::Taker)];
        let mut per_block = Vec::new();
        for _ in 0..90 {
            let before = paged.served();
            busy_block(&mut h).await;
            per_block.push(paged.served() - before);
            let passed = [TradeFeed::Taker, TradeFeed::Full]
                .into_iter()
                .any(|feed| reconciled(&h, feed).is_some_and(|at| at >= row.at));
            assert!(
                !passed || h.api_legs() == taker,
                "the mark passed the row first: {:?} {:?}",
                h.api_legs(),
                h.stats()
            );
        }
        let stats = h.stats();
        assert_eq!(h.api_legs(), taker, "{stats:?}");
        assert_eq!(stats.role_unknown, 0, "{stats:?}");
        // Bound: besides the catch-up, at most two walks read back to the row, each no deeper
        // than the catch-up; every other walk reads at most 50 rows.
        let deep: Vec<usize> = per_block
            .iter()
            .copied()
            .filter(|rows| *rows > 50)
            .collect();
        assert!(
            deep.len() <= 2 && deep.iter().all(|rows| *rows <= catch_up + 10),
            "catch-up {catch_up}, then {per_block:?}"
        );
        h.stop().await;
    }
}

#[tokio::test]
async fn s1_alone_reads_no_trade_page_and_asks_no_receipt() {
    let mut h = Harness::new(trades()).await;
    h.start().await;
    // A taker row the chain never saw, of a wallet nobody follows.
    let ghost = Spec::fill(9_101, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    let row = row_of(&ghost, n, 1_000_000);
    h.feeds.taker(&row);
    h.cursor_past(row.at).await;
    h.turns(4).await;
    let stats = h.stats();
    assert_eq!(h.feeds.pages(), 0, "no taker walk for S1: {stats:?}");
    assert_eq!(
        (stats.reads, stats.receipts, stats.api_only),
        (0, 0, 0),
        "{stats:?}"
    );
    assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
    h.stop().await;
}

#[tokio::test]
async fn with_s1_and_a_followed_wallet_only_the_followed_wallets_rows_are_compared() {
    let followed = wallet(0x0f);
    let mut h = Harness::new(takers_and(&[followed])).await;
    h.start().await;
    let ghost = Spec::fill(9_201, wallet(0x0c), None, 7, 1_000_000);
    let mine = Spec::fill(9_202, followed, Some(wallet(0x0e)), 7, 1_000_000);
    let n = h.missed(vec![mine.clone()]).await;
    let ghost_row = row_of(&ghost, n, 1_000_000);
    h.feeds.taker(&ghost_row);
    let row = row_of(&mine, n, 1_000_000);
    h.feeds.add(TradeFeed::Full, row.clone());
    h.cursor_past(row.at).await;
    h.turns(3).await;
    assert_eq!(
        h.lane.alerts(&mine.leg()),
        1,
        "the followed wallet's fill is found"
    );
    assert!(
        h.api_legs().is_empty(),
        "no S1 leg from the API: {:?}",
        h.api_legs()
    );
    let stats = h.stats();
    assert_eq!(
        (stats.receipts, stats.found, stats.api_only),
        (1, 1, 0),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn a_role_mismatch_whose_leg_an_earlier_receipt_of_its_transaction_handed_on_still_alerts_once_with_the_wallets_read_the_other_way_round()
 {
    // Each wallet's own reads come in wallet order: here the other wallet's first.
    let (followed, other) = (wallet(0x1a), wallet(0x0f));
    let mut h = Harness::new(following(&[followed, other])).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    let fill = Spec::fill(9_601, followed, None, 7, 1_000_000);
    lock(&h.lane.suppressed).insert(fill.leg());
    let n = h.block(vec![fill.clone()], true).await;
    // Its receipt also has the other wallet's maker fill, which no subscription heard.
    let made = Spec::fill(9_601, other, Some(wallet(0x0e)), 8, 1_000_000);
    lock(&h.mined).get_mut(&n).unwrap().push(made.clone());
    h.until_final(&fill.leg()).await;
    let row = row_of(&fill, n, 1_000_000);
    h.cursor_past(row.at).await;
    // At a cursor that stands, the other wallet's row brings in the transaction's covered legs,
    // the taker leg among them, before failover's maker leg alerts.
    let stalled = h.stall().await;
    h.feeds.add(TradeFeed::Full, row_of(&made, n, 1_000_000));
    h.until("the other wallet's receipt is found", 10, |h| {
        h.stats().found == 1
    })
    .await;
    assert_eq!(h.lane.alerts(&made.leg()), 1);
    assert_eq!(h.lane.alerts(&fill.leg()), 0, "a cooldown stopped it");
    let maker = h.seed_provisional(&row, Role::Maker).await;
    assert_eq!(maker, leg_in(&fill, Role::Maker));
    h.feeds.add(TradeFeed::Full, row.clone());
    h.turns(3).await;
    assert_eq!(h.cursor_time(), Some(stalled), "finality still stands");
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(
        h.lane.alerts(&fill.leg()),
        1,
        "the replacement fires: {:?}",
        h.lane.took()
    );
    h.turns(3).await;
    assert_eq!(h.lane.alerts(&fill.leg()), 1);
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    h.stop().await;
}

mod per_wallet {
    use futures_util::future::BoxFuture;
    use polyzing_sources::data_api::client::{ApiError, TradesQuery};
    use polyzing_sources::data_api::types::{DataCursor, Page, Rows};

    use super::*;

    #[tokio::test]
    async fn each_followed_wallet_is_read_on_its_own_from_just_below_the_shared_mark() {
        let (a, b) = (wallet(0x0f), wallet(0x1d));
        let mut h = Harness::new(following(&[a, b])).await;
        h.start().await;
        let fill = Spec::fill(9_401, a, None, 7, 1_000_000);
        let n = h.block(vec![fill.clone()], true).await;
        let row = row_of(&fill, n, 1_000_000);
        h.feeds.taker(&row);
        // Another wallet's row in the feed, as the user shape serves a sibling's: never compared.
        let sibling = Spec::fill(9_402, wallet(0x0c), None, 7, 1_000_000);
        h.feeds.taker(&row_of(&sibling, n, 1_000_000));
        h.cursor_past(row.at).await;
        h.past_the_lag(row.at).await;
        h.turns(2).await;
        assert_eq!(h.stats().confirmed, 1, "{:?}", h.stats());
        assert_eq!(h.receipts_asked(), 0, "{:?}", h.stats());
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        let queries = h.feeds.queries();
        assert!(!queries.is_empty());
        for wallet in [a, b] {
            for feed in [TradeFeed::Full, TradeFeed::Taker] {
                assert!(
                    queries
                        .iter()
                        .any(|(of, user, _)| *of == feed && *user == Some(wallet)),
                    "{wallet:?} {feed:?}: {queries:?}"
                );
            }
        }
        assert!(
            queries
                .iter()
                .all(|(_, user, start)| user.is_some() && start.is_some()),
            "no global walk: {queries:?}"
        );
        // Both wallets' walks of a feed ask from a second below the one shared mark.
        for feed in [TradeFeed::Full, TradeFeed::Taker] {
            let last = |wallet: Wallet| {
                queries
                    .iter()
                    .rev()
                    .find(|(of, user, _)| *of == feed && *user == Some(wallet))
                    .map(|(_, _, start)| *start)
            };
            assert_eq!(last(a), last(b), "{feed:?}: {queries:?}");
            assert!(
                global_mark(&h, feed).is_some_and(|mark| mark >= row.at),
                "{:?}",
                h.lane.took()
            );
        }
        h.stop().await;
    }

    #[tokio::test]
    async fn up_to_40_wallets_each_is_read_on_its_own_and_at_41_the_global_feeds_are_walked() {
        let wallets: Vec<Wallet> = (0..41_u8).map(|i| wallet(0x40 + i)).collect();
        let forty = &wallets[..reconcile::PER_WALLET_MAX];
        let mut h = Harness::new(following(forty)).await;
        h.start().await;
        h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        h.turns(2).await;
        let read = h.feeds.queries();
        let users: BTreeSet<Option<Wallet>> = read.iter().map(|(_, user, _)| *user).collect();
        let want: BTreeSet<Option<Wallet>> = forty.iter().copied().map(Some).collect();
        assert_eq!(users, want, "40 wallets, each on its own");
        let seen = read.len();
        h.set_interest(following(&wallets));
        h.until("a read of both global feeds", 30, |h| {
            h.feeds.queries()[seen..].len() >= 2
        })
        .await;
        let after = h.feeds.queries()[seen..].to_vec();
        assert!(!after.is_empty());
        assert!(
            after
                .iter()
                .all(|(_, user, start)| user.is_none() && start.is_none()),
            "41 wallets: the global feeds: {after:?}"
        );
        assert!(
            [TradeFeed::Full, TradeFeed::Taker]
                .iter()
                .all(|feed| after.iter().any(|(of, ..)| of == feed))
        );
        // Back to 40: each on its own again.
        let seen = h.feeds.queries().len();
        h.set_interest(following(forty));
        h.until("a read of the wallets' own feeds", 30, |h| {
            h.feeds.queries().len() > seen
        })
        .await;
        let back = h.feeds.queries()[seen..].to_vec();
        assert!(!back.is_empty());
        assert!(back.iter().all(|(_, user, _)| user.is_some()), "{back:?}");
        h.stop().await;
    }

    #[tokio::test]
    async fn each_wallets_role_is_told_from_its_own_feeds_a_late_taker_row_included() {
        let (maker, taker) = (wallet(0x0f), wallet(0x1d));
        let mut h = Harness::new(following(&[maker, taker])).await;
        h.start().await;
        *lock(&h.refuse) = true;
        let made = Spec::fill(9_701, maker, Some(wallet(0x0e)), 7, 1_000_000);
        let took = Spec::fill(9_702, taker, None, 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        let (made_row, took_row) = (row_of(&made, n, 1_000_000), row_of(&took, n, 1_000_000));
        h.feeds.add(TradeFeed::Full, made_row.clone());
        h.feeds.add(TradeFeed::Full, took_row.clone());
        h.cursor_past(made_row.at).await;
        h.turns(2).await;
        assert!(h.api_legs().is_empty(), "receipts fail: {:?}", h.api_legs());
        // Only now does the taker's wallet feed show its taker row, while both receipts fail.
        h.feeds.add(TradeFeed::Taker, took_row);
        h.turns(2).await;
        *lock(&h.refuse) = false;
        h.turns(3).await;
        let legs = h.api_legs();
        assert_eq!(legs.len(), 2, "{legs:?} {:?}", h.stats());
        assert!(legs.contains(&leg_in(&made, Role::Maker)), "{legs:?}");
        assert!(legs.contains(&leg_in(&took, Role::Taker)), "{legs:?}");
        assert_eq!(h.lane.alerts(&leg_in(&took, Role::Maker)), 0);
        assert_eq!(h.lane.alerts(&leg_in(&made, Role::Taker)), 0);
        assert_eq!(h.stats().role_unknown, 0, "{:?}", h.stats());
        h.stop().await;
    }

    /// A busy global feed, every trade on Polymarket at 40 a second, and each followed wallet's own
    /// feed, which honours `start=` as the Data API does. Counts pages and rows served.
    struct Busy {
        clock: ManualClock,
        began: UtcMillis,
        wallets: Mutex<Vec<(TradeFeed, TradeRow)>>,
        global_pages: Mutex<u64>,
        wallet_pages: Mutex<u64>,
        served: Mutex<u64>,
    }

    const PER_SECOND: i64 = 40;

    impl Busy {
        fn add(&self, row: &TradeRow) {
            for feed in [TradeFeed::Taker, TradeFeed::Full] {
                lock(&self.wallets).push((feed, row.clone()));
            }
        }

        fn global(&self, query: &TradesQuery, cursor: Option<&DataCursor>) -> Page<TradeRow> {
            let began = self.began.as_millis();
            let newest = (self.clock.now().as_millis() - began) * PER_SECOND / 1_000;
            let from: i64 = cursor.map_or(newest, |cursor| cursor.as_str().parse().unwrap());
            let size = i64::from(query.limit.get());
            let spec = Spec::fill(1, wallet(0xaa), None, 7, 1_000_000);
            let mut rows = Rows::new();
            rows.parsed = (0..size)
                .map(|back| from - back)
                .filter(|index| *index >= 0)
                .map(|index| {
                    let mut row = row_of(&spec, FIRST_BLOCK, 1_000_000);
                    row.at = UtcMillis::from_millis(began + index * 1_000 / PER_SECOND);
                    row
                })
                .collect();
            let next =
                (from - size >= 0).then(|| DataCursor::new(&(from - size).to_string()).unwrap());
            Page { rows, next }
        }

        fn wallet(&self, query: &TradesQuery, user: Wallet) -> Page<TradeRow> {
            let start = query.start.map(|start| start.as_millis() / 1_000 * 1_000);
            let mut served: Vec<TradeRow> = lock(&self.wallets)
                .iter()
                .filter(|(feed, row)| {
                    *feed == query.feed
                        && row.wallet == user
                        && start.is_none_or(|start| row.at.as_millis() >= start)
                })
                .map(|(_, row)| row.clone())
                .collect();
            served.sort_by_key(|row| std::cmp::Reverse(row.at));
            served.truncate(usize::from(query.limit.get()));
            let mut rows = Rows::new();
            rows.parsed = served;
            Page { rows, next: None }
        }
    }

    impl TradePages for Busy {
        fn trades<'a>(
            &'a self,
            query: &'a TradesQuery,
            cursor: Option<&'a DataCursor>,
        ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
            Box::pin(async move {
                let page = match query.user {
                    None => {
                        *lock(&self.global_pages) += 1;
                        self.global(query, cursor)
                    }
                    Some(user) => {
                        *lock(&self.wallet_pages) += 1;
                        self.wallet(query, user)
                    }
                };
                *lock(&self.served) += u64::try_from(page.rows.parsed.len()).unwrap();
                Ok(page)
            })
        }
    }

    /// The bandwidth bound of U56: three followed wallets trading a few times a minute beside a
    /// global feed of 40 trades a second. Read per wallet, an hour costs about two pages a wallet
    /// per 15 s turn and a few rows each, where the global walk read several pages of 1,000 rows
    /// every turn.
    #[tokio::test]
    async fn an_hour_of_three_quiet_wallets_beside_a_busy_feed_reads_few_pages_and_rows() {
        let wallets = [wallet(0x0f), wallet(0x1d), wallet(0x1e)];
        let mut h = Harness::new(following(&wallets)).await;
        let busy = Arc::new(Busy {
            clock: h.rig.clock.clone(),
            began: h.now().saturating_sub(Duration::from_secs(3 * 3_600)),
            wallets: Mutex::new(Vec::new()),
            global_pages: Mutex::new(0),
            wallet_pages: Mutex::new(0),
            served: Mutex::new(0),
        });
        h.pager = Some(Arc::clone(&busy) as Arc<dyn TradePages>);
        h.start().await;
        h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        let (pages, served) = (*lock(&busy.wallet_pages), *lock(&busy.served));
        let hour = h.now().saturating_add(Duration::from_secs(3_600));
        let mut next = h.now();
        let mut fills = 0_u64;
        while h.now() < hour {
            if h.now() >= next {
                let owner = wallets[usize::try_from(fills % 3).unwrap()];
                let spec = Spec::fill(20_000 + fills, owner, None, 7, 1_000_000);
                let n = h.block(vec![spec.clone()], true).await;
                busy.add(&row_of(&spec, n, 1_000_000));
                fills += 1;
                // Each wallet trades every 30 s: twice a minute.
                next = next.saturating_add(Duration::from_secs(10));
            } else {
                h.block(Vec::new(), true).await;
            }
        }
        let pages = *lock(&busy.wallet_pages) - pages;
        let served = *lock(&busy.served) - served;
        let stats = h.stats();
        assert_eq!(
            *lock(&busy.global_pages),
            0,
            "the busy feed is never walked"
        );
        // 240 turns of 3 wallets times 2 feeds is 1,440 pages.
        assert!(
            (1_000..=1_500).contains(&pages),
            "{pages} pages an hour: {stats:?}"
        );
        // A few rows a read: the global feeds served about 3,000 rows a feed a turn, some
        // 1.4 million an hour.
        assert!(served <= 6_000, "{served} rows an hour");
        assert!(stats.confirmed + 10 >= fills, "{fills} fills: {stats:?}");
        assert_eq!(stats.receipts, 0, "{stats:?}");
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        h.stop().await;
    }

    /// Blocks come until the clock is `seconds` past `at`.
    async fn past(h: &mut Harness, at: UtcMillis, seconds: u64) {
        let until = at.saturating_add(Duration::from_secs(seconds));
        h.until("the clock passes", 200, |h| h.now() > until).await;
    }

    /// Forty wallets each read on their own, one whose reads fail while the API publishes its
    /// taker fill that no chain filter heard: three minutes on, the shared marks are still below
    /// it, held by the failing wallet as a failing global read holds them.
    async fn a_wallet_lagging_with_a_missed_fill(wallets: &[Wallet]) -> (Harness, Spec) {
        let forty = &wallets[..reconcile::PER_WALLET_MAX];
        let lagging = forty[0];
        let mut h = Harness::new(following(forty)).await;
        h.start().await;
        h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        h.turns(2).await;
        *lock(&h.feeds.failing_user) = Some(lagging);
        let ghost = Spec::fill(9_801, lagging, None, 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.taker(&row);
        h.cursor_past(row.at).await;
        past(&mut h, row.at, 180).await;
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        for feed in [TradeFeed::Full, TradeFeed::Taker] {
            assert!(global_mark(&h, feed).is_none_or(|mark| mark < row.at));
        }
        *lock(&h.feeds.failing_user) = None;
        (h, ghost)
    }

    #[tokio::test]
    async fn at_41_wallets_the_global_walk_starts_at_the_shared_mark() {
        let wallets: Vec<Wallet> = (0..41_u8).map(|i| wallet(0x40 + i)).collect();
        let (mut h, ghost) = a_wallet_lagging_with_a_missed_fill(&wallets).await;
        h.set_interest(following(&wallets));
        h.until("the missed fill goes out", 30, |h| !h.api_legs().is_empty())
            .await;
        assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
        h.stop().await;
    }

    #[tokio::test]
    async fn at_41_wallets_after_a_restart_the_global_walk_starts_at_the_stored_shared_mark() {
        let wallets: Vec<Wallet> = (0..41_u8).map(|i| wallet(0x40 + i)).collect();
        let (mut h, ghost) = a_wallet_lagging_with_a_missed_fill(&wallets).await;
        h.stop_reconciler().await;
        h.set_interest(following(&wallets));
        h.start_reconciler();
        h.until("the missed fill goes out", 30, |h| !h.api_legs().is_empty())
            .await;
        assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
        h.stop().await;
    }

    /// 41 wallets through the global feeds, whose taker walk fails while the API publishes a
    /// taker fill of the first that no chain filter heard: three minutes on, the global marks are
    /// still below it.
    async fn a_global_walk_lagging_with_a_missed_fill() -> (Harness, Vec<Wallet>, Spec) {
        let lagging = wallet(0x0f);
        let wallets = global(&[lagging]);
        let mut h = Harness::new(following(&wallets)).await;
        h.start().await;
        h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        h.turns(2).await;
        *lock(&h.feeds.failing) = Some(TradeFeed::Taker);
        let ghost = Spec::fill(9_811, lagging, None, 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.taker(&row);
        h.cursor_past(row.at).await;
        past(&mut h, row.at, 180).await;
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        *lock(&h.feeds.failing) = None;
        (h, wallets, ghost)
    }

    #[tokio::test]
    async fn back_at_40_wallets_each_wallet_starts_at_the_global_mark() {
        let (mut h, wallets, ghost) = a_global_walk_lagging_with_a_missed_fill().await;
        h.set_interest(following(&wallets[..reconcile::PER_WALLET_MAX]));
        h.until("the missed fill goes out", 30, |h| !h.api_legs().is_empty())
            .await;
        assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
        h.stop().await;
    }

    /// The last global mark the lane took of `feed`.
    fn global_mark(h: &Harness, feed: TradeFeed) -> Option<UtcMillis> {
        h.lane
            .took()
            .into_iter()
            .filter_map(|took| match took {
                Took::Cursor(SourceCursor::ReconciledThrough { feed: of, through })
                    if of == feed =>
                {
                    Some(through)
                }
                _ => None,
            })
            .max()
    }

    /// Also an upgrade: only global marks are stored.
    #[tokio::test]
    async fn back_at_40_wallets_after_a_restart_each_wallet_starts_at_the_stored_global_mark() {
        let (mut h, wallets, ghost) = a_global_walk_lagging_with_a_missed_fill().await;
        h.stop_reconciler().await;
        let forty = &wallets[..reconcile::PER_WALLET_MAX];
        h.set_interest(following(forty));
        let marks = [TradeFeed::Full, TradeFeed::Taker].map(|feed| global_mark(&h, feed));
        let before = h.feeds.queries().len();
        h.start_reconciler();
        h.until("each wallet's first reads", 30, |h| {
            h.feeds.queries().len() >= before + 2 * forty.len()
        })
        .await;
        let first = h.feeds.queries()[before..].to_vec();
        for wallet in forty {
            for feed in [TradeFeed::Full, TradeFeed::Taker] {
                let (_, _, start) = first
                    .iter()
                    .find(|(of, user, _)| *of == feed && *user == Some(*wallet))
                    .unwrap();
                let mark = marks[usize::from(feed == TradeFeed::Taker)].unwrap();
                assert_eq!(
                    *start,
                    Some(mark.saturating_sub(SECOND)),
                    "{wallet:?} {feed:?}"
                );
            }
        }
        h.until("the missed fill goes out", 30, |h| !h.api_legs().is_empty())
            .await;
        assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
        h.stop().await;
    }

    /// A followed wallet's fill whose receipt fails, so it is held, the wallet then unfollowed
    /// to `rest`, and the API no longer serving the row. Returns the row's time and the receipts
    /// asked so far.
    async fn unfollowed_while_held(rest: &[Wallet]) -> (Harness, Wallet, UtcMillis, u64) {
        let gone = wallet(0x0f);
        let mut all = vec![gone];
        all.extend_from_slice(rest);
        let mut h = Harness::new(following(&all)).await;
        h.start().await;
        *lock(&h.refuse) = true;
        let ghost = Spec::fill(9_901, gone, None, 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        let row = row_of(&ghost, n, 1_000_000);
        h.feeds.taker(&row);
        h.cursor_past(row.at).await;
        blocks(&mut h, 15).await;
        assert!(h.stats().receipts >= 1, "{:?}", h.stats());
        assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
        h.set_interest(following(rest));
        settle(&mut h, rest).await;
        let receipts = h.stats().receipts;
        h.feeds.remove(row.tx);
        *lock(&h.refuse) = false;
        settle(&mut h, rest).await;
        assert_eq!(
            h.stats().receipts,
            receipts,
            "not followed: {:?}",
            h.stats()
        );
        (h, gone, row.at, receipts)
    }

    /// `n` blocks, two seconds each: about a turn every eight.
    async fn blocks(h: &mut Harness, n: u32) {
        for _ in 0..n {
            h.block(Vec::new(), true).await;
        }
    }

    /// About two turns: blocks while a wallet is followed, else a turn, since the chain task reads
    /// no head then.
    async fn settle(h: &mut Harness, followed: &[Wallet]) {
        if followed.is_empty() {
            h.turn().await;
        } else {
            blocks(h, 15).await;
        }
    }

    /// Whether the marks of both feeds passed `at`.
    fn passed(h: &Harness, at: UtcMillis) -> bool {
        [TradeFeed::Full, TradeFeed::Taker]
            .into_iter()
            .all(|feed| global_mark(h, feed).is_some_and(|mark| mark >= at))
    }

    #[tokio::test]
    async fn an_unfollowed_wallets_held_rows_go_and_come_back_with_nothing_when_it_is_followed_again()
     {
        let stays = wallet(0x1d);
        let (mut h, gone, at, receipts) = unfollowed_while_held(&[stays]).await;
        assert!(passed(&h, at), "no longer held: {:?}", h.lane.took());
        h.set_interest(following(&[gone, stays]));
        h.turns(4).await;
        assert!(
            h.api_legs().is_empty(),
            "nothing replayed: {:?}",
            h.api_legs()
        );
        assert_eq!(h.stats().receipts, receipts, "{:?}", h.stats());
        h.stop().await;
    }

    #[tokio::test]
    async fn the_held_rows_go_when_no_wallet_is_followed_any_more() {
        let (mut h, gone, at, receipts) = unfollowed_while_held(&[]).await;
        let next = wallet(0x1e);
        h.set_interest(following(&[next]));
        h.until("nothing holds the marks", 60, |h| passed(h, at))
            .await;
        h.set_interest(following(&[gone, next]));
        h.turns(4).await;
        assert!(
            h.api_legs().is_empty(),
            "nothing replayed: {:?}",
            h.api_legs()
        );
        assert_eq!(h.stats().receipts, receipts, "{:?}", h.stats());
        h.stop().await;
    }

    /// With no wallet left there is no judging that drops an unfollowed wallet's held rows: only
    /// the turn's pruning does, so the same wallet followed straight back finds nothing held.
    #[tokio::test]
    async fn a_wallet_followed_again_straight_after_none_was_followed_brings_back_nothing_it_held()
    {
        let (mut h, gone, _, receipts) = unfollowed_while_held(&[]).await;
        h.set_interest(following(&[gone]));
        blocks(&mut h, 30).await;
        assert!(
            h.api_legs().is_empty(),
            "nothing replayed: {:?}",
            h.api_legs()
        );
        assert_eq!(h.stats().receipts, receipts, "{:?}", h.stats());
        h.stop().await;
    }

    /// 41 wallets through the global feeds and a followed wallet's fill no subscription heard,
    /// whose row the API publishes at most 49 s after its block, after the last global read; then
    /// one wallet is unfollowed. With `stall`, the cursor stands below the row from its block on,
    /// and the switch comes 90 s after it.
    async fn a_late_row_across_the_switch_to_each_wallet(stall: bool) {
        let followed = wallet(0x0f);
        let wallets = global(&[followed]);
        let mut h = Harness::new(following(&wallets)).await;
        h.start().await;
        h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
            .await;
        h.turns(2).await;
        let fill = Spec::fill(9_821, followed, None, 7, 1_000_000);
        let n = h.missed(vec![fill.clone()]).await;
        let row = row_of(&fill, n, 1_000_000);
        // The cursor stands below the row: no global walk can judge it before the switch.
        if stall {
            h.rig.model().fail_sweeps = true;
        }
        past(&mut h, row.at, 46).await;
        let late = h.now().saturating_duration_since(row.at);
        assert!(late <= Duration::from_secs(49), "{late:?}");
        h.feeds.taker(&row);
        if stall {
            past(&mut h, row.at, 90).await;
            let stalled = h.cursor_time().unwrap();
            assert!(stalled < row.at, "{stalled:?}");
            h.set_interest(following(&wallets[..reconcile::PER_WALLET_MAX]));
            h.turns(2).await;
            assert_eq!(h.cursor_time(), Some(stalled), "the cursor stands");
            h.rig.model().fail_sweeps = false;
        } else {
            h.set_interest(following(&wallets[..reconcile::PER_WALLET_MAX]));
        }
        h.until("its receipt is found", 60, |h| h.stats().found == 1)
            .await;
        h.turns(2).await;
        assert_eq!(h.stats().found, 1, "{:?}", h.stats());
        assert_eq!(h.lane.alerts(&fill.leg()), 1, "{:?}", h.lane.took());
        h.stop().await;
    }

    #[tokio::test]
    async fn a_row_published_late_before_the_switch_to_each_wallet_is_still_read() {
        a_late_row_across_the_switch_to_each_wallet(false).await;
    }

    #[tokio::test]
    async fn a_row_published_late_before_the_switch_to_each_wallet_is_read_after_the_cursor_stood()
    {
        a_late_row_across_the_switch_to_each_wallet(true).await;
    }

    /// A followed with S1 on until marks exist, then unfollowed for 20 minutes, its API-only maker
    /// trade from the middle of that time still served, then followed again with a new trade.
    /// With `restart`, the reconciler restarts before A is followed again.
    async fn a_trade_while_no_wallet_was_followed(restart: bool) {
        let a = wallet(0x0f);
        let mut h = Harness::new(takers_and(&[a])).await;
        h.start().await;
        h.until("both marks", 60, |h| {
            global_mark(h, TradeFeed::Full).is_some() && global_mark(h, TradeFeed::Taker).is_some()
        })
        .await;
        h.set_interest(takers_and(&[]));
        blocks(&mut h, 300).await;
        let gap = Spec::fill(9_951, a, Some(wallet(0x0e)), 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        h.feeds.add(TradeFeed::Full, row_of(&gap, n, 1_000_000));
        blocks(&mut h, 300).await;
        if restart {
            h.stop_reconciler().await;
            h.start_reconciler();
            blocks(&mut h, 15).await;
        }
        h.set_interest(takers_and(&[a]));
        blocks(&mut h, 15).await;
        let later = Spec::fill(9_952, a, Some(wallet(0x0e)), 7, 1_000_000);
        let m = h.block(Vec::new(), true).await;
        let row = row_of(&later, m, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.cursor_past(row.at).await;
        h.until("the later trade alerts", 60, |h| {
            h.lane.alerts(&later.leg()) > 0
        })
        .await;
        blocks(&mut h, 30).await;
        assert_eq!(
            h.lane.alerts(&gap.leg()),
            0,
            "not followed then: {:?}",
            h.stats()
        );
        assert_eq!(h.lane.alerts(&later.leg()), 1, "{:?}", h.stats());
        h.stop().await;
    }

    /// The marks first stored by this run, from a fresh start, then left behind while no wallet
    /// was followed; the reconciler restarts with A already followed again, so no turn without a
    /// followed wallet runs before its first read.
    #[tokio::test]
    async fn a_trade_while_no_wallet_was_followed_does_not_alert_when_a_restart_follows_it_at_once()
    {
        let a = wallet(0x0f);
        let mut h = Harness::new(takers_and(&[a])).await;
        h.start().await;
        h.until("both marks", 60, |h| {
            global_mark(h, TradeFeed::Full).is_some() && global_mark(h, TradeFeed::Taker).is_some()
        })
        .await;
        h.set_interest(takers_and(&[]));
        blocks(&mut h, 300).await;
        let gap = Spec::fill(9_953, a, Some(wallet(0x0e)), 7, 1_000_000);
        let n = h.block(Vec::new(), true).await;
        h.feeds.add(TradeFeed::Full, row_of(&gap, n, 1_000_000));
        blocks(&mut h, 300).await;
        h.stop_reconciler().await;
        h.set_interest(takers_and(&[a]));
        h.start_reconciler();
        let later = Spec::fill(9_954, a, Some(wallet(0x0e)), 7, 1_000_000);
        let m = h.block(Vec::new(), true).await;
        let row = row_of(&later, m, 1_000_000);
        h.feeds.add(TradeFeed::Full, row.clone());
        h.cursor_past(row.at).await;
        h.until("the later trade alerts", 60, |h| {
            h.lane.alerts(&later.leg()) > 0
        })
        .await;
        blocks(&mut h, 30).await;
        assert_eq!(
            h.lane.alerts(&gap.leg()),
            0,
            "not followed then: {:?}",
            h.stats()
        );
        assert_eq!(h.lane.alerts(&later.leg()), 1, "{:?}", h.stats());
        h.stop().await;
    }

    #[tokio::test]
    async fn a_trade_while_no_wallet_was_followed_does_not_alert_once_its_wallet_is_followed_again()
    {
        a_trade_while_no_wallet_was_followed(false).await;
    }

    #[tokio::test]
    async fn a_trade_while_no_wallet_was_followed_does_not_alert_after_a_restart_either() {
        a_trade_while_no_wallet_was_followed(true).await;
    }

    /// What a rejected taker row in one wallet's own read hides, on either way of reading.
    mod blind_spans {
        use polyzing_sources::data_api::types::{RejectedRow, RowError};

        use super::*;

        /// The feeds as the Data API serves wallets of unrelated accounts: a `user=` read holds
        /// that wallet's rows only. While `rejecting` is set, that feed serves the rows of that
        /// transaction as rows that do not parse, to every read that holds them.
        struct OwnRows {
            feeds: Arc<Feeds>,
            rejecting: Mutex<Option<(TradeFeed, TxHash)>>,
        }

        impl TradePages for OwnRows {
            fn trades<'a>(
                &'a self,
                query: &'a TradesQuery,
                cursor: Option<&'a DataCursor>,
            ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
                Box::pin(async move {
                    let page = self.feeds.trades(query, cursor).await?;
                    let rejecting = *lock(&self.rejecting);
                    let own = page
                        .rows
                        .parsed
                        .into_iter()
                        .filter(|row| query.user.is_none_or(|user| row.wallet == user));
                    let mut rows = Rows::new();
                    for (index, row) in own.enumerate() {
                        if rejecting == Some((query.feed, row.tx)) {
                            rows.rejected.push(RejectedRow {
                                index,
                                error: RowError::Shape("not a row".to_owned()),
                            });
                        } else {
                            rows.parsed.push(row);
                        }
                    }
                    Ok(Page {
                        rows,
                        next: page.next,
                    })
                })
            }
        }

        /// `followed` read through [`OwnRows`]: `rejected`'s taker fill, which the chain
        /// heard, is served as a row that does not parse on every read of the taker feed, and
        /// `maker`'s maker fill, which the chain never mined, is in the full feed at the same
        /// time. Blocks come until five minutes past them, past every reread of the maker's row.
        /// Returns the maker's fill.
        async fn a_maker_fill_beside_a_rejected_taker_row(
            followed: &[Wallet],
            rejected: Wallet,
            maker: Wallet,
        ) -> (Harness, Spec) {
            let mut h = Harness::new(following(followed)).await;
            let own = Arc::new(OwnRows {
                feeds: Arc::clone(&h.feeds),
                rejecting: Mutex::new(None),
            });
            h.pager = Some(Arc::clone(&own) as Arc<dyn TradePages>);
            h.start().await;
            h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
                .await;
            let took = Spec::fill(9_961, rejected, None, 7, 1_000_000);
            let made = Spec::fill(9_962, maker, Some(wallet(0x0e)), 7, 1_000_000);
            let n = h.block(vec![took.clone()], true).await;
            let took_row = row_of(&took, n, 1_000_000);
            *lock(&own.rejecting) = Some((TradeFeed::Taker, took_row.tx));
            h.feeds.taker(&took_row);
            h.feeds.add(TradeFeed::Full, row_of(&made, n, 1_000_000));
            past(&mut h, block_time(n), 300).await;
            (h, made)
        }

        /// Two unrelated wallets, each read on its own. The row that does not parse is in B's
        /// `user=` response, so it is B's or a sibling's, never A's: A's taker read is not blind
        /// at A's fill, which goes out once, as the maker's.
        #[tokio::test]
        async fn another_wallets_rejected_taker_row_does_not_hide_a_makers_api_only_fill() {
            let (a, b) = (wallet(0x0f), wallet(0x1d));
            let (mut h, made) = a_maker_fill_beside_a_rejected_taker_row(&[a, b], b, a).await;
            let stats = h.stats();
            assert_eq!(h.api_legs(), [leg_in(&made, Role::Maker)], "{stats:?}");
            assert_eq!(h.lane.alerts(&leg_in(&made, Role::Maker)), 1, "{stats:?}");
            assert_eq!(stats.role_unknown, 0, "{stats:?}");
            h.stop().await;
        }

        /// The control: B's own maker fill beside the row that does not parse in B's read, which
        /// may be the fill's own taker row. B's taker read stays blind there: the fill is settled
        /// with its role unknown, and no leg goes.
        #[tokio::test]
        async fn a_wallets_own_rejected_taker_row_still_hides_its_api_only_fill() {
            let (a, b) = (wallet(0x0f), wallet(0x1d));
            let (mut h, made) = a_maker_fill_beside_a_rejected_taker_row(&[a, b], b, b).await;
            let stats = h.stats();
            assert!(h.api_legs().is_empty(), "{:?} {stats:?}", h.api_legs());
            assert_eq!(h.lane.alerts(&leg_in(&made, Role::Maker)), 0, "{stats:?}");
            assert_eq!(stats.role_unknown, 1, "{stats:?}");
            h.stop().await;
        }

        /// On the global walk a row that does not parse names no wallet: it may be A's own taker
        /// row, so A's fill at its time is not taken for a maker's.
        #[tokio::test]
        async fn on_the_global_walk_a_rejected_taker_row_still_hides_any_wallets_api_only_fill() {
            let (a, b) = (wallet(0x0f), wallet(0x1d));
            let (mut h, made) =
                a_maker_fill_beside_a_rejected_taker_row(&global(&[a, b]), b, a).await;
            let stats = h.stats();
            assert!(h.api_legs().is_empty(), "{:?} {stats:?}", h.api_legs());
            assert_eq!(h.lane.alerts(&leg_in(&made, Role::Maker)), 0, "{stats:?}");
            assert_eq!(stats.role_unknown, 1, "{stats:?}");
            h.stop().await;
        }
    }

    /// A fresh install whose every read fails from its first turn: no read moves a mark, so only
    /// the floor each feed's first walk starts at, stored before it, tells a restart where to
    /// resume.
    mod initial_floor {
        use super::*;

        /// What fails every read of the first run.
        #[derive(Clone, Copy, Debug)]
        enum Fault {
            /// The wallet's own `user=` reads, on the per-wallet walk.
            OwnReads(Wallet),
            /// Every page of the global feed.
            Feed(TradeFeed),
        }

        impl Fault {
            fn set(self, feeds: &Feeds, on: bool) {
                match self {
                    Self::OwnReads(wallet) => *lock(&feeds.failing_user) = on.then_some(wallet),
                    Self::Feed(feed) => *lock(&feeds.failing) = on.then_some(feed),
                }
            }
        }

        /// A fresh install following `before`, `fault` failing every read from the first turn
        /// on. Returns when its reconciler started.
        async fn a_fresh_install_whose_reads_fail(
            before: &[Wallet],
            fault: Fault,
        ) -> (Harness, UtcMillis) {
            let mut h = Harness::new(following(before)).await;
            fault.set(&h.feeds, true);
            h.start().await;
            let started = h.now();
            (h, started)
        }

        /// Whether the reconciler read, and every read failed.
        fn every_read_failed(h: &Harness) -> bool {
            let stats = h.stats();
            stats.reads > 0 && stats.reads == stats.failed_reads
        }

        /// Every `reconciled_through` of `feed` the lane took, in order.
        fn marks(h: &Harness, feed: TradeFeed) -> Vec<UtcMillis> {
            h.lane
                .took()
                .into_iter()
                .filter_map(|took| match took {
                    Took::Cursor(SourceCursor::ReconciledThrough { feed: of, through })
                        if of == feed =>
                    {
                        Some(through)
                    }
                    _ => None,
                })
                .collect()
        }

        /// [`a_fresh_install_whose_reads_fail`] while the API publishes a taker fill of `a` that
        /// no chain filter heard. Three minutes on, the reconciler restarts with the feeds
        /// healthy, following `after`. Returns the fill, when the first run started, and how
        /// many pages were asked before the restart.
        async fn a_fill_published_while_the_first_reads_fail(
            a: Wallet,
            before: &[Wallet],
            fault: Fault,
            after: &[Wallet],
        ) -> (Harness, Spec, UtcMillis, usize) {
            let (mut h, started) = a_fresh_install_whose_reads_fail(before, fault).await;
            h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
                .await;
            let ghost = Spec::fill(9_971, a, None, 7, 1_000_000);
            let n = h.block(Vec::new(), true).await;
            let row = row_of(&ghost, n, 1_000_000);
            h.feeds.taker(&row);
            h.cursor_past(row.at).await;
            past(&mut h, row.at, 180).await;
            assert!(every_read_failed(&h), "{:?}", h.stats());
            assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
            h.stop_reconciler().await;
            fault.set(&h.feeds, false);
            h.set_interest(following(after));
            let asked = h.feeds.queries().len();
            h.start_reconciler();
            (h, ghost, started, asked)
        }

        /// The fill goes out as an API leg, and alerts once.
        async fn goes_out_once(h: &mut Harness, ghost: &Spec) {
            h.until("the missed fill goes out", 30, |h| !h.api_legs().is_empty())
                .await;
            blocks(h, 30).await;
            assert_eq!(h.api_legs(), [ghost.leg()], "{:?}", h.stats());
            assert_eq!(h.lane.alerts(&ghost.leg()), 1, "{:?}", h.stats());
        }

        #[tokio::test]
        async fn on_the_global_walk_a_fill_published_while_the_first_reads_fail_goes_out_after_a_restart()
         {
            let a = wallet(0x0f);
            let wallets = global(&[a]);
            let fault = Fault::Feed(TradeFeed::Taker);
            let (mut h, ghost, _, _) =
                a_fill_published_while_the_first_reads_fail(a, &wallets, fault, &wallets).await;
            goes_out_once(&mut h, &ghost).await;
            h.stop().await;
        }

        #[tokio::test]
        async fn a_fill_published_while_a_wallets_first_reads_fail_goes_out_after_a_restart_at_41_wallets()
         {
            let (a, b) = (wallet(0x0f), wallet(0x1d));
            let (mut h, ghost, _, _) = a_fill_published_while_the_first_reads_fail(
                a,
                &[a, b],
                Fault::OwnReads(a),
                &global(&[a, b]),
            )
            .await;
            goes_out_once(&mut h, &ghost).await;
            h.stop().await;
        }

        /// Still read per wallet after the restart: each wallet's first reads start a second below
        /// the floor the first run stored.
        #[tokio::test]
        async fn a_fill_published_while_a_wallets_first_reads_fail_goes_out_after_a_restart() {
            let (a, b) = (wallet(0x0f), wallet(0x1d));
            let (mut h, ghost, started, asked) = a_fill_published_while_the_first_reads_fail(
                a,
                &[a, b],
                Fault::OwnReads(a),
                &[a, b],
            )
            .await;
            h.until("each wallet's first reads", 30, |h| {
                h.feeds.queries().len() >= asked + 4
            })
            .await;
            let first = h.feeds.queries()[asked..asked + 4].to_vec();
            let floor = started.saturating_sub(reconcile::PUBLICATION_LAG);
            for wallet in [a, b] {
                for feed in [TradeFeed::Full, TradeFeed::Taker] {
                    assert!(
                        first.contains(&(feed, Some(wallet), Some(floor.saturating_sub(SECOND)))),
                        "{wallet:?} {feed:?} from {floor:?}: {first:?}"
                    );
                }
            }
            goes_out_once(&mut h, &ghost).await;
            h.stop().await;
        }

        /// The floor stored before the first walk claims no coverage past the reconciler's start
        /// less the publication lag: while every read fails, each feed takes that mark once and
        /// no other.
        async fn the_stored_floor_is_the_start_less_the_publication_lag(
            before: &[Wallet],
            fault: Fault,
        ) {
            let (mut h, started) = a_fresh_install_whose_reads_fail(before, fault).await;
            past(&mut h, started, 180).await;
            assert!(every_read_failed(&h), "{:?}", h.stats());
            let floor = started.saturating_sub(reconcile::PUBLICATION_LAG);
            for feed in [TradeFeed::Taker, TradeFeed::Full] {
                assert_eq!(marks(&h, feed), [floor], "{feed:?}: {:?}", h.lane.took());
            }
            h.stop().await;
        }

        #[tokio::test]
        async fn the_floor_a_wallets_failing_first_reads_leave_claims_nothing_past_the_start_less_the_lag()
         {
            let (a, b) = (wallet(0x0f), wallet(0x1d));
            the_stored_floor_is_the_start_less_the_publication_lag(&[a, b], Fault::OwnReads(a))
                .await;
        }

        #[tokio::test]
        async fn on_the_global_walk_the_floor_failing_first_reads_leave_claims_nothing_past_the_start_less_the_lag()
         {
            let wallets = global(&[wallet(0x0f)]);
            the_stored_floor_is_the_start_less_the_publication_lag(
                &wallets,
                Fault::Feed(TradeFeed::Full),
            )
            .await;
        }

        /// A fresh install that follows no wallet at first, S1 on, while the API publishes a maker
        /// fill of A that no chain filter heard; then A is followed, its reads failing from that
        /// turn on, while A takes a fill no filter heard either; three minutes on, a restart with
        /// the feeds healthy. The floor stored before the first walk is where the turns without a
        /// wallet left the marks: the fill from before A was followed never alerts, and the one
        /// after goes out once.
        #[tokio::test]
        async fn a_floor_stored_after_turns_without_a_wallet_keeps_their_marks_across_a_restart() {
            let a = wallet(0x0f);
            let mut h = Harness::new(takers_and(&[])).await;
            *lock(&h.feeds.failing_user) = Some(a);
            h.start().await;
            let gap = Spec::fill(9_972, a, Some(wallet(0x0e)), 7, 1_000_000);
            let n = h.block(Vec::new(), true).await;
            let gap_row = row_of(&gap, n, 1_000_000);
            h.feeds.add(TradeFeed::Full, gap_row.clone());
            blocks(&mut h, 120).await;
            for feed in [TradeFeed::Taker, TradeFeed::Full] {
                assert!(marks(&h, feed).is_empty(), "{feed:?}: {:?}", h.lane.took());
            }
            h.set_interest(takers_and(&[a]));
            let ghost = Spec::fill(9_973, a, None, 7, 1_000_000);
            let m = h.block(Vec::new(), true).await;
            let row = row_of(&ghost, m, 1_000_000);
            h.feeds.taker(&row);
            h.cursor_past(row.at).await;
            past(&mut h, row.at, 180).await;
            assert!(every_read_failed(&h), "{:?}", h.stats());
            assert!(h.api_legs().is_empty(), "{:?}", h.api_legs());
            for feed in [TradeFeed::Taker, TradeFeed::Full] {
                let stored = marks(&h, feed);
                assert!(
                    matches!(stored[..], [floor] if gap_row.at < floor && floor < row.at),
                    "{feed:?} between {:?} and {:?}: {stored:?}",
                    gap_row.at,
                    row.at
                );
            }
            h.stop_reconciler().await;
            *lock(&h.feeds.failing_user) = None;
            h.start_reconciler();
            goes_out_once(&mut h, &ghost).await;
            assert_eq!(
                h.lane.alerts(&gap.leg()),
                0,
                "not followed then: {:?}",
                h.stats()
            );
            h.stop().await;
        }

        /// Only `survived`'s mark survived a crash: the two marks are separate jobs on the facts
        /// lane, which may commit in separate batches. A fill of A that no chain filter heard sits
        /// after that mark and more than the publication lag before the reconciler starts, and
        /// telling it needs the feed that lost its mark: with the taker mark alone, a maker fill
        /// in the full feed alone; with the full mark alone, a taker fill, whose role only the
        /// taker feed tells. It goes out once, in its role.
        async fn a_fill_after_the_only_surviving_mark(wallets: &[Wallet], survived: TradeFeed) {
            let a = wallets[0];
            let mut h = Harness::new(following(wallets)).await;
            h.start_chain().await;
            h.until("the chain task subscribes", 20, |h| {
                h.rig.hot.subscriptions().iter().any(is_logs)
            })
            .await;
            h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
                .await;
            let through = h.now().saturating_sub(reconcile::PUBLICATION_LAG);
            h.lane
                .send(FactsItem::Cursor(SourceCursor::ReconciledThrough {
                    feed: survived,
                    through,
                }))
                .await
                .unwrap();
            let (fill, role, other) = match survived {
                TradeFeed::Taker => (
                    Spec::fill(9_974, a, Some(wallet(0x0e)), 7, 1_000_000),
                    Role::Maker,
                    Role::Taker,
                ),
                TradeFeed::Full => (
                    Spec::fill(9_975, a, None, 7, 1_000_000),
                    Role::Taker,
                    Role::Maker,
                ),
            };
            let n = h.block(Vec::new(), true).await;
            let row = row_of(&fill, n, 1_000_000);
            match survived {
                TradeFeed::Taker => h.feeds.add(TradeFeed::Full, row.clone()),
                TradeFeed::Full => h.feeds.taker(&row),
            }
            h.cursor_past(row.at).await;
            past(&mut h, row.at, 180).await;
            assert!(row.at > through, "{:?} after {through:?}", row.at);
            h.start_reconciler();
            h.until("the fill goes out", 30, |h| !h.api_legs().is_empty())
                .await;
            blocks(&mut h, 30).await;
            assert_eq!(h.api_legs(), [leg_in(&fill, role)], "{:?}", h.stats());
            assert_eq!(h.lane.alerts(&leg_in(&fill, role)), 1, "{:?}", h.stats());
            assert_eq!(h.lane.alerts(&leg_in(&fill, other)), 0, "{:?}", h.stats());
            for feed in [TradeFeed::Taker, TradeFeed::Full] {
                assert!(
                    marks(&h, feed)
                        .first()
                        .is_some_and(|first| *first <= through),
                    "{feed:?} from {through:?}: {:?}",
                    h.lane.took()
                );
            }
            h.stop().await;
        }

        #[tokio::test]
        async fn a_full_only_fill_after_the_only_surviving_taker_mark_goes_out_once() {
            let wallets = [wallet(0x0f), wallet(0x1d)];
            a_fill_after_the_only_surviving_mark(&wallets, TradeFeed::Taker).await;
        }

        #[tokio::test]
        async fn on_the_global_walk_a_full_only_fill_after_the_only_surviving_taker_mark_goes_out_once()
         {
            a_fill_after_the_only_surviving_mark(&global(&[wallet(0x0f)]), TradeFeed::Taker).await;
        }

        #[tokio::test]
        async fn a_taker_fill_after_the_only_surviving_full_mark_goes_out_once() {
            let wallets = [wallet(0x0f), wallet(0x1d)];
            a_fill_after_the_only_surviving_mark(&wallets, TradeFeed::Full).await;
        }

        #[tokio::test]
        async fn on_the_global_walk_a_taker_fill_after_the_only_surviving_full_mark_goes_out_once()
        {
            a_fill_after_the_only_surviving_mark(&global(&[wallet(0x0f)]), TradeFeed::Full).await;
        }
    }
}
