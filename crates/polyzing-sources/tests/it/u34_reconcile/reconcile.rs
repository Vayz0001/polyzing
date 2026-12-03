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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, RetractReason, Role};
use polyzing_core::ids::{BlockNumber, ConditionId, TokenId, Wallet};
use polyzing_core::money::{Price, Rounded, Shares};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{
    ChainBlock, ChainFilter, EngineStopped, FactSink, FactsItem, FinalizedPosition, SourceCursor,
    StopTrigger, TradeFeed, stop_signal,
};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::ProviderName;
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::DecodedLog;
use polyzing_sources::chain::finality::leg_identity;
use polyzing_sources::chain::pipeline::{self, ChainDeps, ChainTask, WalletLedger};
use polyzing_sources::chain::provider::{Provider, ProviderConfig, ProviderRole};
use polyzing_sources::chain::sequencer::LogKey;
use polyzing_sources::data_api::MarketResolver;
use polyzing_sources::data_api::client::{ApiError, PageLimit, TradesQuery};
use polyzing_sources::data_api::feeds::{Fills, LegBuilder, RowGroup, RowKey, Seen, TradePages};
use polyzing_sources::data_api::reconcile::{self, ReconcileDeps, ReconcileStats, Reconciler};
use polyzing_sources::data_api::types::{
    DataCursor, Lenient, Page, RejectedRow, RowError, Rows, TradeRow,
};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::chain::{ChainStore, Gap, GapReason};
use polyzing_store::seen::{SeenBlock, SeenChange, SeenFactWrite, SeenFacts, SeenState};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use serde_json::{Value, json};
use tokio::sync::watch;
use url::Url;

use crate::u31_pipeline::{
    FIRST_BLOCK, Model, PATIENCE, Rig, Spec, following, interest, is_logs, matches, trades, wallet,
};

const SECOND: Duration = Duration::from_secs(1);
const TURN: Duration = Duration::from_secs(15);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn quantity(value: u64) -> String {
    format!("{value:#x}")
}

/// Block `n`'s time in the model.
fn block_time(n: u64) -> UtcMillis {
    UtcMillis::from_millis(i64::try_from(Model::time(n)).unwrap() * 1_000)
}

fn tx_hash(tx: u64) -> String {
    format!("0x{tx:064x}")
}

/// The API row of `spec`, a fill of `shares` micro-shares mined in block `n`.
fn row_of(spec: &Spec, n: u64, shares: i64) -> TradeRow {
    let (tx, wallet, token, side, _) = leg_identity(&spec.leg()).unwrap();
    TradeRow {
        wallet,
        side,
        token,
        condition: ConditionId::from_bytes([7; 32]),
        size: Lenient {
            value: Shares::from_micros(shares).unwrap(),
            rounded: Rounded::No,
        },
        price: Lenient {
            value: Price::from_micros(500_000).unwrap(),
            rounded: Rounded::No,
        },
        at: block_time(n),
        tx,
        outcome: None,
        outcome_index: None,
        slug: None,
        title: None,
    }
}

/// `spec`'s leg key in `role`.
fn leg_in(spec: &Spec, role: Role) -> FactKey {
    let (tx, wallet, token, side, _) = leg_identity(&spec.leg()).unwrap();
    FactKey::trade_leg(
        polyzing_core::event::fact::ChainId::POLYGON,
        tx,
        wallet,
        token,
        side,
        role,
    )
}

struct NoMarkets;

impl MarketResolver for NoMarkets {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(async move { vec![MarketLink::Unknown; tokens.len()] })
    }
}

/// What the fake engine took, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Took {
    Leg {
        key: FactKey,
        source: SourceRef,
        finality: Finality,
        delayed: bool,
    },
    Retraction {
        of: FactKey,
        reason: RetractReason,
        source: SourceRef,
    },
    Cursor(SourceCursor),
    Other,
}

#[derive(Debug, Default)]
struct Book {
    alerts: BTreeMap<FactKey, u32>,
    took: Vec<Took>,
    cursor: Option<ChainBlock>,
}

/// A fact sink that commits like the engine: seen facts, finality steps and source cursors.
struct Lane {
    store: Arc<SqliteStore>,
    clock: Arc<dyn Clock>,
    book: Mutex<Book>,
}

impl Lane {
    async fn take(&self, item: FactsItem) -> Result<(), EngineStopped> {
        let now = self.clock.now();
        match item {
            FactsItem::Fact(envelope) => self.fact(*envelope, now).await,
            FactsItem::Finality(commit) => {
                self.commit(BatchItem::FinalityCommit {
                    through_block: commit.through_block,
                    positions: Arc::from(Vec::new()),
                })
                .await;
                lock(&self.book).cursor = Some(commit.through_block);
            }
            FactsItem::Cursor(cursor) => {
                self.commit(BatchItem::SourceCursor(cursor)).await;
                lock(&self.book).took.push(Took::Cursor(cursor));
            }
        }
        Ok(())
    }

    async fn fact(&self, envelope: Envelope, now: UtcMillis) {
        if let EventKind::Retraction { of, reason } = &envelope.kind {
            lock(&self.book).took.push(Took::Retraction {
                of: of.clone(),
                reason: *reason,
                source: envelope.source.clone(),
            });
            let seen = self
                .store
                .lookup(std::slice::from_ref(of), now)
                .await
                .unwrap();
            if seen.iter().any(|fact| !fact.retracted) {
                self.seen(of, SeenChange::Retract, now).await;
            }
            return;
        }
        let key = envelope.fact_key.clone();
        let payload = event_v1(&envelope).unwrap();
        let hash = ContentHash::of_json(&payload["payload"]);
        let block = match &envelope.kind {
            EventKind::TradeLeg(leg) => Some(SeenBlock {
                number: leg.block,
                hash: leg.block_hash,
            }),
            _ => None,
        };
        let state = SeenState {
            revision: envelope.revision,
            content_hash: hash,
            block,
        };
        let seen = self
            .store
            .lookup(std::slice::from_ref(&key), now)
            .await
            .unwrap();
        let (change, alert) = match seen.first() {
            None => (Some(SeenChange::First(state)), true),
            Some(fact) if fact.retracted => (Some(SeenChange::Update(state)), true),
            Some(fact) if envelope.revision < fact.state.revision => (None, false),
            Some(fact) if fact.state.content_hash == hash => (None, false),
            Some(_) => (Some(SeenChange::Update(state)), false),
        };
        if let Some(change) = change {
            self.seen(&key, change, now).await;
        }
        let mut book = lock(&self.book);
        if alert {
            *book.alerts.entry(key.clone()).or_default() += 1;
        }
        let took = match &envelope.kind {
            EventKind::TradeLeg(_) => Took::Leg {
                key,
                source: envelope.source.clone(),
                finality: envelope.finality,
                delayed: envelope.delayed,
            },
            _ => Took::Other,
        };
        book.took.push(took);
    }

    async fn seen(&self, key: &FactKey, change: SeenChange, now: UtcMillis) {
        self.commit(BatchItem::SeenFact(SeenFactWrite {
            fact_key: key.clone(),
            at: now,
            change,
        }))
        .await;
    }

    async fn commit(&self, item: BatchItem) {
        self.store
            .commit_batch(Batch {
                items: vec![item],
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
    }

    fn alerts(&self, key: &FactKey) -> u32 {
        lock(&self.book).alerts.get(key).copied().unwrap_or(0)
    }

    fn took(&self) -> Vec<Took> {
        lock(&self.book).took.clone()
    }

    fn retractions(&self, key: &FactKey) -> Vec<RetractReason> {
        self.took()
            .into_iter()
            .filter_map(|took| match took {
                Took::Retraction { of, reason, .. } if of == *key => Some(reason),
                _ => None,
            })
            .collect()
    }

    /// Where the leg `key` was first taken and the first `reconciled_through` of `feed` at or
    /// past `at`, in the order the lane took them.
    fn order(
        &self,
        key: &FactKey,
        feed: TradeFeed,
        at: UtcMillis,
    ) -> (Option<usize>, Option<usize>) {
        let took = self.took();
        let leg = took
            .iter()
            .position(|took| matches!(took, Took::Leg { key: taken, .. } if taken == key));
        let cursor = took.iter().position(|took| {
            matches!(took, Took::Cursor(SourceCursor::ReconciledThrough { feed: of, through }) if *of == feed && *through >= at)
        });
        (leg, cursor)
    }
}

impl FactSink for Lane {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(self.take(item))
    }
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

/// Both trade feeds in memory, each served whole on one page, newest first.
#[derive(Default)]
struct Feeds {
    rows: Mutex<Vec<(TradeFeed, TradeRow)>>,
    /// Pages served.
    pages: Mutex<u64>,
    /// While set, this feed's newest row does not parse, so the walk is blind to every row.
    unparsed: Mutex<Option<TradeFeed>>,
}

impl Feeds {
    fn add(&self, feed: TradeFeed, row: TradeRow) {
        lock(&self.rows).push((feed, row));
    }

    fn pages(&self) -> u64 {
        *lock(&self.pages)
    }
}

impl TradePages for Feeds {
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        _cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            *lock(&self.pages) += 1;
            let mut rows = Rows::new();
            rows.parsed = lock(&self.rows)
                .iter()
                .filter(|(feed, _)| *feed == query.feed)
                .map(|(_, row)| row.clone())
                .collect();
            rows.parsed.sort_by_key(|row| Reverse(row.at));
            if *lock(&self.unparsed) == Some(query.feed) {
                rows.rejected.push(RejectedRow {
                    index: 0,
                    error: RowError::Shape("not a row".to_owned()),
                });
            }
            Ok(Page { rows, next: None })
        })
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

fn config(name: &str, role: ProviderRole, fake: &FakeRpc) -> ProviderConfig {
    ProviderConfig::new(
        ProviderName::new(name).unwrap(),
        role,
        Url::parse(&fake.ws_url()).unwrap(),
        Url::parse(&fake.http_url()).unwrap(),
    )
    .unwrap()
    .with_requests_per_second(NonZeroU32::new(100_000).unwrap())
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
    /// Blocks whose header no provider serves, by number, tag or hash, once `hide_headers` ran.
    hidden: Arc<Mutex<BTreeSet<u64>>>,
    hiding: bool,
    late: Arc<Mutex<Vec<LogKey>>>,
    chain: Option<(ChainTask, StopTrigger)>,
    reconciler: Option<(Reconciler, StopTrigger)>,
    next_turn: Option<UtcMillis>,
    /// Log notifications sent to the current chain task.
    sent: u64,
}

impl Harness {
    /// The rig with `wanted`, its clock past the blocks it mined, and nothing started.
    async fn new(wanted: SourceInterest) -> Self {
        let rig = Rig::new(wanted.clone()).await;
        rig.clock.advance(Duration::from_secs(30));
        let mined: Mined = Arc::new(Mutex::new(BTreeMap::new()));
        let odd = Arc::new(Mutex::new(BTreeSet::new()));
        let refuse = Arc::new(Mutex::new(false));
        for fake in [&rig.hot, &rig.standby] {
            let (model, mined, odd, refuse) = (
                Arc::clone(&rig.model),
                Arc::clone(&mined),
                Arc::clone(&odd),
                Arc::clone(&refuse),
            );
            fake.on("eth_getTransactionReceipt", move |params| {
                if *lock(&refuse) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "receipts unavailable".to_owned(),
                    };
                }
                let tx = params[0].as_str().unwrap_or_default();
                RpcReply::Result(receipt_json(&lock(&model), &lock(&mined), &lock(&odd), tx))
            });
        }
        let shared: Arc<dyn Clock> = Arc::new(rig.clock.clone());
        let lane = Arc::new(Lane {
            store: Arc::clone(&rig.store),
            clock: shared,
            book: Mutex::default(),
        });
        Self {
            rig,
            interest: watch::Sender::new(Arc::new(wanted)),
            lane,
            feeds: Arc::new(Feeds::default()),
            mined,
            odd,
            refuse,
            hidden: Arc::new(Mutex::new(BTreeSet::new())),
            hiding: false,
            late: Arc::new(Mutex::new(Vec::new())),
            chain: None,
            reconciler: None,
            next_turn: None,
            sent: 0,
        }
    }

    fn shared(&self) -> Arc<dyn Clock> {
        Arc::new(self.rig.clock.clone())
    }

    fn now(&self) -> UtcMillis {
        self.rig.clock.now()
    }

    async fn start_chain(&mut self) {
        let shared = self.shared();
        let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
        let providers = [
            config("hot", ProviderRole::Hot, &self.rig.hot),
            config("standby", ProviderRole::Standby, &self.rig.standby),
        ]
        .map(|config| {
            Arc::new(Provider::new(config, Arc::clone(&shared), Arc::clone(&sockets)).unwrap())
        })
        .to_vec();
        let (stop, signal) = stop_signal();
        let task = pipeline::spawn(
            ChainDeps {
                clock: shared,
                providers,
                registry: ContractRegistry::polygon(),
                resolver: Arc::new(NoMarkets),
                facts: Arc::clone(&self.lane) as Arc<dyn FactSink>,
                store: Arc::clone(&self.rig.store),
                interest: self.interest.subscribe(),
                ledger: Box::new(LateLogs(Arc::clone(&self.late))),
                resolutions: None,
                feed_capacity: NonZeroUsize::new(4_096).unwrap(),
            },
            signal,
        );
        self.sent = 0;
        let mut stats = task.stats.clone();
        self.chain = Some((task, stop));
        let started =
            tokio::time::timeout(PATIENCE, stats.wait_for(|stats| stats.checked_at.is_some()))
                .await;
        assert!(matches!(started, Ok(Ok(_))), "the chain task never started");
    }

    fn start_reconciler(&mut self) {
        let builder = LegBuilder::new(&ContractRegistry::polygon(), Arc::new(NoMarkets)).unwrap();
        let (stop, signal) = stop_signal();
        let chain = &self.chain.as_ref().unwrap().0;
        let reconciler = reconcile::spawn(
            ReconcileDeps {
                clock: self.shared(),
                feeds: Arc::clone(&self.feeds) as Arc<dyn TradePages>,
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
    // reconciled_through passes the row only after its leg, once the leg is in seen_facts.
    h.turn().await;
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
    let mut h = Harness::new(trades()).await;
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
    let stats = h.stats();
    assert_eq!(
        (stats.in_gap, stats.receipts, stats.api_only),
        (1, 1, 1),
        "{stats:?}"
    );
    assert_eq!(h.api_legs(), [after.leg()]);
    assert!(m > n);
    h.stop().await;
}

#[tokio::test]
async fn a_chain_leg_no_row_shows_within_two_minutes_counts_as_chain_only() {
    let mut h = Harness::new(trades()).await;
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
    let mut h = Harness::new(trades()).await;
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
    let mut h = Harness::new(trades()).await;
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
    assert_eq!(
        h.lane.retractions(&provisional),
        [RetractReason::NotOnChain]
    );
    let stats = h.stats();
    assert_eq!(
        (
            stats.in_gap,
            stats.receipts,
            stats.found,
            stats.not_on_chain
        ),
        (0, 2, 1, 1),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn chain_legs_below_the_cursor_when_the_reconciler_starts_never_count_as_chain_only() {
    let mut h = Harness::new(trades()).await;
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
    let mut h = Harness::new(trades()).await;
    h.start().await;
    h.until("a chain cursor", 30, |h| h.cursor_time().is_some())
        .await;
    h.turn().await;
    // A row whose receipt fails holds reconciled_through below it, and below the leg after it.
    *lock(&h.refuse) = true;
    let ghost = Spec::fill(5_201, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(Vec::new(), true).await;
    h.feeds.add(TradeFeed::Taker, row_of(&ghost, n, 1_000_000));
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
