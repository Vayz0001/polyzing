//! U34c: the failover poller.
//!
//! Most tests run the poller on a chain health they set by hand, over trade feeds in memory, the
//! SQLite store and a fake engine that commits seen facts the way the engine dedups them: a leg
//! sent twice alerts once, and a restarted poller finds what went out before. The end-to-end
//! tests run it beside a real chain task over U31's rig, through an outage of both providers and
//! the recovery, with U34b's reconciler.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality};
use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
use polyzing_core::event::kinds::{EventKind, MarketLink, RetractReason, Role, TradeLeg};
use polyzing_core::ids::{BlockHash, BlockNumber, ConditionId, TokenId, TxHash, Wallet};
use polyzing_core::money::{Price, Rounded, Shares, Side};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{
    ChainBlock, FactSink, FactsItem, FinalizedPosition, HealthView, PartHealth, PartState,
    SourceHealth, StopTrigger, TradeFeed, stop_signal,
};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_TRADES};
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::DecodedLog;
use polyzing_sources::chain::pipeline::{ChainStats, ChainTask, WalletLedger};
use polyzing_sources::chain::provider::ProviderRole;
use polyzing_sources::chain::{ChainHealth, ProviderHealth, ProviderName, ProviderState};
use polyzing_sources::data_api::MarketResolver;
use polyzing_sources::data_api::client::{ApiError, PageLimit, TradesQuery};
use polyzing_sources::data_api::failover::{
    self, Episode, Failover, FailoverDeps, FailoverState, FailoverStats, STALE_FOR,
};
use polyzing_sources::data_api::feeds::{LegBuilder, MAX_WALK_BACK, TradePages};
use polyzing_sources::data_api::reconcile::{self, ReconcileDeps, Reconciler};
use polyzing_sources::data_api::types::{DataCursor, Lenient, Page, Rows, TradeRow};
use polyzing_sources::health::{self, ChainWatches, HealthBoard, HealthDeps};
use polyzing_store::chain::{ChainStore, Fill, Gap};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::seen::{SeenBlock, SeenChange, SeenFact, SeenFacts, SeenState};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::support::{Feeds, Lane, NoMarkets, leg_in, lock, quantity, row_of, start_chain, waited};
use crate::u31_pipeline::{Down, PATIENCE, Rig, Spec, following, is_logs, matches, trades, wallet};

const SECOND: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_secs(3);
const TURN: Duration = Duration::from_secs(15);

/// A whole second, so row times (whole seconds) compare exactly with it.
const START: UtcMillis = UtcMillis::from_millis(1_796_181_500_000);

fn tx(n: u64) -> TxHash {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    TxHash::from_bytes(bytes)
}

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A row of `wallet` in transaction `n` at `at`: one share of a V1 token at 0.5, bought.
fn row(wallet: Wallet, n: u64, at: UtcMillis) -> TradeRow {
    TradeRow {
        wallet,
        side: Side::Buy,
        token: TokenId::from_be_bytes([0x07; 32]),
        condition: ConditionId::from_bytes([0xcd; 32]),
        size: Lenient {
            value: Shares::from_micros(1_000_000).unwrap(),
            rounded: Rounded::No,
        },
        price: Lenient {
            value: Price::from_micros(500_000).unwrap(),
            rounded: Rounded::No,
        },
        at,
        tx: tx(n),
        outcome: None,
        outcome_index: None,
        slug: None,
        title: None,
    }
}

/// The leg key of `row`'s wallet in `role`.
fn key(row: &TradeRow, role: Role) -> FactKey {
    FactKey::trade_leg(
        ChainId::POLYGON,
        row.tx,
        row.wallet,
        row.token,
        row.side,
        role,
    )
}

fn takers_and(wallets: &[Wallet]) -> SourceInterest {
    crate::u31_pipeline::interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        wallets,
    )
}

/// The trade leg `leg` carries.
fn traded(leg: &Envelope) -> &TradeLeg {
    match &leg.kind {
        EventKind::TradeLeg(trade) => Some(trade),
        _ => None,
    }
    .unwrap()
}

fn builder() -> LegBuilder {
    LegBuilder::new(&ContractRegistry::polygon(), Arc::new(NoMarkets)).unwrap()
}

/// A ledger that keeps nothing.
struct NoLedger;

impl WalletLedger for NoLedger {
    fn covered(&mut self, _wallet: Wallet, _from: BlockNumber) {}

    fn dropped(&mut self, _wallet: Wallet) {}

    fn arrived_late(&mut self, _log: &DecodedLog) {}

    fn stalled(&mut self, _wallet: Wallet) {}

    fn finalize(&mut self, _through: BlockNumber) -> Vec<FinalizedPosition> {
        Vec::new()
    }
}

/// A chain block numbered `n` at `time`.
fn block(n: u64, time: UtcMillis) -> ChainBlock {
    let mut hash = [0x0b_u8; 32];
    hash[24..].copy_from_slice(&n.to_be_bytes());
    ChainBlock {
        number: BlockNumber::new(n),
        hash: BlockHash::from_bytes(hash),
        time,
    }
}

/// The chain cursor of most bench tests: a minute before START.
fn cursor() -> ChainBlock {
    block(70_000_000, START.saturating_sub(seconds(60)))
}

fn provider(name: &str, role: ProviderRole, state: ProviderState) -> ProviderHealth {
    ProviderHealth {
        name: ProviderName::new(name).unwrap(),
        role,
        carrying: role == ProviderRole::Hot,
        state,
        last_head_at: None,
        cu_days_left: None,
        trades_moved_off: false,
    }
}

/// Two providers in `state`, the newest head received at `head_at`, and the chain
/// cursor `cursor`.
fn health(
    state: ProviderState,
    head_at: Option<UtcMillis>,
    cursor: Option<ChainBlock>,
) -> ChainHealth {
    ChainHealth {
        head: head_at.map(|at| block(70_000_100, at)),
        head_received_at: head_at,
        cursor,
        providers: vec![
            provider("hot", ProviderRole::Hot, state),
            provider("standby", ProviderRole::Standby, state),
        ],
        ..ChainHealth::default()
    }
}

/// Both providers stale for half a minute at START, with the chain cursor `cursor`.
fn down(cursor: Option<ChainBlock>) -> ChainHealth {
    health(
        ProviderState::Stale,
        Some(START.saturating_sub(seconds(30))),
        cursor,
    )
}

/// The SQLite store, whose `seen_facts` lookups fail while `failing` is set.
struct Flaky {
    store: Arc<SqliteStore>,
    failing: Mutex<bool>,
}

impl SeenFacts for Flaky {
    async fn lookup(&self, keys: &[FactKey], now: UtcMillis) -> StoreResult<Vec<SeenFact>> {
        if *lock(&self.failing) {
            return Err(StoreError::TimedOut);
        }
        self.store.lookup(keys, now).await
    }

    fn in_blocks(
        &self,
        from: BlockNumber,
        through: BlockNumber,
    ) -> impl Future<Output = StoreResult<Vec<SeenFact>>> + Send {
        self.store.in_blocks(from, through)
    }
}

impl ChainStore for Flaky {
    fn chain_cursor(&self) -> impl Future<Output = StoreResult<Option<ChainBlock>>> + Send {
        self.store.chain_cursor()
    }

    fn record_gap(&self, gap: Gap) -> impl Future<Output = StoreResult<()>> + Send {
        self.store.record_gap(gap)
    }

    fn gaps_since(
        &self,
        since: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<Gap>>> + Send {
        self.store.gaps_since(since, limit)
    }

    fn record_fills(&self, fills: Vec<Fill>) -> impl Future<Output = StoreResult<()>> + Send {
        self.store.record_fills(fills)
    }

    fn fills_between(
        &self,
        wallets: &[Wallet],
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<Fill>>> + Send {
        self.store.fills_between(wallets, from, to, limit)
    }
}

/// A market resolver that holds every build until `open` lets it go, telling `entered` when
/// one waits.
struct Gate {
    entered: watch::Sender<bool>,
    open: tokio::sync::Semaphore,
}

impl MarketResolver for Gate {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(async move {
            self.entered.send_replace(true);
            let _permit = self.open.acquire().await.unwrap();
            vec![MarketLink::Unknown; tokens.len()]
        })
    }
}

/// Whether the leg of `key` the lane took went out delayed.
fn delayed(lane: &Lane, key: &FactKey) -> bool {
    lock(&lane.book)
        .legs
        .iter()
        .find(|leg| leg.fact_key == *key)
        .unwrap()
        .delayed
}

/// The poller alone, on a chain health set by hand.
struct Bench {
    clock: ManualClock,
    health: watch::Sender<ChainHealth>,
    interest: watch::Sender<Arc<SourceInterest>>,
    store: Arc<SqliteStore>,
    lane: Arc<Lane>,
    feeds: Arc<dyn TradePages>,
    rows: Arc<Feeds>,
    /// The store the poller reads, which fails `seen_facts` lookups on demand.
    flaky: Arc<Flaky>,
    poller: Option<(Failover, StopTrigger)>,
    next_poll: Option<UtcMillis>,
    _dir: TempDir,
}

impl Bench {
    async fn new(wanted: SourceInterest, health: ChainHealth) -> Self {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let store = Arc::new(SqliteStore::open(&path, Arc::clone(&shared)).await.unwrap());
        let lane = Arc::new(Lane::new(Arc::clone(&store), shared));
        let rows = Arc::new(Feeds::default());
        let flaky = Arc::new(Flaky {
            store: Arc::clone(&store),
            failing: Mutex::new(false),
        });
        Self {
            clock,
            health: watch::Sender::new(health),
            interest: watch::Sender::new(Arc::new(wanted)),
            store,
            flaky,
            lane,
            feeds: Arc::clone(&rows) as Arc<dyn TradePages>,
            rows,
            poller: None,
            next_poll: None,
            _dir: dir,
        }
    }

    fn now(&self) -> UtcMillis {
        self.clock.now()
    }

    fn start(&mut self) {
        self.start_with(builder());
    }

    fn start_with(&mut self, builder: LegBuilder) {
        let (stop, signal) = stop_signal();
        let poller = failover::spawn(
            FailoverDeps {
                clock: Arc::new(self.clock.clone()),
                health: self.health.subscribe(),
                feeds: Arc::clone(&self.feeds),
                limit: PageLimit::MAX,
                store: Arc::clone(&self.flaky),
                facts: Arc::clone(&self.lane) as Arc<dyn FactSink>,
                interest: self.interest.subscribe(),
                builder,
            },
            signal,
        );
        self.next_poll = Some(self.now().saturating_add(POLL));
        self.poller = Some((poller, stop));
    }

    async fn stop(&mut self) {
        let (poller, stop) = self.poller.take().unwrap();
        stop.stop();
        let ended = tokio::time::timeout(PATIENCE, poller.task).await;
        assert!(matches!(ended, Ok(Ok(()))), "the poller did not stop");
        self.next_poll = None;
    }

    /// Three seconds pass, and the poller's turn at their end.
    async fn poll(&mut self) {
        let due = self.next_poll.unwrap();
        self.clock.advance(POLL);
        assert_eq!(self.now(), due);
        let (poller, _) = self.poller.as_ref().unwrap();
        let turned = waited(&poller.stats, PATIENCE, |stats| {
            stats.checked_at >= Some(due)
        })
        .await;
        assert!(
            turned,
            "the poller never turned at {due:?}: ended {}",
            poller.task.is_finished()
        );
        self.next_poll = Some(due.saturating_add(POLL));
    }

    async fn polls(&mut self, n: u32) {
        for _ in 0..n {
            self.poll().await;
        }
    }

    fn state(&self) -> FailoverState {
        *self.poller.as_ref().unwrap().0.state.borrow()
    }

    fn stats(&self) -> FailoverStats {
        *self.poller.as_ref().unwrap().0.stats.borrow()
    }

    fn set_health(&self, health: ChainHealth) {
        self.health.send_replace(health);
    }

    /// Commits a sighting of `key`, retracted when `retracted`.
    async fn seen(&self, key: &FactKey, retracted: bool) {
        let now = self.now();
        let state = SeenState {
            revision: 0,
            content_hash: ContentHash::of_json(&json!({ "seen": key.as_str() })),
            block: None,
        };
        self.lane.seen(key, SeenChange::First(state), now).await;
        if retracted {
            self.lane.seen(key, SeenChange::Retract, now).await;
        }
    }
}

#[tokio::test]
async fn an_episode_starts_once_every_provider_has_been_stale_for_ten_seconds() {
    let mut b = Bench::new(
        trades(),
        health(ProviderState::Fresh, Some(START), Some(cursor())),
    )
    .await;
    b.start();
    let early = row(wallet(0x0c), 1, START.saturating_sub(seconds(5)));
    b.rows.taker(&early);
    b.polls(2).await;
    assert_eq!(b.state(), FailoverState::default());
    // Both go stale: the newest head stays the one received at START.
    b.set_health(health(ProviderState::Stale, Some(START), Some(cursor())));
    b.poll().await;
    assert_eq!(b.now(), START.saturating_add(seconds(9)));
    assert_eq!(b.state(), FailoverState::default(), "9 s without a head");
    assert_eq!(b.rows.pages(), 0, "nothing read before an episode");
    assert!(b.lane.api_legs().is_empty());
    b.poll().await;
    assert_eq!(
        b.state(),
        FailoverState {
            episode: Some(Episode {
                started_at: START.saturating_add(seconds(12)),
                cursor: Some(cursor()),
            })
        }
    );
    assert_eq!(
        b.lane.api_legs(),
        [key(&early, Role::Taker)],
        "read at once"
    );
    let stats = b.stats();
    assert_eq!(
        (stats.episodes, stats.reads, stats.legs),
        (1, 1, 1),
        "{stats:?}"
    );
    b.stop().await;
}

#[tokio::test]
async fn a_fresh_provider_holds_failover_off_and_fresh_heads_end_the_episode() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    // One provider fresh, the newest head old all the same: the chain still runs.
    let mut one_fresh = down(Some(cursor()));
    one_fresh.providers[1].state = ProviderState::Fresh;
    b.set_health(one_fresh);
    b.start();
    b.polls(5).await;
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(b.rows.pages(), 0);
    b.set_health(down(Some(cursor())));
    b.poll().await;
    assert!(b.state().episode.is_some());
    let during = row(wallet(0x0c), 1, b.now());
    b.rows.taker(&during);
    b.poll().await;
    assert_eq!(b.lane.api_legs(), [key(&during, Role::Taker)]);
    // Heads come back.
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    b.poll().await;
    assert_eq!(b.state(), FailoverState::default());
    let pages = b.rows.pages();
    b.rows.taker(&row(wallet(0x0c), 2, b.now()));
    b.polls(3).await;
    assert_eq!(b.rows.pages(), pages, "no reads once heads are fresh");
    assert_eq!(b.lane.api_legs().len(), 1);
    // Stale again: a second episode, after another 10 s.
    let since = b.now();
    b.set_health(health(ProviderState::Stale, Some(since), Some(cursor())));
    b.polls(3).await;
    assert!(b.state().episode.is_none());
    b.poll().await;
    let episode = b.state().episode.unwrap();
    assert!(episode.started_at >= since.saturating_add(STALE_FOR));
    assert_eq!(b.stats().episodes, 2);
    assert_eq!(
        b.lane.api_legs().len(),
        2,
        "the row read in the new episode"
    );
    b.stop().await;
}

#[tokio::test]
async fn with_no_chain_provider_configured_no_episode_starts() {
    let mut b = Bench::new(trades(), ChainHealth::default()).await;
    b.start();
    b.rows.taker(&row(wallet(0x0c), 1, START));
    b.polls(10).await;
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(b.rows.pages(), 0);
    b.stop().await;
}

#[tokio::test]
async fn with_no_head_yet_the_chain_counts_as_quiet_from_the_pollers_start() {
    let mut b = Bench::new(
        trades(),
        health(ProviderState::Connecting, None, Some(cursor())),
    )
    .await;
    b.clock.advance(seconds(100));
    b.start();
    b.polls(3).await;
    assert!(b.state().episode.is_none(), "9 s since the poller started");
    b.poll().await;
    assert!(b.state().episode.is_some());
    b.stop().await;
}

#[tokio::test]
async fn taker_trades_keep_every_taker_feed_row_and_no_full_only_row() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let taker = row(wallet(0x0c), 1, START);
    let maker_only = row(wallet(0x0d), 2, START);
    b.rows.taker(&taker);
    b.rows.add(TradeFeed::Full, maker_only);
    b.start();
    b.polls(3).await;
    assert_eq!(b.lane.api_legs(), [key(&taker, Role::Taker)]);
    assert_eq!(b.lane.alerts(&key(&taker, Role::Taker)), 1);
    b.stop().await;
}

#[tokio::test]
async fn wallet_activity_keeps_only_followed_wallets_rows_and_infers_their_role() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(following(&[followed]), down(Some(cursor()))).await;
    let other = row(wallet(0x0c), 1, START);
    let took = row(followed, 2, START);
    let made = row(followed, 3, START);
    b.rows.taker(&other);
    b.rows.taker(&took);
    b.rows.add(TradeFeed::Full, made.clone());
    b.start();
    b.polls(3).await;
    let mut legs = b.lane.api_legs();
    legs.sort();
    let mut wanted = vec![key(&took, Role::Taker), key(&made, Role::Maker)];
    wanted.sort();
    assert_eq!(legs, wanted);
    for leg in &lock(&b.lane.book).legs {
        assert_eq!(leg.finality, Finality::Provisional);
        assert!(!leg.delayed);
        let trade = traded(leg);
        assert_eq!(
            trade.block,
            cursor().number,
            "referenced at the episode's cursor"
        );
        assert_eq!(trade.block_hash, None);
    }
    b.stop().await;
}

#[tokio::test]
async fn both_interests_keep_takers_and_followed_makers() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(takers_and(&[followed]), down(Some(cursor()))).await;
    let other = row(wallet(0x0c), 1, START);
    let made = row(followed, 2, START);
    let unfollowed_maker = row(wallet(0x0d), 3, START);
    b.rows.taker(&other);
    b.rows.add(TradeFeed::Full, made.clone());
    b.rows.add(TradeFeed::Full, unfollowed_maker);
    b.start();
    b.polls(2).await;
    let mut legs = b.lane.api_legs();
    legs.sort();
    let mut wanted = vec![key(&other, Role::Taker), key(&made, Role::Maker)];
    wanted.sort();
    assert_eq!(legs, wanted);
    b.stop().await;
}

#[tokio::test]
async fn with_no_interest_nothing_is_read() {
    let mut b = Bench::new(
        crate::u31_pipeline::interest(&[SourcePart::Catalogue], &[]),
        down(Some(cursor())),
    )
    .await;
    b.rows.taker(&row(wallet(0x0c), 1, START));
    b.start();
    b.polls(3).await;
    assert!(
        b.state().episode.is_some(),
        "the chain is down all the same"
    );
    assert_eq!(b.rows.pages(), 0);
    assert!(b.lane.api_legs().is_empty());
    b.stop().await;
}

#[tokio::test]
async fn keys_seen_in_either_role_retracted_or_not_are_skipped() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(takers_and(&[followed]), down(Some(cursor()))).await;
    let as_taker = row(wallet(0x0c), 1, START);
    let as_maker = row(wallet(0x0d), 2, START);
    let retracted = row(followed, 3, START);
    let fresh = row(wallet(0x0e), 4, START);
    b.seen(&key(&as_taker, Role::Taker), false).await;
    // The chain had this taker row's wallet as the maker: the role differs, the fill is known.
    b.seen(&key(&as_maker, Role::Maker), false).await;
    b.seen(&key(&retracted, Role::Maker), true).await;
    for one in [&as_taker, &as_maker, &fresh] {
        b.rows.taker(one);
    }
    b.rows.add(TradeFeed::Full, retracted.clone());
    b.start();
    b.polls(4).await;
    assert_eq!(b.lane.api_legs(), [key(&fresh, Role::Taker)]);
    for one in [&as_taker, &as_maker] {
        assert_eq!(b.lane.alerts(&key(one, Role::Taker)), 0);
    }
    assert_eq!(b.lane.alerts(&key(&retracted, Role::Maker)), 0);
    assert_eq!(b.stats().legs, 1);
    b.stop().await;
}

#[tokio::test]
async fn each_row_goes_out_once_however_many_reads_see_it() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let first = row(wallet(0x0c), 1, START);
    b.rows.taker(&first);
    b.start();
    b.polls(2).await;
    let second = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&second);
    b.polls(8).await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&first, Role::Taker), key(&second, Role::Taker)]
    );
    let stats = b.stats();
    assert_eq!(
        (stats.reads, stats.legs, stats.failed_reads),
        (10, 2, 0),
        "{stats:?}"
    );
    b.stop().await;
}

#[tokio::test]
async fn a_leg_the_engine_has_not_committed_yet_is_not_sent_again() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    *lock(&b.lane.lagging) = true;
    let one = row(wallet(0x0c), 1, START);
    b.rows.taker(&one);
    b.start();
    b.polls(5).await;
    assert_eq!(b.lane.api_legs(), [key(&one, Role::Taker)]);
    assert_eq!(b.stats().legs, 1);
    b.stop().await;
}

#[tokio::test]
async fn a_restart_during_the_outage_re_emits_nothing() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let before = [
        row(wallet(0x0c), 1, START),
        row(wallet(0x0d), 2, START.saturating_add(seconds(2))),
    ];
    for one in &before {
        b.rows.taker(one);
    }
    b.start();
    b.polls(2).await;
    assert_eq!(b.lane.api_legs().len(), 2);
    b.stop().await;
    // The app restarts mid-outage: a new chain task has no head and no cursor yet, the store
    // has the cursor.
    b.lane
        .take(FactsItem::Finality(polyzing_core::seams::FinalityCommit {
            through_block: cursor(),
            positions: Vec::new(),
        }))
        .await
        .unwrap();
    b.set_health(health(ProviderState::Connecting, None, None));
    b.clock.advance(seconds(1));
    b.start();
    b.polls(4).await;
    let episode = b.state().episode.expect("a new episode after 10 s");
    assert_eq!(episode.cursor, Some(cursor()), "from the stored cursor");
    let after = row(wallet(0x0e), 3, b.now());
    b.rows.taker(&after);
    b.polls(3).await;
    let mut wanted: Vec<FactKey> = before.iter().map(|one| key(one, Role::Taker)).collect();
    wanted.push(key(&after, Role::Taker));
    wanted.sort();
    let mut sent = b.lane.api_legs();
    sent.sort();
    assert_eq!(sent, wanted, "nothing sent twice");
    for one in before.iter().chain([&after]) {
        assert_eq!(b.lane.alerts(&key(one, Role::Taker)), 1);
    }
    assert_eq!(b.stats().legs, 1, "the new poller sent only the new row");
    b.stop().await;
}

#[tokio::test]
async fn with_no_chain_cursor_known_legs_wait_and_are_counted_once() {
    let mut b = Bench::new(trades(), down(None)).await;
    let rows = [
        row(wallet(0x0c), 1, START),
        row(wallet(0x0d), 2, START.saturating_add(seconds(1))),
    ];
    for one in &rows {
        b.rows.taker(one);
    }
    b.start();
    b.polls(5).await;
    assert_eq!(
        b.state().episode.map(|episode| episode.cursor),
        Some(None),
        "an episode with no cursor"
    );
    assert!(b.lane.api_legs().is_empty(), "never at block 0");
    let stats = b.stats();
    assert_eq!((stats.waiting, stats.legs), (2, 0), "{stats:?}");
    // The cursor becomes known: the legs go out at it.
    let known = block(70_000_000, START.saturating_sub(seconds(10)));
    b.set_health(down(Some(known)));
    b.poll().await;
    assert_eq!(b.state().episode.unwrap().cursor, Some(known));
    assert_eq!(b.lane.api_legs().len(), 2);
    for leg in &lock(&b.lane.book).legs {
        let trade = traded(leg);
        assert_eq!(trade.block, known.number);
    }
    let stats = b.stats();
    assert_eq!((stats.waiting, stats.legs), (2, 2), "{stats:?}");
    b.stop().await;
}

#[tokio::test]
async fn the_stored_chain_cursor_stands_in_when_health_has_none() {
    let mut b = Bench::new(trades(), down(None)).await;
    let stored = block(70_000_000, START.saturating_sub(seconds(20)));
    b.lane
        .take(FactsItem::Finality(polyzing_core::seams::FinalityCommit {
            through_block: stored,
            positions: Vec::new(),
        }))
        .await
        .unwrap();
    b.rows.taker(&row(wallet(0x0c), 1, START));
    b.start();
    b.poll().await;
    assert_eq!(b.state().episode.unwrap().cursor, Some(stored));
    assert_eq!(b.lane.api_legs().len(), 1);
    b.stop().await;
}

#[tokio::test]
async fn the_episode_never_reads_rows_at_or_before_its_cursor() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let at = cursor().time;
    let below = row(wallet(0x0c), 1, at.saturating_sub(seconds(10)));
    let on = row(wallet(0x0d), 2, at);
    let above = row(wallet(0x0e), 3, at.saturating_add(seconds(1)));
    for one in [&below, &on, &above] {
        b.rows.taker(one);
    }
    b.start();
    b.polls(3).await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&above, Role::Taker)],
        "rows at or before the cursor are the reconciler's"
    );
    b.stop().await;
}

#[tokio::test]
async fn an_old_cursor_reads_at_most_two_hours_back() {
    let old = block(70_000_000, START.saturating_sub(seconds(3 * 3_600)));
    let mut b = Bench::new(trades(), down(Some(old))).await;
    let too_old = row(wallet(0x0c), 1, START.saturating_sub(MAX_WALK_BACK));
    let recent = row(wallet(0x0d), 2, START.saturating_sub(seconds(3_600)));
    b.rows.taker(&too_old);
    b.rows.taker(&recent);
    b.start();
    b.poll().await;
    assert_eq!(b.lane.api_legs(), [key(&recent, Role::Taker)]);
    b.stop().await;
}

#[tokio::test]
async fn the_watermark_trails_the_newest_row_by_a_minute() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    b.start();
    let newest = row(wallet(0x0c), 1, START);
    b.rows.taker(&newest);
    b.poll().await;
    // Published late: a row 50 s older than the newest is still read, one 70 s older is not.
    let late = row(wallet(0x0d), 2, START.saturating_sub(seconds(50)));
    let too_late = row(wallet(0x0e), 3, START.saturating_sub(seconds(55)));
    b.rows.taker(&late);
    b.poll().await;
    let newer = row(wallet(0x0f), 4, START.saturating_add(seconds(20)));
    b.rows.taker(&newer);
    // Read until the reads are past it: a row dated after a read never moves the watermark.
    b.polls(5).await;
    // The newest row is now 20 s later, so the watermark is 40 s before START.
    b.rows.taker(&too_late);
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [
            key(&newest, Role::Taker),
            key(&late, Role::Taker),
            key(&newer, Role::Taker),
        ]
    );
    b.stop().await;
}

#[tokio::test]
async fn a_full_only_row_the_taker_walk_cannot_see_waits_for_its_role() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(following(&[followed]), down(Some(cursor()))).await;
    *lock(&b.rows.unparsed) = Some(TradeFeed::Taker);
    let made = row(followed, 1, START);
    b.rows.add(TradeFeed::Full, made.clone());
    b.start();
    b.polls(3).await;
    assert!(b.lane.api_legs().is_empty(), "no role yet");
    *lock(&b.rows.unparsed) = None;
    b.polls(2).await;
    assert_eq!(b.lane.api_legs(), [key(&made, Role::Maker)]);
    b.stop().await;
}

#[tokio::test]
async fn with_no_cursor_reads_start_a_minute_before_the_episode() {
    let mut b = Bench::new(trades(), down(None)).await;
    // The episode starts at the first turn, 3 s after START.
    let started = START.saturating_add(POLL);
    let before = row(wallet(0x0c), 1, started.saturating_sub(seconds(61)));
    let within = row(wallet(0x0d), 2, started.saturating_sub(seconds(50)));
    b.rows.taker(&before);
    b.rows.taker(&within);
    b.start();
    b.polls(3).await;
    assert_eq!(b.state().episode.unwrap().started_at, started);
    let stats = b.stats();
    assert_eq!(
        (stats.waiting, stats.legs),
        (1, 0),
        "only the row after the episode's start minus a minute: {stats:?}"
    );
    b.stop().await;
}

#[tokio::test]
async fn a_leg_that_waited_for_the_cursor_goes_out_after_newer_rows_moved_the_watermark() {
    let mut b = Bench::new(trades(), down(None)).await;
    let first = row(wallet(0x0c), 1, START);
    b.rows.taker(&first);
    b.start();
    b.polls(32).await;
    let later = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&later);
    b.polls(2).await;
    assert!(b.lane.api_legs().is_empty());
    assert_eq!(b.stats().waiting, 2);
    let known = block(70_000_000, START.saturating_sub(seconds(10)));
    b.set_health(down(Some(known)));
    b.polls(2).await;
    let mut sent = b.lane.api_legs();
    sent.sort();
    let mut wanted = vec![key(&first, Role::Taker), key(&later, Role::Taker)];
    wanted.sort();
    assert_eq!(sent, wanted, "{:?}", b.stats());
    b.stop().await;
}

#[tokio::test]
async fn a_cursor_found_mid_episode_leaves_rows_at_or_before_it_to_the_reconciler() {
    let mut b = Bench::new(trades(), down(None)).await;
    let below = row(wallet(0x0c), 1, START.saturating_sub(seconds(20)));
    let above = row(wallet(0x0d), 2, START);
    b.rows.taker(&below);
    b.rows.taker(&above);
    b.start();
    b.polls(2).await;
    assert_eq!(b.stats().waiting, 2);
    let known = block(70_000_000, START.saturating_sub(seconds(10)));
    b.set_health(down(Some(known)));
    b.polls(3).await;
    assert_eq!(b.lane.api_legs(), [key(&above, Role::Taker)]);
    b.stop().await;
}

#[tokio::test]
async fn a_row_dated_after_the_read_never_moves_the_watermark() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let tomorrow = row(wallet(0x0c), 1, START.saturating_add(seconds(86_400)));
    b.rows.add(TradeFeed::Full, tomorrow);
    b.start();
    b.polls(2).await;
    let fresh = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&fresh);
    b.polls(3).await;
    assert_eq!(b.lane.api_legs(), [key(&fresh, Role::Taker)]);
    b.stop().await;
}

#[tokio::test]
async fn a_read_cut_short_leaves_the_watermark() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    *lock(&b.rows.failing) = Some(TradeFeed::Taker);
    b.start();
    b.polls(9).await;
    // The taker feed fails while the full feed shows a newer row of another wallet.
    let older = row(wallet(0x0c), 1, START.saturating_sub(seconds(40)));
    b.rows.taker(&older);
    b.rows.add(TradeFeed::Full, row(wallet(0x0d), 2, b.now()));
    b.poll().await;
    assert!(b.lane.api_legs().is_empty());
    assert!(b.stats().failed_reads >= 10, "{:?}", b.stats());
    *lock(&b.rows.failing) = None;
    b.poll().await;
    assert_eq!(b.lane.api_legs(), [key(&older, Role::Taker)]);
    b.stop().await;
}

#[tokio::test]
async fn a_failing_seen_facts_lookup_sends_nothing_until_it_reads_again() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let known = row(wallet(0x0c), 1, START);
    let new = row(wallet(0x0d), 2, START);
    b.seen(&key(&known, Role::Taker), false).await;
    b.rows.taker(&known);
    b.rows.taker(&new);
    *lock(&b.flaky.failing) = true;
    b.start();
    b.polls(3).await;
    assert!(b.lane.api_legs().is_empty());
    assert_eq!(b.stats().failed_reads, 3);
    *lock(&b.flaky.failing) = false;
    b.polls(2).await;
    assert_eq!(b.lane.api_legs(), [key(&new, Role::Taker)]);
    b.stop().await;
}

#[tokio::test]
async fn a_turn_that_finds_the_chain_fresh_before_it_sends_sends_nothing() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let one = row(wallet(0x0c), 1, START);
    b.rows.taker(&one);
    let gate = Arc::new(Gate {
        entered: watch::Sender::new(false),
        open: tokio::sync::Semaphore::new(0),
    });
    let mut entered = gate.entered.subscribe();
    b.start_with(
        LegBuilder::new(
            &ContractRegistry::polygon(),
            Arc::clone(&gate) as Arc<dyn MarketResolver>,
        )
        .unwrap(),
    );
    let due = b.next_poll.unwrap();
    b.clock.advance(POLL);
    let held = tokio::time::timeout(PATIENCE, entered.wait_for(|entered| *entered))
        .await
        .is_ok_and(|held| held.is_ok());
    assert!(held, "the build never asked for markets");
    // Recovery: a provider is fresh, and the chain commits its leg of the key.
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    let leg = key(&one, Role::Taker);
    let hash = BlockHash::from_bytes([0x5c; 32]);
    b.lane
        .seen(
            &leg,
            SeenChange::First(SeenState {
                revision: 0,
                content_hash: ContentHash::of_json(&json!({ "chain": true })),
                block: Some(SeenBlock {
                    number: BlockNumber::new(70_000_030),
                    hash: Some(hash),
                }),
            }),
            b.now(),
        )
        .await;
    gate.open.add_permits(100);
    let (poller, _) = b.poller.as_ref().unwrap();
    let turned = waited(&poller.stats, PATIENCE, |stats| {
        stats.checked_at >= Some(due)
    })
    .await;
    assert!(turned);
    b.next_poll = Some(due.saturating_add(POLL));
    assert!(
        b.lane.api_legs().is_empty(),
        "nothing sent once heads are fresh"
    );
    let seen = b
        .store
        .lookup(std::slice::from_ref(&leg), b.now())
        .await
        .unwrap();
    assert_eq!(
        seen[0].state.block.unwrap().hash,
        Some(hash),
        "the chain's hash kept"
    );
    b.poll().await;
    assert_eq!(b.state(), FailoverState::default());
    assert!(b.lane.api_legs().is_empty());
    b.stop().await;
}

#[tokio::test]
async fn a_failover_leg_of_a_row_over_a_minute_old_at_send_goes_out_delayed() {
    let old_cursor = block(70_000_000, START.saturating_sub(seconds(600)));
    let mut b = Bench::new(trades(), down(Some(old_cursor))).await;
    // Sent at the first turn, 3 s after START.
    let sent_at = START.saturating_add(POLL);
    let late = row(wallet(0x0c), 1, sent_at.saturating_sub(seconds(61)));
    let minute = row(wallet(0x0d), 2, sent_at.saturating_sub(seconds(60)));
    let fresh = row(wallet(0x0e), 3, START);
    for one in [&late, &minute, &fresh] {
        b.rows.taker(one);
    }
    b.start();
    b.poll().await;
    assert_eq!(b.lane.api_legs().len(), 3);
    assert!(delayed(&b.lane, &key(&late, Role::Taker)));
    assert!(!delayed(&b.lane, &key(&minute, Role::Taker)));
    assert!(!delayed(&b.lane, &key(&fresh, Role::Taker)));
    b.stop().await;
}

#[tokio::test]
async fn failover_legs_go_out_delayed_after_five_failed_reads_in_a_row() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    // The full feed fails; taker rows still make legs.
    *lock(&b.rows.failing) = Some(TradeFeed::Full);
    b.start();
    b.polls(3).await;
    let fourth = row(wallet(0x0c), 1, b.now());
    b.rows.taker(&fourth);
    b.poll().await;
    let fifth = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&fifth);
    b.poll().await;
    assert_eq!(b.stats().failed_reads, 5);
    *lock(&b.rows.failing) = None;
    b.poll().await;
    let after = row(wallet(0x0e), 3, b.now());
    b.rows.taker(&after);
    b.poll().await;
    assert_eq!(b.lane.api_legs().len(), 3);
    assert!(
        !delayed(&b.lane, &key(&fourth, Role::Taker)),
        "4 failed reads"
    );
    assert!(
        delayed(&b.lane, &key(&fifth, Role::Taker)),
        "5 failed reads"
    );
    assert!(
        !delayed(&b.lane, &key(&after, Role::Taker)),
        "a whole read since"
    );
    b.stop().await;
}

/// The failover poller's warnings, as a subscriber on the test's thread records them.
struct Recorder(Arc<Mutex<Vec<String>>>);

/// The message of an event.
struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Recorder {
    fn register_callsite(
        &self,
        _metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let metadata = event.metadata();
        if *metadata.level() == tracing::Level::WARN
            && metadata.target() == "polyzing_sources::data_api::failover"
        {
            let mut message = Message(String::new());
            event.record(&mut message);
            lock(&self.0).push(message.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test]
async fn legs_sent_over_two_hours_before_recovery_are_counted_unreconciled_with_one_warning() {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let _recording = tracing::subscriber::set_default(Recorder(Arc::clone(&warnings)));
    let followed = wallet(0x0f);
    let mut b = Bench::new(takers_and(&[followed]), down(Some(cursor()))).await;
    b.start();
    // A 2 h 10 min outage: a taker leg in its first 10 min.
    b.polls(100).await;
    let early = row(wallet(0x0c), 1, b.now());
    b.rows.taker(&early);
    b.poll().await;
    // A followed wallet's maker leg in its last hour: the reconciler can still correct its role.
    b.polls(1_700).await;
    let late = row(followed, 2, b.now());
    b.rows.add(TradeFeed::Full, late.clone());
    b.poll().await;
    b.polls(798).await;
    assert_eq!(b.now(), START.saturating_add(seconds(7_800)));
    assert_eq!(
        b.lane.api_legs(),
        [key(&early, Role::Taker), key(&late, Role::Maker)]
    );
    assert_eq!(
        b.stats().unreconciled_legs,
        0,
        "counted when the episode ends"
    );
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    b.poll().await;
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(b.stats().unreconciled_legs, 1, "{:?}", b.stats());
    let warned = lock(&warnings).clone();
    assert_eq!(warned.len(), 1, "{warned:?}");
    b.polls(3).await;
    assert_eq!(b.stats().unreconciled_legs, 1);
    assert_eq!(lock(&warnings).len(), 1, "one warning per episode");
    b.stop().await;
}

#[tokio::test]
async fn an_episode_under_two_hours_leaves_no_unreconciled_legs_and_no_warning() {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let _recording = tracing::subscriber::set_default(Recorder(Arc::clone(&warnings)));
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    b.start();
    b.rows.taker(&row(wallet(0x0c), 1, START));
    b.polls(2_390).await;
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    b.poll().await;
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(b.lane.api_legs().len(), 1);
    assert_eq!(b.stats().unreconciled_legs, 0);
    assert!(lock(&warnings).is_empty(), "{:?}", lock(&warnings));
    b.stop().await;
}

#[tokio::test]
async fn a_rows_age_for_delayed_is_taken_as_its_leg_is_sent() {
    let old_cursor = block(70_000_000, START.saturating_sub(seconds(600)));
    let mut b = Bench::new(trades(), down(Some(old_cursor))).await;
    // 59 s old when the turn starts at START + 3 s; 61 s old once the market lookup returned.
    let turn_at = START.saturating_add(POLL);
    let one = row(wallet(0x0c), 1, turn_at.saturating_sub(seconds(59)));
    b.rows.taker(&one);
    let gate = Arc::new(Gate {
        entered: watch::Sender::new(false),
        open: tokio::sync::Semaphore::new(0),
    });
    let mut entered = gate.entered.subscribe();
    b.start_with(
        LegBuilder::new(
            &ContractRegistry::polygon(),
            Arc::clone(&gate) as Arc<dyn MarketResolver>,
        )
        .unwrap(),
    );
    let due = b.next_poll.unwrap();
    b.clock.advance(POLL);
    let held = tokio::time::timeout(PATIENCE, entered.wait_for(|entered| *entered))
        .await
        .is_ok_and(|held| held.is_ok());
    assert!(held, "the build never asked for markets");
    b.clock.advance(seconds(2));
    gate.open.add_permits(100);
    let (poller, _) = b.poller.as_ref().unwrap();
    let turned = waited(&poller.stats, PATIENCE, |stats| {
        stats.checked_at >= Some(due)
    })
    .await;
    assert!(turned);
    assert_eq!(b.lane.api_legs(), [key(&one, Role::Taker)]);
    assert!(
        delayed(&b.lane, &key(&one, Role::Taker)),
        "61 s old as it was sent"
    );
    b.stop().await;
}

#[tokio::test]
async fn failed_lookups_on_complete_walks_count_toward_the_failure_streak() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let one = row(wallet(0x0c), 1, START);
    b.rows.taker(&one);
    *lock(&b.flaky.failing) = true;
    b.start();
    b.polls(4).await;
    assert!(b.lane.api_legs().is_empty());
    // A turn with the full feed failing, the taker feed whole and the lookup working again.
    *lock(&b.flaky.failing) = false;
    *lock(&b.rows.failing) = Some(TradeFeed::Full);
    b.poll().await;
    assert_eq!(b.stats().failed_reads, 5);
    assert_eq!(b.lane.api_legs(), [key(&one, Role::Taker)]);
    assert!(
        delayed(&b.lane, &key(&one, Role::Taker)),
        "5 failed reads in a row"
    );
    b.stop().await;
}

#[tokio::test]
async fn unreconciled_legs_are_counted_by_row_time_not_send_time() {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let _recording = tracing::subscriber::set_default(Recorder(Arc::clone(&warnings)));
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    b.start();
    // Published late: at minute 15 the feed shows rows from minutes 5 and 10, and one just after.
    b.polls(300).await;
    assert_eq!(b.now(), START.saturating_add(seconds(900)));
    let minute_five = row(wallet(0x0c), 1, START.saturating_add(seconds(300)));
    let at_the_floor = row(wallet(0x0d), 2, START.saturating_add(seconds(600)));
    let past_the_floor = row(wallet(0x0e), 3, START.saturating_add(seconds(601)));
    for one in [&minute_five, &at_the_floor, &past_the_floor] {
        b.rows.taker(one);
    }
    b.poll().await;
    assert_eq!(b.lane.api_legs().len(), 3);
    // Recovery at the turn at minute 130: the reconciler reads rows after minute 10 only.
    b.polls(2_298).await;
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    b.poll().await;
    assert_eq!(b.now(), START.saturating_add(seconds(7_800)));
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(b.stats().unreconciled_legs, 2, "{:?}", b.stats());
    let warned = lock(&warnings).len();
    assert_eq!(warned, 1);
    b.stop().await;
}

/// Trade volume as rows per 100 s per feed, at pages of 10 rows: the real feeds at pages of
/// 1,000 scaled down a hundredfold, as in U34a's page-budget tests.
#[derive(Clone, Copy, Debug)]
struct Volume {
    taker: i64,
    full: i64,
}

const AVERAGE: Volume = Volume {
    taker: 11,
    full: 50,
};

const FIVE_TIMES: Volume = Volume {
    taker: 55,
    full: 250,
};

const SCALED_PAGE: u16 = 10;

/// Feeds of evenly spaced rows that began 3 h before START, by index cursor, taking each page
/// from the page budget as the Data API client does.
struct Synthetic {
    clock: ManualClock,
    budget: Arc<Budget>,
    volume: Volume,
}

impl Synthetic {
    fn began() -> i64 {
        START.as_millis() - 3 * 3_600_000
    }

    /// Row `index`'s time at `rate` rows per 100 s, in whole seconds.
    fn at(index: i64, rate: i64) -> UtcMillis {
        UtcMillis::from_millis((Self::began() + index * 100_000 / rate) / 1_000 * 1_000)
    }

    /// The taker rows timed after `after` and at or before `through`.
    fn takers_between(&self, after: UtcMillis, through: UtcMillis) -> usize {
        let rate = self.volume.taker;
        let last = (through.as_millis() - Self::began()) * rate / 100_000;
        (0..=last)
            .filter(|index| {
                let at = Self::at(*index, rate);
                after < at && at <= through
            })
            .count()
    }

    fn page(&self, query: &TradesQuery, cursor: Option<&DataCursor>) -> Page<TradeRow> {
        let (rate, offset) = match query.feed {
            TradeFeed::Taker => (self.volume.taker, 0),
            TradeFeed::Full => (self.volume.full, 1_u64 << 40),
        };
        let newest = (self.clock.now().as_millis() - Self::began()) * rate / 100_000;
        let from: i64 = cursor.map_or(newest, |cursor| cursor.as_str().parse().unwrap());
        let size = i64::from(query.limit.get());
        let mut rows = Rows::new();
        rows.parsed = (0..size)
            .map(|back| from - back)
            .filter(|index| *index >= 0)
            .map(|index| {
                let n = u64::try_from(index).unwrap() + offset;
                row(wallet(0xaa), n, Self::at(index, rate))
            })
            .collect();
        let next = (from - size >= 0).then(|| DataCursor::new(&(from - size).to_string()).unwrap());
        Page { rows, next }
    }
}

impl TradePages for Synthetic {
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            self.budget.acquire(&DATA_API, 1).await?;
            self.budget.acquire(&DATA_API_TRADES, 1).await?;
            Ok(self.page(query, cursor))
        })
    }
}

/// An hour of failover at `volume`: the poller reads both feeds every 3 s from an episode that
/// starts at once, every page taken from the real page budget. No read may wait on the budget:
/// on a clock that only moves between turns, a turn that waits never ends. Returns the pages.
async fn an_hour_of_failover(volume: Volume) -> u64 {
    let mut b = Bench::new(trades(), down(Some(block(70_000_000, START)))).await;
    let budget =
        Arc::new(Budget::new(Arc::new(b.clock.clone()), [DATA_API, DATA_API_TRADES]).unwrap());
    let synthetic = Arc::new(Synthetic {
        clock: b.clock.clone(),
        budget: Arc::clone(&budget),
        volume,
    });
    b.feeds = Arc::clone(&synthetic) as Arc<dyn TradePages>;
    let (stop, signal) = stop_signal();
    let poller = failover::spawn(
        FailoverDeps {
            clock: Arc::new(b.clock.clone()),
            health: b.health.subscribe(),
            feeds: Arc::clone(&b.feeds),
            limit: PageLimit::new(SCALED_PAGE).unwrap(),
            store: Arc::clone(&b.store),
            facts: Arc::clone(&b.lane) as Arc<dyn FactSink>,
            interest: b.interest.subscribe(),
            builder: builder(),
        },
        signal,
    );
    b.next_poll = Some(b.now().saturating_add(POLL));
    b.poller = Some((poller, stop));
    let hour = seconds(3_600);
    let turns = hour.as_secs() / POLL.as_secs();
    for _ in 0..turns {
        let due = b.next_poll.unwrap();
        b.clock.advance(POLL);
        let turned = waited(&b.poller.as_ref().unwrap().0.stats, seconds(10), |stats| {
            stats.checked_at >= Some(due)
        })
        .await;
        assert!(
            turned,
            "the turn at {due:?} waited: the page budget did not hold"
        );
        b.next_poll = Some(due.saturating_add(POLL));
    }
    let stats = b.stats();
    assert_eq!(
        (stats.episodes, stats.reads, stats.failed_reads),
        (1, turns, 0),
        "{stats:?}"
    );
    let legs = b.lane.api_legs();
    let unique: BTreeSet<&FactKey> = legs.iter().collect();
    assert_eq!(unique.len(), legs.len(), "no leg sent twice");
    assert_eq!(
        legs.len(),
        synthetic.takers_between(START, b.now()),
        "every taker row after the cursor"
    );
    let trades = budget.spent(&DATA_API_TRADES).unwrap();
    assert_eq!(budget.spent(&DATA_API).unwrap(), trades);
    // 75 pages per 10 s, plus the 75 a full bucket holds at the start.
    let allowed = 75 * (hour.as_secs() / 10) + 75;
    assert!(trades <= allowed, "{volume:?}: {trades} pages");
    b.stop().await;
    trades
}

#[tokio::test]
async fn the_page_budget_holds_for_an_hour_of_the_poller_at_average_volume() {
    let pages = an_hour_of_failover(AVERAGE).await;
    // About 1.5 pages a second, as A §3.4 expects.
    assert!((4_800..=7_200).contains(&pages), "{pages}");
}

#[tokio::test]
async fn the_page_budget_holds_for_an_hour_of_the_poller_at_five_times_volume() {
    an_hour_of_failover(FIVE_TIMES).await;
}

/// The poller beside a real chain task over U31's rig, and U34b's reconciler when asked for.
struct Live {
    rig: Rig,
    interest: watch::Sender<Arc<SourceInterest>>,
    lane: Arc<Lane>,
    feeds: Arc<Feeds>,
    chain: Option<(ChainTask, StopTrigger)>,
    poller: Option<(Failover, StopTrigger)>,
    next_poll: Option<UtcMillis>,
    reconciler: Option<(Reconciler, StopTrigger)>,
    next_turn: Option<UtcMillis>,
    /// Log notifications sent to the chain task.
    sent: u64,
    /// Whether both providers are down.
    down: bool,
}

impl Live {
    async fn new(wanted: SourceInterest) -> Self {
        let rig = Rig::new(wanted.clone()).await;
        rig.clock.advance(seconds(30));
        let shared: Arc<dyn Clock> = Arc::new(rig.clock.clone());
        let lane = Arc::new(Lane::new(Arc::clone(&rig.store), shared));
        Self {
            rig,
            interest: watch::Sender::new(Arc::new(wanted)),
            lane,
            feeds: Arc::new(Feeds::default()),
            chain: None,
            poller: None,
            next_poll: None,
            reconciler: None,
            next_turn: None,
            sent: 0,
            down: false,
        }
    }

    fn shared(&self) -> Arc<dyn Clock> {
        Arc::new(self.rig.clock.clone())
    }

    fn now(&self) -> UtcMillis {
        self.rig.clock.now()
    }

    /// Starts the chain task, lets it subscribe and read a few blocks, then the poller and, when
    /// `reconciling`, the reconciler.
    async fn start(&mut self, reconciling: bool) {
        let shared = self.shared();
        let chain = start_chain(
            &self.rig,
            &self.lane,
            self.interest.subscribe(),
            Box::new(NoLedger),
        )
        .await;
        self.chain = Some(chain);
        self.until("the chain task subscribes", 20, |h| {
            h.rig.hot.subscriptions().iter().any(is_logs)
        })
        .await;
        self.until("a chain cursor", 30, |h| h.cursor().is_some())
            .await;
        let (stop, signal) = stop_signal();
        let poller = failover::spawn(
            FailoverDeps {
                clock: Arc::clone(&shared),
                health: self.chain.as_ref().unwrap().0.health.clone(),
                feeds: Arc::clone(&self.feeds) as Arc<dyn TradePages>,
                limit: PageLimit::MAX,
                store: Arc::clone(&self.rig.store),
                facts: Arc::clone(&self.lane) as Arc<dyn FactSink>,
                interest: self.interest.subscribe(),
                builder: builder(),
            },
            signal,
        );
        self.next_poll = Some(self.now().saturating_add(POLL));
        self.poller = Some((poller, stop));
        if reconciling {
            let (stop, signal) = stop_signal();
            let reconciler = reconcile::spawn(
                ReconcileDeps {
                    clock: shared,
                    feeds: Arc::clone(&self.feeds) as Arc<dyn TradePages>,
                    limit: PageLimit::MAX,
                    store: Arc::clone(&self.rig.store),
                    facts: Arc::clone(&self.lane) as Arc<dyn FactSink>,
                    interest: self.interest.subscribe(),
                    builder: builder(),
                },
                &self.chain.as_ref().unwrap().0,
                signal,
            );
            self.next_turn = Some(self.now().saturating_add(TURN));
            self.reconciler = Some((reconciler, stop));
        }
    }

    async fn stop(&mut self) {
        if let Some((reconciler, stop)) = self.reconciler.take() {
            stop.stop();
            let ended = tokio::time::timeout(PATIENCE, reconciler.task).await;
            assert!(matches!(ended, Ok(Ok(()))), "the reconciler did not stop");
        }
        let (poller, stop) = self.poller.take().unwrap();
        stop.stop();
        let ended = tokio::time::timeout(PATIENCE, poller.task).await;
        assert!(matches!(ended, Ok(Ok(()))), "the poller did not stop");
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
    }

    fn state(&self) -> FailoverState {
        *self.poller.as_ref().unwrap().0.state.borrow()
    }

    fn stats(&self) -> FailoverStats {
        *self.poller.as_ref().unwrap().0.stats.borrow()
    }

    /// The chain cursor, as the engine committed it.
    fn cursor(&self) -> Option<ChainBlock> {
        lock(&self.lane.book).cursor
    }

    fn chain_head(&self) -> Option<BlockNumber> {
        self.chain.as_ref().unwrap().0.stats.borrow().head
    }

    /// One virtual second; waits for the poller's and the reconciler's turns when they fell
    /// due, then for the chain task's checks, and, while a provider is up, until it has read
    /// every log sent and finished its jobs.
    async fn second(&mut self) {
        self.rig.clock.advance(SECOND);
        let now = self.now();
        if let (Some((poller, _)), Some(due)) = (&self.poller, self.next_poll)
            && now >= due
        {
            let turned = waited(&poller.stats, PATIENCE, |stats| {
                stats.checked_at >= Some(due)
            })
            .await;
            assert!(turned, "the poller never turned at {due:?}");
            self.next_poll = Some(due.saturating_add(POLL));
        }
        if let (Some((reconciler, _)), Some(turn)) = (&self.reconciler, self.next_turn)
            && now >= turn
        {
            let turned = waited(&reconciler.stats, PATIENCE, |stats| {
                stats.checked_at >= Some(turn)
            })
            .await;
            assert!(turned, "the reconciler never turned at {turn:?}");
            self.next_turn = Some(turn.saturating_add(TURN));
        }
        let (sent, down) = (self.sent, self.down);
        let settled = waited(&self.chain.as_ref().unwrap().0.stats, PATIENCE, |stats| {
            stats.checked_at >= Some(now) && (down || (stats.logs_read >= sent && stats.jobs == 0))
        })
        .await;
        assert!(settled, "the chain task never settled at {now:?}");
    }

    /// Mines a block with `logs`, announces it and its logs unless both providers are down, and
    /// lets two seconds pass.
    async fn block(&mut self, logs: Vec<Spec>) -> u64 {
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
        if !self.down {
            if self.rig.hot.notify(|params| params[0] == "newHeads", head) > 0 {
                let read = waited(&self.chain.as_ref().unwrap().0.stats, PATIENCE, |stats| {
                    stats.head >= Some(BlockNumber::new(n))
                })
                .await;
                assert!(read, "the chain task never read head {n}");
            }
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

    /// Blocks with no logs until `check` holds, at most `blocks` of them.
    async fn until(&mut self, what: &str, blocks: u32, check: impl Fn(&Self) -> bool) {
        for _ in 0..blocks {
            if check(self) {
                return;
            }
            self.block(Vec::new()).await;
        }
        assert!(check(self), "never: {what}");
    }

    /// Both providers go down: sockets close, every call fails and every subscription is
    /// refused.
    fn outage(&mut self) {
        self.rig.model().down = Down::Both;
        self.down = true;
        for fake in [&self.rig.hot, &self.rig.standby] {
            fake.drop_connections();
        }
    }

    /// The hot provider comes back and carries the heads up to the newest block, then the
    /// standby, as U31's rig brings them back.
    async fn recover(&mut self) {
        {
            let mut model = self.rig.model();
            model.down = Down::Standby;
        }
        self.down = false;
        self.until("the hot provider carries the heads again", 60, |h| {
            h.rig
                .hot
                .subscriptions()
                .iter()
                .any(|params| params[0] == "newHeads")
                && h.chain_head() == Some(BlockNumber::new(h.rig.model().head))
        })
        .await;
        self.rig.model().down = Down::Neither;
    }
}

#[tokio::test]
async fn new_trades_alert_during_a_sustained_outage_of_both_providers() {
    let mut h = Live::new(trades()).await;
    h.start(false).await;
    assert_eq!(h.state(), FailoverState::default());
    let cursor = h.cursor().unwrap();
    h.outage();
    let mut fills = Vec::new();
    for i in 0..30 {
        let fill = Spec::fill(6_001 + i, wallet(0x0c), None, 7, 1_000_000);
        let n = h.block(vec![fill.clone()]).await;
        h.feeds.taker(&row_of(&fill, n, 1_000_000));
        fills.push(fill);
    }
    h.block(Vec::new()).await;
    h.block(Vec::new()).await;
    let episode = h.state().episode.expect("an episode runs");
    assert_eq!(episode.cursor, Some(cursor));
    for fill in &fills {
        assert_eq!(h.lane.alerts(&fill.leg()), 1, "{:?}", h.stats());
    }
    let mut wanted: Vec<FactKey> = fills.iter().map(Spec::leg).collect();
    wanted.sort();
    let mut sent = h.lane.api_legs();
    sent.sort();
    assert_eq!(sent, wanted, "each once");
    assert!(fills.iter().all(|fill| !h.lane.chain_leg(&fill.leg())));
    let stats = h.stats();
    assert_eq!(
        (stats.episodes, stats.legs, stats.waiting),
        (1, 30, 0),
        "{stats:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn recovery_sends_no_duplicate_alerts() {
    let mut h = Live::new(trades()).await;
    h.start(false).await;
    h.outage();
    let fill = Spec::fill(6_101, wallet(0x0c), None, 7, 1_000_000);
    let n = h.block(vec![fill.clone()]).await;
    h.feeds.taker(&row_of(&fill, n, 1_000_000));
    for _ in 0..10 {
        h.block(Vec::new()).await;
    }
    assert_eq!(h.lane.api_legs(), [fill.leg()]);
    h.recover().await;
    h.until("the chain backfills the leg", 60, |h| {
        h.lane.chain_leg(&fill.leg())
    })
    .await;
    h.until("the episode ends", 10, |h| h.state().episode.is_none())
        .await;
    for _ in 0..10 {
        h.block(Vec::new()).await;
    }
    assert_eq!(h.lane.alerts(&fill.leg()), 1, "one alert for the fill");
    assert_eq!(h.lane.api_legs(), [fill.leg()], "no second provisional leg");
    assert_eq!(h.stats().episodes, 1);
    h.stop().await;
}

#[tokio::test]
async fn a_mislabelled_maker_is_retracted_on_recovery_and_the_chain_leg_alerts_once() {
    let followed = wallet(0x0f);
    let mut h = Live::new(following(&[followed])).await;
    h.start(true).await;
    h.outage();
    // The followed wallet takes, but the taker feed lags: its row is in the full feed only, so
    // failover infers a maker.
    let fill = Spec::fill(6_201, followed, None, 7, 1_000_000);
    let n = h.block(vec![fill.clone()]).await;
    h.feeds.add(TradeFeed::Full, row_of(&fill, n, 1_000_000));
    for _ in 0..10 {
        h.block(Vec::new()).await;
    }
    let maker = leg_in(&fill, Role::Maker);
    assert_eq!(h.lane.api_legs(), std::slice::from_ref(&maker));
    assert_eq!(h.lane.alerts(&maker), 1);
    h.recover().await;
    h.until("the mislabelled maker is retracted", 120, |h| {
        !h.lane.retractions(&maker).is_empty()
    })
    .await;
    for _ in 0..10 {
        h.block(Vec::new()).await;
    }
    assert_eq!(h.lane.retractions(&maker), [RetractReason::RoleMismatch]);
    assert_eq!(h.lane.alerts(&fill.leg()), 1, "the chain's taker leg");
    assert!(h.lane.chain_leg(&fill.leg()));
    assert_eq!(h.lane.alerts(&maker), 1);
    assert!(h.state().episode.is_none());
    h.stop().await;
}

/// What the chain task publishes once the CU governor moved S1 off the standby (U27): the hot
/// provider stale and carrying nothing, the standby fresh and carrying the heads, S2, S3 and S4,
/// its newest head received at `head_at`.
fn s1_moved_off(head_at: UtcMillis) -> ChainHealth {
    let mut hot = provider("hot", ProviderRole::Hot, ProviderState::Stale);
    hot.carrying = false;
    let mut standby = provider("standby", ProviderRole::Standby, ProviderState::Fresh);
    standby.carrying = true;
    standby.cu_days_left = Some(9);
    standby.trades_moved_off = true;
    ChainHealth {
        head: Some(block(70_000_100, head_at)),
        head_received_at: Some(head_at),
        cursor: Some(cursor()),
        providers: vec![hot, standby],
        ..ChainHealth::default()
    }
}

/// The chain's own leg of the provisional leg `key` the lane took: what S1's backfill sends once
/// a fresh provider carries S1 again.
fn chain_leg_of(lane: &Lane, key: &FactKey) -> Envelope {
    let mut leg = lock(&lane.book)
        .legs
        .iter()
        .find(|leg| leg.fact_key == *key)
        .unwrap()
        .clone();
    leg.source = polyzing_core::event::envelope::SourceRef::Chain {
        provider: "hot".to_owned(),
    };
    leg.finality = Finality::Pending;
    if let EventKind::TradeLeg(trade) = &mut leg.kind {
        trade.block_hash = Some(BlockHash::from_bytes([0x5d; 32]));
    }
    leg
}

#[tokio::test]
async fn s1_moved_off_a_fresh_standby_is_read_every_three_seconds_until_a_fresh_provider_carries_it()
 {
    let mut b = Bench::new(trades(), s1_moved_off(START)).await;
    let one = row(wallet(0x0c), 1, START);
    b.rows.taker(&one);
    b.start();
    b.poll().await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&one, Role::Taker)],
        "read on the first turn"
    );
    assert_eq!(
        b.state(),
        FailoverState::default(),
        "heads, S2 and S3 still run: no chain-down episode, positions keep their state"
    );
    b.polls(4).await;
    let stats = b.stats();
    assert_eq!(
        (stats.episodes, stats.reads, stats.legs, stats.failed_reads),
        (1, 5, 1, 0),
        "{stats:?}"
    );
    assert_eq!(
        b.rows.pages(),
        5,
        "the taker feed, one page, every 3 s: no followed wallet's row is wanted"
    );
    let two = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&two);
    b.poll().await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&one, Role::Taker), key(&two, Role::Taker)]
    );
    // The hot provider is back and carries S1: the reads stop.
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    b.poll().await;
    let pages = b.rows.pages();
    // S1's backfill brings the chain's legs of the same keys: they alert no second time.
    for sent in [key(&one, Role::Taker), key(&two, Role::Taker)] {
        let chain = chain_leg_of(&b.lane, &sent);
        b.lane.take(FactsItem::Fact(Box::new(chain))).await.unwrap();
        assert!(b.lane.chain_leg(&sent));
        assert_eq!(b.lane.alerts(&sent), 1, "{sent:?}");
    }
    let three = row(wallet(0x0e), 3, b.now());
    b.rows.taker(&three);
    b.polls(3).await;
    assert_eq!(
        b.rows.pages(),
        pages,
        "no reads once a fresh provider carries S1"
    );
    assert_eq!(b.lane.api_legs().len(), 2);
    // Moved off again: the rows the chain has are not sent again.
    b.set_health(s1_moved_off(b.now()));
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [
            key(&one, Role::Taker),
            key(&two, Role::Taker),
            key(&three, Role::Taker)
        ]
    );
    for one in [&one, &two, &three] {
        assert_eq!(b.lane.alerts(&key(one, Role::Taker)), 1);
    }
    assert_eq!(b.stats().episodes, 2);
    assert_eq!(b.state(), FailoverState::default());
    b.stop().await;
}

#[tokio::test]
async fn while_a_fresh_provider_carries_s1_nothing_is_read() {
    // The hot provider fresh and carrying; the standby fresh and carrying after a takeover; and
    // the hot provider carrying S1 again while the standby still shows it moved off, as in a
    // fail-back.
    let hot = health(ProviderState::Fresh, Some(START), Some(cursor()));
    let mut taken_over = s1_moved_off(START);
    taken_over.providers[1].trades_moved_off = false;
    let mut failing_back = s1_moved_off(START);
    failing_back.providers[0].state = ProviderState::Fresh;
    failing_back.providers[0].carrying = true;
    for carried in [hot, taken_over, failing_back] {
        let mut b = Bench::new(takers_and(&[wallet(0x0f)]), carried.clone()).await;
        b.rows.taker(&row(wallet(0x0c), 1, START));
        b.start();
        b.polls(5).await;
        assert_eq!(b.rows.pages(), 0, "{carried:?}");
        assert!(b.lane.api_legs().is_empty());
        assert_eq!(b.state(), FailoverState::default());
        assert_eq!(b.stats().episodes, 0);
        b.stop().await;
    }
}

#[tokio::test]
async fn with_s1_moved_off_followed_wallets_stay_on_the_chain() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(takers_and(&[followed]), s1_moved_off(START)).await;
    let other = row(wallet(0x0c), 1, START);
    let made = row(followed, 2, START);
    b.rows.taker(&other);
    b.rows.add(TradeFeed::Full, made.clone());
    b.start();
    b.polls(3).await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&other, Role::Taker)],
        "S1's taker legs only: S2 still carries the followed wallet's maker fill"
    );
    assert_eq!(b.lane.alerts(&key(&made, Role::Maker)), 0);
    b.stop().await;
}

#[tokio::test]
async fn with_s1_moved_off_and_no_taker_rule_nothing_is_read() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(following(&[followed]), s1_moved_off(START)).await;
    b.rows.taker(&row(followed, 1, START));
    b.start();
    b.polls(5).await;
    assert_eq!(b.rows.pages(), 0);
    assert!(b.lane.api_legs().is_empty());
    assert_eq!(b.stats().episodes, 0);
    b.stop().await;
}

#[tokio::test]
async fn a_chain_down_episode_ends_into_s1_reads_when_the_standby_returns_without_s1() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let during = row(wallet(0x0c), 1, START);
    b.rows.taker(&during);
    b.start();
    b.poll().await;
    assert!(b.state().episode.is_some());
    assert_eq!(b.lane.api_legs(), [key(&during, Role::Taker)]);
    // The standby is fresh again, with S1 moved off it.
    b.set_health(s1_moved_off(b.now()));
    b.poll().await;
    assert_eq!(
        b.state(),
        FailoverState::default(),
        "the chain-down episode ends"
    );
    let after = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&after);
    b.poll().await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&during, Role::Taker), key(&after, Role::Taker)],
        "S1 is still read, and nothing goes out twice"
    );
    assert_eq!(b.stats().episodes, 2);
    // Then every provider goes stale: after 10 s, a chain-down episode again.
    let since = b.now();
    let mut stale = s1_moved_off(since);
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    let late = row(wallet(0x0e), 3, b.now());
    b.rows.taker(&late);
    b.poll().await;
    assert!(b.state().episode.is_none(), "3 s without a head");
    assert_eq!(
        b.lane.api_legs().len(),
        3,
        "S1 is read while no fresh provider carries it"
    );
    b.polls(3).await;
    let episode = b.state().episode.expect("a chain-down episode");
    assert!(episode.started_at >= since.saturating_add(STALE_FOR));
    assert_eq!(b.stats().episodes, 3);
    assert_eq!(b.lane.api_legs().len(), 3);
    b.stop().await;
}

#[tokio::test]
async fn s1_only_reads_leave_the_full_feed_alone() {
    let mut b = Bench::new(trades(), s1_moved_off(START)).await;
    *lock(&b.rows.failing) = Some(TradeFeed::Full);
    let one = row(wallet(0x0c), 1, START);
    b.rows.taker(&one);
    b.start();
    b.polls(6).await;
    let stats = b.stats();
    assert_eq!(
        (stats.reads, stats.failed_reads, stats.legs),
        (6, 0, 1),
        "a failing full feed is never asked: {stats:?}"
    );
    assert_eq!(b.rows.pages(), 6);
    assert_eq!(b.lane.api_legs(), [key(&one, Role::Taker)]);
    assert!(!delayed(&b.lane, &key(&one, Role::Taker)));
    b.stop().await;
}

#[tokio::test]
async fn a_hand_over_between_chain_down_and_s1_only_sends_no_leg_twice() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(takers_and(&[followed]), down(Some(cursor()))).await;
    // The engine takes legs but commits none, so only the poller's own memory stops a repeat.
    *lock(&b.lane.lagging) = true;
    let early = row(wallet(0x0c), 1, START);
    b.rows.taker(&early);
    b.start();
    b.polls(2).await;
    assert!(b.state().episode.is_some());
    assert_eq!(b.lane.api_legs(), [key(&early, Role::Taker)]);
    // Fresh heads, without S1: the chain-down episode hands over to S1-only reads.
    b.set_health(s1_moved_off(b.now()));
    // A taker row the API publishes late, timed before the hand-over, after the watermark.
    let late = row(wallet(0x0d), 2, b.now().saturating_sub(seconds(5)));
    b.rows.taker(&late);
    b.polls(2).await;
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(
        b.lane.api_legs(),
        [key(&early, Role::Taker), key(&late, Role::Taker)]
    );
    // Every provider goes stale: S1-only reads go on, then hand over to a chain-down episode,
    // where a followed wallet's maker row becomes wanted.
    let since = b.now();
    let mut stale = s1_moved_off(since);
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    let made = row(followed, 3, b.now());
    b.rows.add(TradeFeed::Full, made.clone());
    b.polls(3).await;
    assert!(b.state().episode.is_none(), "9 s without a head");
    assert_eq!(b.lane.api_legs().len(), 2, "S2 had the maker row");
    b.poll().await;
    let episode = b.state().episode.expect("a chain-down episode");
    assert!(episode.started_at >= since.saturating_add(STALE_FOR));
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [
            key(&early, Role::Taker),
            key(&late, Role::Taker),
            key(&made, Role::Maker)
        ]
    );
    for sent in [
        key(&early, Role::Taker),
        key(&late, Role::Taker),
        key(&made, Role::Maker),
    ] {
        assert_eq!(b.lane.alerts(&sent), 1, "{sent:?}");
    }
    let stats = b.stats();
    assert_eq!((stats.episodes, stats.legs), (3, 3), "{stats:?}");
    b.stop().await;
}

#[tokio::test]
async fn an_s1_only_episode_ends_when_no_taker_rule_is_left() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(trades(), s1_moved_off(START)).await;
    b.start();
    b.poll().await;
    assert_eq!((b.stats().episodes, b.stats().reads), (1, 1));
    b.interest.send_replace(Arc::new(following(&[followed])));
    b.polls(3).await;
    assert_eq!(b.stats().reads, 1, "S2 carries the followed wallet");
    b.interest.send_replace(Arc::new(trades()));
    b.poll().await;
    let stats = b.stats();
    assert_eq!(
        (stats.episodes, stats.reads),
        (2, 2),
        "the first ended with its rule: {stats:?}"
    );
    b.stop().await;
}

#[tokio::test]
async fn an_s1_only_turn_that_finds_s1_carried_again_before_it_sends_sends_nothing() {
    let mut b = Bench::new(trades(), s1_moved_off(START)).await;
    let one = row(wallet(0x0c), 1, START);
    b.rows.taker(&one);
    let gate = Arc::new(Gate {
        entered: watch::Sender::new(false),
        open: tokio::sync::Semaphore::new(0),
    });
    let mut entered = gate.entered.subscribe();
    b.start_with(
        LegBuilder::new(
            &ContractRegistry::polygon(),
            Arc::clone(&gate) as Arc<dyn MarketResolver>,
        )
        .unwrap(),
    );
    let due = b.next_poll.unwrap();
    b.clock.advance(POLL);
    let held = tokio::time::timeout(PATIENCE, entered.wait_for(|entered| *entered))
        .await
        .is_ok_and(|held| held.is_ok());
    assert!(held, "the build never asked for markets");
    // The hot provider carries S1 again while the turn builds.
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    gate.open.add_permits(100);
    let (poller, _) = b.poller.as_ref().unwrap();
    let turned = waited(&poller.stats, PATIENCE, |stats| {
        stats.checked_at >= Some(due)
    })
    .await;
    assert!(turned);
    b.next_poll = Some(due.saturating_add(POLL));
    assert!(b.lane.api_legs().is_empty(), "S1 is the chain's again");
    let pages = b.rows.pages();
    b.polls(2).await;
    assert_eq!(b.rows.pages(), pages);
    assert!(b.lane.api_legs().is_empty());
    b.stop().await;
}

#[tokio::test]
async fn a_stopped_poller_counts_its_episodes_exposure_once_and_reads_no_more() {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let _recording = tracing::subscriber::set_default(Recorder(Arc::clone(&warnings)));
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let early = row(wallet(0x0c), 1, START);
    b.rows.taker(&early);
    b.start();
    b.polls(2).await;
    assert_eq!(b.lane.api_legs(), [key(&early, Role::Taker)]);
    // The outage outlasts the reconciler's reach of the leg's row.
    b.polls(2_400).await;
    assert!(b.state().episode.is_some());
    assert_eq!(
        b.stats().unreconciled_legs,
        0,
        "counted when the episode ends"
    );
    assert!(lock(&warnings).is_empty());
    let stats = b.poller.as_ref().unwrap().0.stats.clone();
    let state = b.poller.as_ref().unwrap().0.state.clone();
    let pages = b.rows.pages();
    b.stop().await;
    assert_eq!(stats.borrow().unreconciled_legs, 1, "{:?}", *stats.borrow());
    assert_eq!(*state.borrow(), FailoverState::default());
    assert_eq!(lock(&warnings).len(), 1, "{:?}", lock(&warnings));
    b.clock.advance(seconds(30));
    tokio::task::yield_now().await;
    assert_eq!(b.rows.pages(), pages, "no read after the stop");
}

/// A market resolver that lets builds through while `open`, counting in `entered` the builds
/// that asked.
struct Valve {
    open: watch::Sender<bool>,
    entered: watch::Sender<u32>,
}

impl MarketResolver for Valve {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(async move {
            self.entered.send_modify(|entered| *entered += 1);
            let mut open = self.open.subscribe();
            let opened = open.wait_for(|open| *open).await.is_ok();
            assert!(opened, "the valve was dropped");
            vec![MarketLink::Unknown; tokens.len()]
        })
    }
}

#[tokio::test]
async fn a_stop_that_cuts_a_turn_short_still_ends_the_episode_and_counts_its_exposure() {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let _recording = tracing::subscriber::set_default(Recorder(Arc::clone(&warnings)));
    let valve = Arc::new(Valve {
        open: watch::Sender::new(true),
        entered: watch::Sender::new(0),
    });
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    let early = row(wallet(0x0c), 1, START);
    b.rows.taker(&early);
    b.start_with(
        LegBuilder::new(
            &ContractRegistry::polygon(),
            Arc::clone(&valve) as Arc<dyn MarketResolver>,
        )
        .unwrap(),
    );
    b.polls(2).await;
    assert_eq!(b.lane.api_legs(), [key(&early, Role::Taker)]);
    // The outage outlasts the reconciler's reach of the leg's row.
    b.polls(2_400).await;
    assert!(b.state().episode.is_some());
    // The next turn's build waits on its market lookup when the stop comes.
    valve.open.send_replace(false);
    let entered = *valve.entered.borrow();
    b.rows.taker(&row(wallet(0x0d), 2, b.now()));
    b.clock.advance(POLL);
    let mut asked = valve.entered.subscribe();
    let held = tokio::time::timeout(PATIENCE, asked.wait_for(|asked| *asked > entered))
        .await
        .is_ok_and(|held| held.is_ok());
    assert!(held, "the turn never reached its build");
    let stats = b.poller.as_ref().unwrap().0.stats.clone();
    let state = b.poller.as_ref().unwrap().0.state.clone();
    let pages = b.rows.pages();
    b.stop().await;
    assert_eq!(stats.borrow().unreconciled_legs, 1, "{:?}", *stats.borrow());
    assert_eq!(*state.borrow(), FailoverState::default());
    assert_eq!(lock(&warnings).len(), 1, "{:?}", lock(&warnings));
    valve.open.send_replace(true);
    b.clock.advance(seconds(30));
    tokio::task::yield_now().await;
    assert_eq!(b.rows.pages(), pages, "no read after the stop");
    assert_eq!(b.lane.api_legs().len(), 1);
}

#[tokio::test]
async fn widening_to_chain_down_reads_a_followed_makers_row_the_taker_reads_passed() {
    let followed = wallet(0x0f);
    // The cursor stays at START - 60 s throughout: finality stalls while heads arrive.
    let mut b = Bench::new(takers_and(&[followed]), s1_moved_off(START)).await;
    *lock(&b.lane.lagging) = true;
    let first = row(wallet(0x0c), 1, START);
    let made = row(followed, 2, START.saturating_add(seconds(3)));
    b.rows.taker(&first);
    b.rows.add(TradeFeed::Full, made.clone());
    b.start();
    // Over a minute of taker traffic: the watermark passes the maker's row.
    b.polls(30).await;
    let later = row(wallet(0x0d), 3, b.now());
    b.rows.taker(&later);
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&first, Role::Taker), key(&later, Role::Taker)],
        "S2 carries the maker's fill while heads arrive"
    );
    // Every provider goes stale: after 10 s the reads widen to a chain-down episode.
    let mut stale = s1_moved_off(b.now());
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    b.polls(4).await;
    assert!(b.state().episode.is_some());
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [
            key(&first, Role::Taker),
            key(&later, Role::Taker),
            key(&made, Role::Maker)
        ],
        "the maker once, no taker again"
    );
    for sent in [
        key(&first, Role::Taker),
        key(&later, Role::Taker),
        key(&made, Role::Maker),
    ] {
        assert_eq!(b.lane.alerts(&sent), 1, "{sent:?}");
    }
    b.stop().await;
}

#[tokio::test]
async fn a_chain_down_turn_cut_short_by_fresh_heads_leaves_its_unsent_rows_to_s1_reads() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    b.clock.advance(seconds(100));
    // Over a minute apart: a whole read would move the watermark past the older one.
    let older = row(wallet(0x0c), 1, START);
    let newer = row(wallet(0x0d), 2, START.saturating_add(seconds(95)));
    b.rows.taker(&older);
    b.rows.taker(&newer);
    let gate = Arc::new(Gate {
        entered: watch::Sender::new(false),
        open: tokio::sync::Semaphore::new(0),
    });
    let mut entered = gate.entered.subscribe();
    b.start_with(
        LegBuilder::new(
            &ContractRegistry::polygon(),
            Arc::clone(&gate) as Arc<dyn MarketResolver>,
        )
        .unwrap(),
    );
    let due = b.next_poll.unwrap();
    b.clock.advance(POLL);
    let held = tokio::time::timeout(PATIENCE, entered.wait_for(|entered| *entered))
        .await
        .is_ok_and(|held| held.is_ok());
    assert!(held, "the build never asked for markets");
    // The standby is fresh again before the legs go out, with S1 moved off it.
    b.set_health(s1_moved_off(b.now()));
    gate.open.add_permits(100);
    let (poller, _) = b.poller.as_ref().unwrap();
    let turned = waited(&poller.stats, PATIENCE, |stats| {
        stats.checked_at >= Some(due)
    })
    .await;
    assert!(turned);
    b.next_poll = Some(due.saturating_add(POLL));
    assert!(b.lane.api_legs().is_empty());
    b.polls(2).await;
    let mut sent = b.lane.api_legs();
    sent.sort();
    let mut wanted = vec![key(&older, Role::Taker), key(&newer, Role::Taker)];
    wanted.sort();
    assert_eq!(sent, wanted, "both, once, from the S1 reads");
    b.stop().await;
}

#[tokio::test]
async fn narrowing_to_s1_keeps_the_watermark() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    // The engine takes legs but commits none: a read from the cursor again would repeat them.
    *lock(&b.lane.lagging) = true;
    b.clock.advance(seconds(100));
    let older = row(wallet(0x0c), 1, START);
    let newer = row(wallet(0x0d), 2, START.saturating_add(seconds(95)));
    b.rows.taker(&older);
    b.rows.taker(&newer);
    b.start();
    b.polls(2).await;
    assert_eq!(b.lane.api_legs().len(), 2);
    b.set_health(s1_moved_off(b.now()));
    b.polls(3).await;
    assert_eq!(b.state(), FailoverState::default());
    assert_eq!(b.stats().reads, 5);
    let mut sent = b.lane.api_legs();
    sent.sort();
    let mut wanted = vec![key(&older, Role::Taker), key(&newer, Role::Taker)];
    wanted.sort();
    assert_eq!(sent, wanted, "nothing read again from the cursor");
    b.stop().await;
}

#[tokio::test]
async fn narrowing_to_s1_adopts_a_newer_cursor_and_leaves_rows_at_it_to_the_reconciler() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    b.start();
    b.poll().await;
    assert_eq!(b.state().episode.unwrap().cursor, Some(cursor()));
    let adopted = block(70_000_050, START);
    let mut moved = s1_moved_off(b.now());
    moved.cursor = Some(adopted);
    b.set_health(moved);
    let at = row(wallet(0x0c), 1, adopted.time);
    let after = row(wallet(0x0d), 2, adopted.time.saturating_add(SECOND));
    b.rows.taker(&at);
    b.rows.taker(&after);
    b.polls(2).await;
    assert_eq!(b.lane.api_legs(), [key(&after, Role::Taker)]);
    let block = traded(&lock(&b.lane.book).legs[0]).block;
    assert_eq!(block, adopted.number, "referenced at the adopted cursor");
    b.stop().await;
}

#[tokio::test]
async fn a_chain_down_leg_is_not_sent_again_after_narrowing_and_widening() {
    let mut b = Bench::new(trades(), down(Some(cursor()))).await;
    *lock(&b.lane.lagging) = true;
    let early = row(wallet(0x0c), 1, START);
    b.rows.taker(&early);
    b.start();
    b.polls(2).await;
    assert!(b.state().episode.is_some());
    assert_eq!(b.lane.api_legs(), [key(&early, Role::Taker)]);
    b.polls(25).await;
    let later = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&later);
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&early, Role::Taker), key(&later, Role::Taker)]
    );
    b.set_health(s1_moved_off(b.now()));
    b.polls(2).await;
    assert_eq!(b.state(), FailoverState::default());
    let mut stale = s1_moved_off(b.now());
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    b.polls(6).await;
    assert!(b.state().episode.is_some());
    assert_eq!(
        b.lane.api_legs(),
        [key(&early, Role::Taker), key(&later, Role::Taker)],
        "no leg twice"
    );
    b.stop().await;
}

#[tokio::test]
async fn an_s1_leg_is_not_sent_again_after_widening_narrowing_and_widening() {
    let mut b = Bench::new(trades(), s1_moved_off(START)).await;
    *lock(&b.lane.lagging) = true;
    let first = row(wallet(0x0c), 1, START);
    b.rows.taker(&first);
    b.start();
    b.polls(2).await;
    assert_eq!(b.lane.api_legs(), [key(&first, Role::Taker)]);
    let mut stale = s1_moved_off(b.now());
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    b.polls(4).await;
    assert!(b.state().episode.is_some());
    b.polls(20).await;
    let later = row(wallet(0x0d), 2, b.now());
    b.rows.taker(&later);
    b.polls(2).await;
    assert_eq!(
        b.lane.api_legs(),
        [key(&first, Role::Taker), key(&later, Role::Taker)]
    );
    b.set_health(s1_moved_off(b.now()));
    b.polls(2).await;
    assert_eq!(b.state(), FailoverState::default());
    let mut stale = s1_moved_off(b.now());
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    b.polls(6).await;
    assert!(b.state().episode.is_some());
    assert_eq!(
        b.lane.api_legs(),
        [key(&first, Role::Taker), key(&later, Role::Taker)],
        "no leg twice"
    );
    b.stop().await;
}

#[tokio::test]
async fn chain_down_then_s1_then_chain_down_sends_each_key_once_and_a_new_maker_once() {
    let followed = wallet(0x0f);
    let mut b = Bench::new(takers_and(&[followed]), down(Some(cursor()))).await;
    *lock(&b.lane.lagging) = true;
    b.clock.advance(seconds(45));
    // 10 s and 100 s after the cursor: a whole read moves the watermark past the first.
    let near = row(wallet(0x0c), 1, cursor().time.saturating_add(seconds(10)));
    let far = row(wallet(0x0d), 2, cursor().time.saturating_add(seconds(100)));
    b.rows.taker(&near);
    b.rows.taker(&far);
    b.start();
    b.polls(2).await;
    assert!(b.state().episode.is_some());
    b.set_health(s1_moved_off(b.now()));
    b.polls(2).await;
    assert_eq!(b.state(), FailoverState::default());
    let made = row(followed, 3, b.now());
    b.rows.add(TradeFeed::Full, made.clone());
    let mut stale = s1_moved_off(b.now());
    stale.providers[1].state = ProviderState::Stale;
    b.set_health(stale);
    b.polls(6).await;
    assert!(b.state().episode.is_some());
    let mut sent = b.lane.api_legs();
    sent.sort();
    let mut wanted = vec![
        key(&near, Role::Taker),
        key(&far, Role::Taker),
        key(&made, Role::Maker),
    ];
    wanted.sort();
    assert_eq!(sent, wanted, "each key once");
    b.stop().await;
}

#[tokio::test]
async fn a_stop_ready_with_a_tick_wins_and_nothing_is_read() {
    // Either order is possible without a bias: twenty runs all stopping first rule chance out.
    for run in 0..20 {
        let mut b = Bench::new(trades(), down(Some(cursor()))).await;
        b.rows.taker(&row(wallet(0x0c), 1, START));
        b.start();
        b.clock.advance(POLL);
        let (poller, stop) = b.poller.take().unwrap();
        let stats = poller.stats.clone();
        stop.stop();
        let ended = tokio::time::timeout(PATIENCE, poller.task).await;
        assert!(
            matches!(ended, Ok(Ok(()))),
            "run {run}: the poller did not stop"
        );
        assert_eq!(b.rows.pages(), 0, "run {run}: read after the stop");
        assert_eq!(stats.borrow().reads, 0, "run {run}");
    }
}

/// The failover part on `board`.
fn failover_part(board: &HealthBoard) -> Option<PartHealth> {
    match board.source_health() {
        SourceHealth::Running(parts) => parts
            .into_iter()
            .find(|part| part.part == polyzing_core::seams::SourcePart::Failover),
        SourceHealth::NotConfigured => None,
    }
}

#[tokio::test]
async fn health_says_the_failover_reads_s1_exactly_while_the_poller_does() {
    let mut b = Bench::new(trades(), s1_moved_off(START)).await;
    let (_stats, stats) = watch::channel(ChainStats::default());
    let (_reports, reports) = watch::channel(BTreeMap::new());
    let (stop, signal) = stop_signal();
    let monitor = health::spawn(
        HealthDeps {
            clock: Arc::new(b.clock.clone()),
            store: Arc::clone(&b.store),
            facts: Arc::clone(&b.lane) as Arc<dyn FactSink>,
            interest: b.interest.subscribe(),
            off: BTreeSet::new(),
            chain: Some(ChainWatches {
                health: b.health.subscribe(),
                stats,
            }),
            reconciler: None,
            reports,
        },
        signal,
    );
    b.start();
    let mut turns = 0;
    loop {
        b.poll().await;
        turns += 1;
        tokio::task::yield_now().await;
        let part = failover_part(&monitor.board);
        if part.as_ref().is_some_and(|part| {
            part.state == PartState::Degraded
                && part
                    .last_error
                    .as_deref()
                    .is_some_and(|note| note.contains("reads trades every 3 s"))
        }) {
            break;
        }
        assert!(turns < 5, "health never said the S1 reads: {part:?}");
    }
    assert!(b.stats().reads >= 1);
    // The hot provider carries S1 again: the poller stops reading, and the line says so.
    b.set_health(health(ProviderState::Fresh, Some(b.now()), Some(cursor())));
    let mut turns = 0;
    loop {
        b.poll().await;
        turns += 1;
        tokio::task::yield_now().await;
        let part = failover_part(&monitor.board);
        if part
            .as_ref()
            .is_some_and(|part| part.state == PartState::Healthy)
        {
            break;
        }
        assert!(turns < 5, "health never stood by again: {part:?}");
    }
    let reads = b.stats().reads;
    b.polls(2).await;
    assert_eq!(b.stats().reads, reads, "no reads while it stands by");
    b.stop().await;
    stop.stop();
    let ended = tokio::time::timeout(PATIENCE, monitor.task).await;
    assert!(ended.is_ok(), "the health monitor did not stop");
}
