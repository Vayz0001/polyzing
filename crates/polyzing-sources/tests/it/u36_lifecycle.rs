//! U36 (milestone 2): market lifecycle: no re-emission after restart or startup sync, one listing
//! per market, disputes, unknown statuses.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{EventKind, MarketRef, MarketStage, MarketStageKind, Tag};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ConfigRevision, ProtocolVersion, RuleId, RuleVersion,
    StateGeneration, TokenId, TxHash,
};
use polyzing_core::rules::ast::{OnUnknown, ResolutionStage};
use polyzing_core::rules::compile::{
    CompiledFrequency, CompiledRule, CompiledSeverity, CompiledTrigger, FireMode, Selector,
};
use polyzing_core::rules::firing::{FiringState, Gate, GateTimes, Matched, Overlay};
use polyzing_core::rules::index::{CompiledSet, RuleMode, Scratch, SetRule};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::rules::policy::PolicySnapshot;
use polyzing_core::seams::{
    ChainBlock, ChainFilter, CursorKey, EngineStopped, FactSink, FactsItem, GammaOrder, MarketHit,
    MarketQuery, MarketSlug, OutcomeHit, SourceCursor, StopTrigger, stop_signal,
};
use polyzing_core::severity::Severity;
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::{ChainResolution, PayoutNumerator};
use polyzing_sources::clob::MarketHint;
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::data_api::resolutions::{POLL_EVERY, Polls, ResolutionsPoller};
use polyzing_sources::data_api::tokens::TokenResolver;
use polyzing_sources::data_api::types::{ParseNotes, parse_resolutions};
use polyzing_sources::gamma::catalogue::{Catalogue, POLL_EVERY as CATALOGUE_EVERY};
use polyzing_sources::gamma::client::GammaClient;
use polyzing_sources::lifecycle::{LOOKUP_RETRY, Lifecycle, LifecycleDeps, UNTAGGED_HOLD};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::markets::{CatalogueMarket, MarketStore, SourceCursors, TokenEntry};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{Notify, Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use url::Url;

use crate::common::Lane;

const START: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);
const EMPTY_PAGE: &[u8] = br#"{"markets":[],"next_cursor":null}"#;

fn ok(body: &[u8]) -> Reply {
    Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: body.to_vec(),
    }
}

fn param<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn condition(n: u8) -> ConditionId {
    ConditionId::from_bytes([n; 32])
}

fn token(n: u8) -> TokenId {
    let mut bytes = [0_u8; 32];
    bytes[0] = 0x9a;
    bytes[31] = n;
    TokenId::from_be_bytes(bytes)
}

fn at(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(START.as_millis() + seconds * 1_000)
}

#[cfg(test)]
fn iso(at: UtcMillis) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.as_millis()) * 1_000_000)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}

/// A v1 Gamma market `n`, tagged politics, created and updated at `created`.
#[cfg(test)]
fn gamma_market(n: u8, created: UtcMillis) -> Value {
    let tokens = [
        token(n.wrapping_mul(2)),
        token(n.wrapping_mul(2).wrapping_add(1)),
    ]
    .map(|token| token.to_string());
    json!({
        "id": n.to_string(),
        "question": format!("Gamma market {n}?"),
        "conditionId": condition(n).to_string(),
        "version": "v1",
        "closed": false,
        "createdAt": iso(created),
        "updatedAt": iso(created),
        "slug": format!("gamma-market-{n}"),
        "outcomes": "[\"Yes\",\"No\"]",
        "clobTokenIds": serde_json::to_string(&tokens).unwrap(),
        "tags": [{"id": "2", "slug": "politics", "label": "Politics"}],
    })
}

/// `market` closed at `closed`.
fn closed_market(n: u8, closed: UtcMillis) -> Value {
    let mut market = gamma_market(n, closed);
    market["closed"] = json!(true);
    market["closedTime"] = json!(iso(closed));
    market
}

#[cfg(test)]
fn page(markets: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({"markets": markets, "next_cursor": null})).unwrap()
}

/// The market every `closedTime` read starts with, closed a second after the read, so each
/// round moves that ordering's watermark: the last item a round sends.
const PACER: u8 = 0xee;

/// A `/v2/resolutions` row.
fn resolution(n: u8, status: &str) -> Value {
    json!({
        "condition_id": condition(n).to_string(),
        "status": status,
        "was_disputed": status == "disputed",
        "proposed_price": 1,
    })
}

#[cfg(test)]
fn politics() -> Vec<Tag> {
    vec!["politics".parse().unwrap()]
}

/// What rules need: lifecycle rules, and resolution rules on `watched`.
fn interest(watched: &[ConditionId]) -> Arc<SourceInterest> {
    Arc::new(SourceInterest {
        parts: BTreeSet::from([
            SourcePart::Lifecycle,
            SourcePart::Resolutions,
            SourcePart::Catalogue,
        ]),
        markets: watched.iter().map(|condition| (*condition, 1)).collect(),
        ..SourceInterest::default()
    })
}

/// A store, fakes of both APIs and a clock that moves only when told.
struct World {
    clock: ManualClock,
    shared: Arc<dyn Clock>,
    _dir: TempDir,
    path: PathBuf,
    store: Arc<SqliteStore>,
    data: FakeDataApi,
    gamma: FakeGamma,
    budget: Arc<Budget>,
}

/// One running lifecycle with its catalogue, poller and channels.
struct Running {
    lane: Arc<Lane>,
    lifecycle: Lifecycle,
    catalogue: Catalogue,
    poller: ResolutionsPoller,
    hints: broadcast::Sender<MarketHint>,
    chain: broadcast::Sender<ChainResolution>,
    interest: watch::Sender<Arc<SourceInterest>>,
    stop: StopTrigger,
    task: JoinHandle<()>,
}

#[cfg(test)]
impl Running {
    /// The facts sent, but the [`PACER`]'s.
    fn facts(&self) -> Vec<Envelope> {
        let pacer = FactKey::market_stage(condition(PACER), MarketStageKind::Closed, 0);
        self.lane
            .facts()
            .into_iter()
            .filter(|envelope| envelope.fact_key != pacer)
            .collect()
    }

    fn fact_keys(&self) -> Vec<FactKey> {
        self.facts()
            .into_iter()
            .map(|envelope| envelope.fact_key)
            .collect()
    }

    /// How many catalogue rounds have ended: each ends with a `closedTime` watermark.
    fn rounds(&self) -> usize {
        self.lane
            .watermarks()
            .iter()
            .filter(|(order, _)| *order == GammaOrder::ClosedTime)
            .count()
    }

    /// Waits for the round after the `rounds` that had ended.
    async fn round_ends(&self, rounds: usize) {
        let mut items = self.lane.items.subscribe();
        within_a_while(items.wait_for(|_| self.rounds() > rounds))
            .await
            .unwrap();
    }

    async fn stop(self) {
        self.stop.stop();
        within_a_while(self.task).await.unwrap();
    }
}

#[cfg(test)]
impl World {
    async fn new() -> Self {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let store = Arc::new(SqliteStore::open(&path, Arc::clone(&shared)).await.unwrap());
        let gamma = FakeGamma::spawn().await.unwrap();
        gamma.set_resets(false);
        gamma.on("/markets/keyset", |_| ok(EMPTY_PAGE));
        let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
        let budget = Arc::new(Budget::new(Arc::clone(&shared), families).unwrap());
        Self {
            clock,
            shared,
            _dir: dir,
            path,
            store,
            data: FakeDataApi::spawn().await.unwrap(),
            gamma,
            budget,
        }
    }

    /// Closes the store and opens it again, as a restart would.
    async fn restart(&mut self) {
        self.store.close().await.unwrap();
        self.store = Arc::new(
            SqliteStore::open(&self.path, Arc::clone(&self.shared))
                .await
                .unwrap(),
        );
    }

    fn http(&self) -> HttpClient {
        HttpClient::new(ClientKind::Polymarket, Arc::clone(&self.shared)).unwrap()
    }

    fn api(&self) -> DataApiClient {
        DataApiClient::new(
            self.http(),
            Url::parse(&self.data.origin()).unwrap(),
            Arc::clone(&self.budget),
            Arc::clone(&self.shared),
        )
        .unwrap()
    }

    /// Commits `cursor` as the engine would.
    async fn commit_cursor(&self, cursor: SourceCursor) {
        let batch = Batch {
            items: vec![BatchItem::SourceCursor(cursor)],
            lane: BatchLane::Facts,
        };
        self.store.commit_batch(batch).await.unwrap();
    }

    /// Stores each of `markets` in the catalogue, open and tagged politics, as an earlier run
    /// left it.
    async fn catalogue(&self, markets: &[u8]) {
        self.catalogue_as(markets, false).await;
    }

    /// [`World::catalogue`], closed when `closed`.
    async fn catalogue_as(&self, markets: &[u8], closed: bool) {
        let entries = markets
            .iter()
            .map(|n| CatalogueMarket {
                condition_id: condition(*n),
                question: format!("Gamma market {n}?"),
                slug: None,
                outcomes: ["Yes", "No"]
                    .into_iter()
                    .zip([n.wrapping_mul(2), n.wrapping_mul(2).wrapping_add(1)])
                    .map(|(label, n)| OutcomeHit {
                        label: label.to_owned(),
                        token: token(n),
                    })
                    .collect(),
                tags: politics(),
                end_date: None,
                protocol: ProtocolVersion::CtfV1,
                closed,
                updated_at: START,
            })
            .collect();
        self.store.upsert_markets(entries, START).await.unwrap();
    }

    /// The stage cursor the store holds for market `n`.
    async fn stored_stage(&self, n: u8) -> Vec<SourceCursor> {
        let key = [CursorKey::ResolutionStage(condition(n))];
        self.store.source_cursors(&key).await.unwrap()
    }

    /// Marks the catalogue as synced, with every ordering's watermark at `mark`, as an
    /// earlier run left it.
    async fn synced_at(&self, mark: UtcMillis) {
        for order in [
            GammaOrder::UpdatedAt,
            GammaOrder::CreatedAt,
            GammaOrder::ClosedTime,
        ] {
            self.commit_cursor(SourceCursor::GammaWatermark {
                order,
                newest: mark,
            })
            .await;
        }
    }

    /// Answers each Gamma ordering with its markets in `pages` (`open` for the sync walk), none
    /// otherwise, and every `closedTime` read with the [`PACER`] last.
    fn gamma_serves(&self, pages: Arc<Mutex<BTreeMap<&'static str, Vec<Value>>>>) {
        let clock = self.clock.clone();
        self.gamma.on("/markets/keyset", move |request| {
            let listing = param(request, "order").unwrap_or("open");
            let pages = pages.lock().unwrap_or_else(PoisonError::into_inner);
            let mut markets = pages.get(listing).cloned().unwrap_or_default();
            if listing == "closedTime" {
                let paced = clock.now().saturating_add(Duration::from_secs(1));
                markets.insert(0, closed_market(PACER, paced));
            }
            ok(&page(&markets))
        });
    }

    /// Answers `/v2/resolutions` with each of `rows`' rows whose condition was asked for.
    fn resolutions_serve(&self, rows: Arc<Mutex<Vec<Value>>>) {
        self.data.on("/v2/resolutions", move |request| {
            let asked = param(request, "condition").unwrap_or_default().to_owned();
            let rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
            let rows: Vec<&Value> = rows
                .iter()
                .filter(|row| {
                    let id = row["condition_id"].as_str().unwrap_or_default();
                    asked.split(',').any(|asked| asked == id)
                })
                .collect();
            ok(&serde_json::to_vec(&json!({"data": rows})).unwrap())
        });
    }

    fn resolution_calls(&self) -> Vec<Vec<String>> {
        self.data
            .requests()
            .iter()
            .filter(|request| request.path == "/v2/resolutions")
            .map(|request| {
                param(request, "condition")
                    .unwrap_or_default()
                    .split(',')
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    }

    /// A lifecycle with its catalogue and poller, its hint and chain tasks running.
    fn start(&self, watched: &[ConditionId]) -> Running {
        self.start_with(
            watched,
            Arc::clone(&self.store),
            |lane| Arc::clone(lane) as Arc<dyn FactSink>,
            Sinks::Lifecycle,
        )
    }

    /// [`World::start`] over `store`, with `sinks` sending on `sink` over the lane.
    fn start_with<S: MarketStore + SourceCursors + 'static>(
        &self,
        watched: &[ConditionId],
        store: Arc<S>,
        sink: impl FnOnce(&Arc<Lane>) -> Arc<dyn FactSink>,
        sinks: Sinks,
    ) -> Running {
        let lane = Lane::new(Arc::clone(&self.store));
        let sink = sink(&lane);
        let tokens = TokenResolver::new(self.api(), store, Arc::clone(&self.shared));
        let gamma = GammaClient::new(
            self.http(),
            Url::parse(&self.gamma.origin()).unwrap(),
            Arc::clone(&self.budget),
            Arc::clone(&self.shared),
        )
        .unwrap();
        let catalogue_sink = match sinks {
            Sinks::Lifecycle => Arc::clone(&lane) as Arc<dyn FactSink>,
            Sinks::Both => Arc::clone(&sink),
        };
        let catalogue = Catalogue::new(
            gamma,
            tokens.clone(),
            catalogue_sink,
            Arc::clone(&self.shared),
        );
        let (interest, interest_rx) = watch::channel(interest(watched));
        let lifecycle = Lifecycle::new(LifecycleDeps {
            catalogue: catalogue.clone(),
            tokens,
            facts: sink,
            clock: Arc::clone(&self.shared),
            interest: interest_rx,
        });
        let poller = ResolutionsPoller::new(self.api(), lifecycle.clone());
        let (hints, _) = broadcast::channel(16);
        let (chain, _) = broadcast::channel(16);
        let (stop, signal) = stop_signal();
        let running = lifecycle.clone();
        let (hint_rx, chain_rx) = (hints.subscribe(), chain.subscribe());
        let task = tokio::spawn(async move { running.run(signal, hint_rx, chain_rx).await });
        Running {
            lane,
            lifecycle,
            catalogue,
            poller,
            hints,
            chain,
            interest,
            stop,
            task,
        }
    }

    /// Starts the catalogue and runs its first round (a sync when the store has none, then the
    /// three orderings) to its end.
    async fn first_round(&self, running: &Running) -> CatalogueRun {
        let (stop, signal) = stop_signal();
        let catalogue = running.catalogue.clone();
        let rounds = running.rounds();
        let task = tokio::spawn(async move { catalogue.run(signal).await });
        running.round_ends(rounds).await;
        CatalogueRun { stop, task }
    }

    /// Moves the clock to the catalogue's next round and waits for its end.
    async fn next_round(&self, running: &Running) {
        let rounds = running.rounds();
        within_a_while(self.clock.wait_for_sleepers(1)).await;
        self.clock.advance(CATALOGUE_EVERY);
        running.round_ends(rounds).await;
    }
}

/// Which components send on a test's own sink.
#[derive(Clone, Copy, Debug)]
enum Sinks {
    /// Lifecycle only; the catalogue sends on the lane.
    Lifecycle,
    /// Lifecycle and the catalogue.
    Both,
}

/// The store, with `markets` reads that can be held or failed.
struct GatedStore {
    store: Arc<SqliteStore>,
    /// The condition whose next lone `markets` read is held after it reads, until opened.
    hold: Mutex<Option<ConditionId>>,
    reached: Notify,
    /// The condition whose upsert is signalled on `stored` once committed.
    watched: Mutex<Option<ConditionId>>,
    stored: Notify,
    opened: Semaphore,
    failing: AtomicBool,
    reads: AtomicUsize,
}

#[cfg(test)]
impl GatedStore {
    fn new(store: &Arc<SqliteStore>) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::clone(store),
            hold: Mutex::new(None),
            reached: Notify::new(),
            watched: Mutex::new(None),
            stored: Notify::new(),
            opened: Semaphore::new(0),
            failing: AtomicBool::new(false),
            reads: AtomicUsize::new(0),
        })
    }

    fn hold_next(&self, n: u8) {
        *self.hold.lock().unwrap_or_else(PoisonError::into_inner) = Some(condition(n));
        *self.watched.lock().unwrap_or_else(PoisonError::into_inner) = Some(condition(n));
    }

    fn open(&self) {
        self.opened.add_permits(1);
    }

    fn fail(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl MarketStore for GatedStore {
    async fn upsert_markets(
        &self,
        markets: Vec<CatalogueMarket>,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let watched = *self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        let stores_watched = watched
            .is_some_and(|watched| markets.iter().any(|market| market.condition_id == watched));
        MarketStore::upsert_markets(self.store.as_ref(), markets, now).await?;
        if stores_watched {
            self.stored.notify_one();
        }
        Ok(())
    }

    async fn markets(&self, conditions: &[ConditionId]) -> StoreResult<Vec<CatalogueMarket>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.failing.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
            return Err(StoreError::TimedOut);
        }
        let read = MarketStore::markets(self.store.as_ref(), conditions).await;
        let held = {
            let mut hold = self.hold.lock().unwrap_or_else(PoisonError::into_inner);
            let held = hold.is_some_and(|held| conditions == [held]);
            if held {
                *hold = None;
            }
            held
        };
        if held {
            self.reached.notify_one();
            let _opened = self.opened.acquire().await;
        }
        read
    }

    async fn put_tokens(&self, entries: Vec<TokenEntry>) -> StoreResult<()> {
        MarketStore::put_tokens(self.store.as_ref(), entries).await
    }

    async fn tokens(&self, tokens: &[TokenId]) -> StoreResult<Vec<TokenEntry>> {
        MarketStore::tokens(self.store.as_ref(), tokens).await
    }

    async fn search_markets(
        &self,
        query: &MarketQuery,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<MarketHit>> {
        MarketStore::search_markets(self.store.as_ref(), query, limit).await
    }

    async fn market_by_slug(&self, slug: &MarketSlug) -> StoreResult<Option<MarketHit>> {
        MarketStore::market_by_slug(self.store.as_ref(), slug).await
    }
}

impl SourceCursors for GatedStore {
    async fn source_cursors(&self, keys: &[CursorKey]) -> StoreResult<Vec<SourceCursor>> {
        SourceCursors::source_cursors(self.store.as_ref(), keys).await
    }

    async fn set_coverage(&self, coverage: Vec<(ChainFilter, BlockNumber)>) -> StoreResult<()> {
        SourceCursors::set_coverage(self.store.as_ref(), coverage).await
    }

    async fn delete_source_cursors(&self, keys: Vec<CursorKey>) -> StoreResult<u64> {
        SourceCursors::delete_source_cursors(self.store.as_ref(), keys).await
    }
}

/// A running catalogue.
struct CatalogueRun {
    stop: StopTrigger,
    task: JoinHandle<()>,
}

#[cfg(test)]
impl CatalogueRun {
    async fn stop(self) {
        self.stop.stop();
        within_a_while(self.task).await.unwrap();
    }
}

/// `work`, failing the test when it takes more than 30 s of real time.
#[cfg(test)]
async fn within_a_while<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .expect("finished within 30 s")
}

/// Waits, in real time, until `check` holds.
async fn eventually<F: Future<Output = bool>>(mut check: impl FnMut() -> F) {
    within_a_while(async {
        while !check().await {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

fn listed(n: u8) -> FactKey {
    FactKey::market_listed(condition(n))
}

fn stage(n: u8, stage: MarketStageKind, revision: u16) -> FactKey {
    FactKey::market_stage(condition(n), stage, revision)
}

fn hint(n: u8) -> MarketHint {
    hint_at(n, at(1))
}

/// Market `n`'s new-market frame, stamped `stamped`.
fn hint_at(n: u8, stamped: UtcMillis) -> MarketHint {
    MarketHint::Listed {
        condition_id: condition(n),
        tokens: vec![
            token(n.wrapping_mul(2)),
            token(n.wrapping_mul(2).wrapping_add(1)),
        ],
        at: stamped,
    }
}

fn chain_resolution(n: u8, winner: usize) -> ChainResolution {
    let mut one = [0_u8; 32];
    one[31] = 1;
    let payouts = (0..2)
        .map(|slot| PayoutNumerator::from_be_bytes(if slot == winner { one } else { [0; 32] }))
        .collect();
    ChainResolution {
        condition_id: condition(n),
        protocol: ProtocolVersion::CtfV1,
        payouts,
        tx: TxHash::from_bytes([0xaa; 32]),
        block: ChainBlock {
            number: BlockNumber::new(98_000_000),
            hash: BlockHash::from_bytes([0xbb; 32]),
            time: at(5),
        },
    }
}

fn market_stage(envelope: &Envelope) -> Option<&MarketStage> {
    match &envelope.kind {
        EventKind::MarketLifecycle(stage) => Some(stage),
        _ => None,
    }
}

fn listing_of(envelope: &Envelope) -> Option<&MarketRef> {
    match &envelope.kind {
        EventKind::MarketListed(market) => Some(market),
        _ => None,
    }
}

#[tokio::test]
async fn the_startup_sync_and_first_polls_emit_no_listing() {
    let world = World::new().await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        (
            "open",
            vec![gamma_market(1, at(-60)), gamma_market(2, at(-5))],
        ),
        (
            "updatedAt",
            vec![gamma_market(2, at(-5)), gamma_market(1, at(-60))],
        ),
        (
            "createdAt",
            vec![gamma_market(2, at(-5)), gamma_market(1, at(-60))],
        ),
        ("closedTime", vec![closed_market(3, at(-10))]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);

    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [], "a first start is not a burst");

    pages.lock().unwrap_or_else(PoisonError::into_inner).insert(
        "createdAt",
        vec![gamma_market(4, at(8)), gamma_market(2, at(-5))],
    );
    world.next_round(&running).await;
    assert_eq!(running.fact_keys(), [listed(4)]);
    let facts = running.facts();
    let market = listing_of(&facts[0]).unwrap();
    assert_eq!(market.tags, politics());
    assert_eq!(market.question, "Gamma market 4?");
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_new_market_hinted_first_is_listed_once_when_gamma_confirms_it() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::new()));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);

    running.hints.send(hint(7)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [], "not confirmed by Gamma yet");

    // Gamma shows it in both orderings of one round.
    pages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend([
            ("updatedAt", vec![gamma_market(7, at(12))]),
            ("createdAt", vec![gamma_market(7, at(12))]),
        ]);
    world.next_round(&running).await;
    assert_eq!(running.fact_keys(), [listed(7)]);
    assert_eq!(running.facts()[0].source, SourceRef::Clob);

    running.hints.send(hint(7)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 2 }).await;
    world.next_round(&running).await;
    assert_eq!(running.fact_keys(), [listed(7)], "exactly one listing");
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_new_market_gamma_lists_first_is_not_listed_again_by_its_hint() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(8, at(3))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);

    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [listed(8)]);
    assert_eq!(running.facts()[0].source, SourceRef::Gamma);

    running.hints.send(hint(8)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    assert_eq!(running.fact_keys(), [listed(8)], "exactly one listing");
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_hint_for_a_market_the_catalogue_holds_is_listed_at_once_from_the_clob() {
    let world = World::new().await;
    // A first start: the sync stores market 9 without listing it.
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("open", vec![gamma_market(9, at(-2))]),
        ("updatedAt", vec![gamma_market(9, at(-2))]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    catalogue.stop().await;
    assert_eq!(running.fact_keys(), []);

    running.hints.send(hint(9)).unwrap();
    eventually(|| async { running.fact_keys() == [listed(9)] }).await;
    let fact = &running.facts()[0];
    assert_eq!(fact.source, SourceRef::Clob);
    assert_eq!(fact.occurred_at, at(1), "the frame's server time");
    let market = listing_of(fact).unwrap();
    assert_eq!(market.tags, politics());

    running.hints.send(hint(9)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 2 }).await;
    assert_eq!(running.fact_keys(), [listed(9)], "exactly one listing");
    running.stop().await;
}

#[tokio::test]
async fn no_listing_or_stage_while_no_lifecycle_rule_needs_them() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("createdAt", vec![gamma_market(5, at(3))]),
        ("closedTime", vec![closed_market(6, at(4))]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    running.interest.send_replace(Arc::new(SourceInterest {
        parts: BTreeSet::from([SourcePart::TakerTrades, SourcePart::Catalogue]),
        ..SourceInterest::default()
    }));
    let catalogue = world.first_round(&running).await;
    running.chain.send(chain_resolution(5, 0)).unwrap();
    eventually(|| async { running.lifecycle.stats().chain_resolutions == 1 }).await;
    assert_eq!(running.fact_keys(), []);
    assert_eq!(running.lane.stage_cursors(), []);
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_closure_from_gamma_is_a_closed_stage_with_the_markets_tags() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "closedTime",
        vec![closed_market(6, at(4))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [stage(6, MarketStageKind::Closed, 0)]);
    let facts = running.facts();
    assert_eq!(market_stage(&facts[0]).unwrap().tags, politics());
    assert_eq!(facts[0].source, SourceRef::Gamma);
    assert_eq!(
        running.lane.stage_cursors(),
        [],
        "closures keep no stage cursor"
    );
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_restart_after_2_h_with_a_watched_resolved_market_emits_nothing() {
    let mut world = World::new().await;
    world.catalogue(&[1]).await;
    let rows = Arc::new(Mutex::new(vec![json!({
        "condition_id": condition(1).to_string(),
        "status": "resolved",
        "was_disputed": false,
        "price": "1",
        "payouts": ["1", "0"],
    })]));
    world.resolutions_serve(Arc::clone(&rows));
    let running = world.start(&[condition(1)]);
    running.poller.poll().await.unwrap();
    assert_eq!(
        running.fact_keys(),
        [stage(1, MarketStageKind::Resolved, 0)]
    );
    assert_eq!(
        running.lane.stage_cursors(),
        [SourceCursor::ResolutionStage {
            condition: condition(1),
            stage: MarketStageKind::Resolved,
            revision: 0,
        }]
    );
    running.poller.poll().await.unwrap();
    assert_eq!(running.fact_keys().len(), 1, "only changes are emitted");
    running.stop().await;

    world.restart().await;
    world.clock.advance(Duration::from_secs(2 * 3_600));
    let running = world.start(&[condition(1)]);
    let calls = world.resolution_calls().len();
    running.poller.poll().await.unwrap();
    assert_eq!(world.resolution_calls().len(), calls + 1);
    running.chain.send(chain_resolution(1, 0)).unwrap();
    eventually(|| async { running.lifecycle.stats().chain_resolutions == 1 }).await;
    assert_eq!(running.fact_keys(), [], "nothing after the restart");
    assert_eq!(running.lane.stage_cursors(), []);
    running.stop().await;
}

#[tokio::test]
async fn a_dispute_is_emitted_once_and_a_second_proposal_is_revision_1() {
    let mut world = World::new().await;
    world.catalogue(&[2]).await;
    let rows = Arc::new(Mutex::new(vec![resolution(2, "initialized")]));
    world.resolutions_serve(Arc::clone(&rows));
    let set = |status: &str| {
        *rows.lock().unwrap_or_else(PoisonError::into_inner) = vec![resolution(2, status)];
    };
    let running = world.start(&[condition(2)]);
    running.poller.poll().await.unwrap();
    assert_eq!(running.fact_keys(), [], "nothing proposed yet");
    set("proposed");
    running.poller.poll().await.unwrap();
    set("disputed");
    running.poller.poll().await.unwrap();
    running.poller.poll().await.unwrap();
    let first = running.fact_keys();
    running.stop().await;

    world.restart().await;
    let running = world.start(&[condition(2)]);
    running.poller.poll().await.unwrap();
    assert_eq!(running.fact_keys(), [], "the dispute is not emitted again");
    set("proposed");
    running.poller.poll().await.unwrap();
    set("resolved");
    running.poller.poll().await.unwrap();
    running.poller.poll().await.unwrap();
    assert_eq!(
        first,
        [
            stage(2, MarketStageKind::ResolutionProposed, 0),
            stage(2, MarketStageKind::ResolutionDisputed, 0),
        ]
    );
    assert_eq!(
        running.fact_keys(),
        [
            stage(2, MarketStageKind::ResolutionProposed, 1),
            stage(2, MarketStageKind::Resolved, 0),
        ]
    );
    running.stop().await;
}

#[tokio::test]
async fn unknown_status_strings_are_counted_and_ignored() {
    let world = World::new().await;
    world.catalogue(&[3, 4, 5]).await;
    let rows = Arc::new(Mutex::new(vec![
        resolution(3, "settling_somehow"),
        resolution(4, "proposed"),
        resolution(5, ""),
    ]));
    world.resolutions_serve(Arc::clone(&rows));
    let running = world.start(&[condition(3), condition(4), condition(5)]);
    running.poller.poll().await.unwrap();
    assert_eq!(
        running.fact_keys(),
        [stage(4, MarketStageKind::ResolutionProposed, 0)]
    );
    assert_eq!(running.lifecycle.stats().unknown_statuses, 2);
    assert_eq!(
        running.lane.stage_cursors().len(),
        1,
        "no cursor for an unknown status"
    );
    running.stop().await;
}

#[tokio::test]
async fn a_chain_resolution_and_the_api_give_one_resolved_stage_with_outcome_and_tags() {
    let world = World::new().await;
    // The catalogue holds market 1 from a first sync.
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "open",
        vec![gamma_market(1, at(-30))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let rows = Arc::new(Mutex::new(vec![json!({
        "condition_id": condition(1).to_string(),
        "status": "resolved",
        "payouts": ["0", "1"],
    })]));
    world.resolutions_serve(Arc::clone(&rows));
    let running = world.start(&[condition(1)]);
    world.first_round(&running).await.stop().await;

    running.chain.send(chain_resolution(1, 1)).unwrap();
    eventually(|| async { running.fact_keys().len() == 1 }).await;
    running.poller.poll().await.unwrap();
    assert_eq!(
        running.fact_keys(),
        [stage(1, MarketStageKind::Resolved, 0)]
    );
    let facts = running.facts();
    let resolved = market_stage(&facts[0]).unwrap();
    assert_eq!(resolved.outcome.as_deref(), Some("No"));
    assert_eq!(resolved.tags, politics());
    assert_eq!(facts[0].occurred_at, at(5), "the block time");
    assert_eq!(facts[0].finality, Finality::Final);
    running.stop().await;
}

#[tokio::test]
async fn watched_markets_are_asked_20_at_a_time_and_none_means_no_call() {
    let world = World::new().await;
    world.resolutions_serve(Arc::new(Mutex::new(Vec::new())));
    let running = world.start(&[]);
    running.poller.poll().await.unwrap();
    assert_eq!(world.resolution_calls(), Vec::<Vec<String>>::new());

    let watched: Vec<ConditionId> = (1..=21).map(condition).collect();
    running.interest.send_replace(interest(&watched));
    running.poller.poll().await.unwrap();
    let mut calls = world.resolution_calls();
    calls.sort_by_key(Vec::len);
    assert_eq!(calls.iter().map(Vec::len).collect::<Vec<_>>(), [1, 20]);
    running.stop().await;
}

#[tokio::test]
async fn the_poller_asks_every_30_s_of_the_clock() {
    let world = World::new().await;
    world.catalogue(&[1]).await;
    world.resolutions_serve(Arc::new(Mutex::new(vec![resolution(1, "proposed")])));
    let running = world.start(&[condition(1)]);
    let (stop, signal) = stop_signal();
    let poller = running.poller.clone();
    let task = tokio::spawn(async move { poller.run(signal).await });
    eventually(|| async { !running.fact_keys().is_empty() }).await;
    assert_eq!(
        world.resolution_calls().len(),
        1,
        "the first poll is at once"
    );
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(POLL_EVERY - Duration::from_secs(1));
    tokio::task::yield_now().await;
    assert_eq!(world.resolution_calls().len(), 1, "not before 30 s");
    world.clock.advance(Duration::from_secs(1));
    eventually(|| async { world.resolution_calls().len() == 2 }).await;
    stop.stop();
    within_a_while(task).await.unwrap();
    assert_eq!(
        running.fact_keys(),
        [stage(1, MarketStageKind::ResolutionProposed, 0)]
    );
    running.stop().await;
}

/// Waits, in real time, for the poll after `polls`' current one, and returns it.
#[cfg(test)]
async fn next_polls(polls: &mut watch::Receiver<Polls>) -> Polls {
    within_a_while(polls.changed()).await.unwrap();
    *polls.borrow_and_update()
}

#[tokio::test]
async fn the_poller_reports_each_runs_polls_for_health() {
    let world = World::new().await;
    world.catalogue(&[1]).await;
    let rows = Arc::new(Mutex::new(vec![resolution(1, "proposed")]));
    world.resolutions_serve(Arc::clone(&rows));
    let fail = || {
        world.data.on("/v2/resolutions", |_| Reply::Body {
            status: 500,
            headers: Vec::new(),
            body: Vec::new(),
        });
    };
    let running = world.start(&[condition(1)]);
    let (sender, mut polls) = watch::channel(Polls::default());
    let poller = running.poller.clone().with_polls(sender);

    // The first run: a successful poll at once, then failures counted in a row.
    let (stop, signal) = stop_signal();
    let first = poller.clone();
    let task = tokio::spawn(async move { first.run(signal).await });
    let mut seen = next_polls(&mut polls).await;
    while seen.last_success.is_none() {
        seen = next_polls(&mut polls).await;
    }
    assert_eq!(
        seen,
        Polls {
            run: 1,
            ended: 1,
            last_success: Some(START),
            failed_in_a_row: 0
        }
    );
    fail();
    for failed in 1..=3 {
        within_a_while(world.clock.wait_for_sleepers(1)).await;
        world.clock.advance(POLL_EVERY);
        assert_eq!(
            next_polls(&mut polls).await,
            Polls {
                run: 1,
                ended: 1 + u64::from(failed),
                last_success: Some(START),
                failed_in_a_row: failed
            }
        );
    }
    stop.stop();
    within_a_while(task).await.unwrap();

    // A second run starts afresh: the first run's failures are not its own.
    let (stop, signal) = stop_signal();
    let second = poller.clone();
    let task = tokio::spawn(async move { second.run(signal).await });
    // The run's start and its first poll can come as one change.
    let mut seen = next_polls(&mut polls).await;
    while seen.failed_in_a_row == 0 {
        assert_eq!(
            seen,
            Polls {
                run: 2,
                ..Polls::default()
            }
        );
        seen = next_polls(&mut polls).await;
    }
    assert_eq!(
        seen,
        Polls {
            run: 2,
            ended: 1,
            last_success: None,
            failed_in_a_row: 1
        }
    );
    world.resolutions_serve(rows);
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(POLL_EVERY);
    let healthy = world.clock.now();
    assert_eq!(
        next_polls(&mut polls).await,
        Polls {
            run: 2,
            ended: 2,
            last_success: Some(healthy),
            failed_in_a_row: 0
        }
    );
    stop.stop();
    within_a_while(task).await.unwrap();
    running.stop().await;
}

#[tokio::test]
async fn a_poll_with_no_watched_market_counts_as_a_success() {
    let world = World::new().await;
    let running = world.start(&[]);
    let (sender, mut polls) = watch::channel(Polls::default());
    let poller = running.poller.clone().with_polls(sender);
    let (stop, signal) = stop_signal();
    let task = tokio::spawn(async move { poller.run(signal).await });
    let mut seen = next_polls(&mut polls).await;
    while seen.last_success.is_none() {
        seen = next_polls(&mut polls).await;
    }
    assert_eq!(seen.run, 1);
    assert_eq!(seen.ended, 1);
    assert_eq!(seen.last_success, Some(START));
    assert!(world.resolution_calls().is_empty());
    stop.stop();
    within_a_while(task).await.unwrap();
    running.stop().await;
}

/// A facts sink over a lane that holds the first item `holds` picks until it is opened, as a
/// slow engine would.
struct HeldLane {
    lane: Arc<Lane>,
    holds: fn(&FactsItem) -> bool,
    held: AtomicBool,
    reached: Notify,
    opened: Semaphore,
}

#[cfg(test)]
impl HeldLane {
    /// Holding the first resolution stage cursor.
    fn new(lane: &Arc<Lane>) -> Arc<Self> {
        Self::holding(lane, |item| {
            matches!(
                item,
                FactsItem::Cursor(SourceCursor::ResolutionStage { .. })
            )
        })
    }

    fn holding(lane: &Arc<Lane>, holds: fn(&FactsItem) -> bool) -> Arc<Self> {
        Arc::new(Self {
            lane: Arc::clone(lane),
            holds,
            held: AtomicBool::new(false),
            reached: Notify::new(),
            opened: Semaphore::new(0),
        })
    }

    fn open(&self) {
        self.opened.add_permits(1);
    }
}

impl FactSink for HeldLane {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            if (self.holds)(&item) && !self.held.swap(true, Ordering::SeqCst) {
                self.reached.notify_one();
                let _opened = self.opened.acquire().await.map_err(|_| EngineStopped)?;
            }
            self.lane.send(item).await
        })
    }
}

/// The lane's items in order: each fact's key and each cursor.
fn lane_order(lane: &Lane) -> Vec<String> {
    lane.items
        .borrow()
        .iter()
        .map(|item| match item {
            FactsItem::Fact(envelope) => format!("fact {:?}", envelope.fact_key),
            FactsItem::Cursor(cursor) => format!("cursor {cursor:?}"),
            other => format!("{other:?}"),
        })
        .collect()
}

fn stage_cursor(n: u8, stage: MarketStageKind, revision: u16) -> SourceCursor {
    SourceCursor::ResolutionStage {
        condition: condition(n),
        stage,
        revision,
    }
}

/// A rule set of one resolution rule on markets tagged politics, with `max_age`.
#[cfg(test)]
fn politics_rule(max_age: Option<Duration>) -> CompiledSet {
    let trigger = CompiledTrigger::MarketResolution {
        markets: None,
        tags: Some(Selector::Ids(politics())),
        stages: ResolutionStage::ALL.to_vec(),
    };
    let rule = CompiledRule {
        any_subject: trigger.any_subject(),
        trigger,
        condition: None,
        notional_floor: None,
        frequency: CompiledFrequency {
            mode: FireMode::EveryTime,
            max_fires: None,
            max_age,
            rearm: None,
        },
        severity: CompiledSeverity::Fixed(Severity::Info),
        on_unknown: OnUnknown::Skip,
        expires_at: None,
        routes: Vec::new(),
        labels: Vec::new(),
    };
    let rule = SetRule {
        id: RuleId::new(START),
        version: RuleVersion::FIRST,
        generation: StateGeneration::FIRST,
        mode: RuleMode::Active,
        rule,
    };
    CompiledSet::build(
        ConfigRevision::new(1),
        vec![rule],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap()
}

/// Whether a rule of `set` fires on `event` in a batch at `now`.
fn fires(set: &CompiledSet, event: &Envelope, now: UtcMillis) -> bool {
    let mut scratch = Scratch::new();
    let times = GateTimes {
        now,
        age_reference: now,
    };
    set.candidates(event, &mut scratch).iter().any(|slot| {
        set.matches(*slot, event)
            && set.rules().get(*slot).is_some_and(|rule| {
                let gate =
                    FiringState::new().gate(&Overlay::new(), rule, event, Matched::True, times);
                matches!(gate, Gate::Fire { .. })
            })
    })
}

/// The fact about market `n`'s stage among `facts`.
fn stage_of(facts: &[Envelope], n: u8) -> Option<&Envelope> {
    facts.iter().find(|envelope| {
        market_stage(envelope).is_some_and(|stage| stage.condition_id == condition(n))
    })
}

#[tokio::test]
async fn a_restart_2_h_later_does_not_list_or_close_the_overlap_again() {
    let mut world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("createdAt", vec![gamma_market(4, at(8))]),
        ("closedTime", vec![closed_market(6, at(9))]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(4), stage(6, MarketStageKind::Closed, 0)]
    );
    catalogue.stop().await;
    running.stop().await;

    // Past the seen-facts horizon, Gamma's overlap shows both again.
    world.restart().await;
    world.clock.advance(Duration::from_secs(2 * 3_600 + 60));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [], "the overlap is nothing new");
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_restart_against_unchanged_bootstrap_pages_emits_nothing() {
    let mut world = World::new().await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        (
            "open",
            vec![gamma_market(1, at(-60)), gamma_market(2, at(-5))],
        ),
        (
            "updatedAt",
            vec![gamma_market(2, at(-5)), gamma_market(1, at(-60))],
        ),
        (
            "createdAt",
            vec![gamma_market(2, at(-5)), gamma_market(1, at(-60))],
        ),
        ("closedTime", vec![closed_market(3, at(-10))]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [], "a first start is a baseline");
    catalogue.stop().await;
    running.stop().await;

    world.restart().await;
    world.clock.advance(Duration::from_secs(2 * 3_600 + 60));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [],
        "the baseline is not news after a restart"
    );
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_hint_gamma_confirms_on_its_first_created_at_read_is_listed() {
    let world = World::new().await;
    // Synced, but `createdAt` was never read: its first read is a baseline.
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: at(0),
        })
        .await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(7, at(12)), gamma_market(2, at(-5))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    running.hints.send(hint(7)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;

    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [listed(7)], "only the hinted market");
    assert_eq!(running.facts()[0].source, SourceRef::Clob);
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_late_market_stored_first_by_the_updated_at_read_is_still_listed_and_closed() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // Both show up late, inside the overlap, and the `updatedAt` read stores them first.
    let (late, closing) = (gamma_market(4, at(5)), closed_market(6, at(6)));
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("updatedAt", vec![late.clone(), closing.clone()]),
        ("createdAt", vec![late]),
        ("closedTime", vec![closing]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(4), stage(6, MarketStageKind::Closed, 0)]
    );
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn listings_and_closures_carry_gammas_created_and_closed_times() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let mut created = gamma_market(4, at(3));
    created["updatedAt"] = json!(iso(at(9)));
    let mut closed = closed_market(6, at(4));
    closed["updatedAt"] = json!(iso(at(9)));
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("createdAt", vec![created]),
        ("closedTime", vec![closed]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    let times: Vec<(FactKey, UtcMillis)> = running
        .facts()
        .into_iter()
        .map(|fact| (fact.fact_key, fact.occurred_at))
        .collect();
    assert_eq!(
        times,
        [
            (listed(4), at(3)),
            (stage(6, MarketStageKind::Closed, 0), at(4))
        ]
    );
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_historical_resolution_keeps_its_time_so_a_max_age_rule_ignores_it() {
    let world = World::new().await;
    world.catalogue(&[1, 2]).await;
    let resolved_at = UtcMillis::from_millis(1_796_000_000_000);
    let proposed_at = UtcMillis::from_millis(1_796_181_490_000);
    world.resolutions_serve(Arc::new(Mutex::new(vec![
        json!({
            "condition_id": condition(1).to_string(),
            "status": "resolved",
            "payouts": ["1", "0"],
            "resolved_at": iso(resolved_at),
            "last_update_timestamp": 1_796_000_100,
        }),
        json!({
            "condition_id": condition(2).to_string(),
            "status": "proposed",
            "proposed_price": 1,
            "last_update_timestamp": 1_796_181_490,
        }),
    ])));
    let running = world.start(&[condition(1), condition(2)]);
    running.poller.poll().await.unwrap();
    let facts = running.facts();
    let (resolved, proposed) = (stage_of(&facts, 1).unwrap(), stage_of(&facts, 2).unwrap());
    assert_eq!(
        resolved.occurred_at, resolved_at,
        "when it resolved, not the poll"
    );
    assert_eq!(proposed.occurred_at, proposed_at, "the row's last update");

    let now = world.clock.now();
    let within_an_hour = politics_rule(Some(Duration::from_secs(3_600)));
    assert!(!fires(&within_an_hour, resolved, now), "two days old");
    assert!(fires(&within_an_hour, proposed, now));
    assert!(
        fires(&politics_rule(None), resolved, now),
        "only max_age stops it"
    );
    running.stop().await;
}

#[tokio::test]
async fn a_resolution_before_the_catalogue_knows_its_market_waits_for_its_tags() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::new()));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    running.chain.send(chain_resolution(3, 0)).unwrap();
    eventually(|| async { running.lifecycle.stats().chain_resolutions == 1 }).await;
    assert_eq!(running.fact_keys(), [], "held for the catalogue");

    pages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("open", vec![gamma_market(3, at(4))]);
    let catalogue = world.first_round(&running).await;
    catalogue.stop().await;
    assert_eq!(
        running.fact_keys(),
        [stage(3, MarketStageKind::Resolved, 0)]
    );
    let facts = running.facts();
    assert_eq!(market_stage(&facts[0]).unwrap().tags, politics());
    assert_eq!(
        market_stage(&facts[0]).unwrap().outcome.as_deref(),
        Some("Yes")
    );
    assert!(fires(&politics_rule(None), &facts[0], world.clock.now()));

    world.clock.advance(Duration::from_secs(61));
    running.chain.send(chain_resolution(3, 0)).unwrap();
    eventually(|| async { running.lifecycle.stats().chain_resolutions == 2 }).await;
    assert_eq!(running.fact_keys().len(), 1, "emitted once");
    assert_eq!(running.lifecycle.stats().untagged, 0);
    running.stop().await;
}

#[tokio::test]
async fn a_resolution_whose_market_never_comes_is_emitted_untagged_after_a_minute() {
    let world = World::new().await;
    let running = world.start(&[]);
    running.chain.send(chain_resolution(3, 0)).unwrap();
    eventually(|| async { running.lifecycle.stats().chain_resolutions == 1 }).await;
    assert_eq!(running.fact_keys(), [], "held for the catalogue");

    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(Duration::from_secs(59));
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(running.fact_keys(), [], "not before a minute");
    world.clock.advance(Duration::from_secs(1));
    eventually(|| async { !running.lane.stage_cursors().is_empty() }).await;
    assert_eq!(
        running.fact_keys(),
        [stage(3, MarketStageKind::Resolved, 0)]
    );
    let facts = running.facts();
    assert_eq!(market_stage(&facts[0]).unwrap().tags, []);
    assert_eq!(facts[0].occurred_at, at(5), "the block time");
    assert_eq!(running.lifecycle.stats().untagged, 1);
    assert!(!fires(&politics_rule(None), &facts[0], world.clock.now()));
    assert_eq!(
        running.lane.stage_cursors(),
        [stage_cursor(3, MarketStageKind::Resolved, 0)]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_proposal_held_before_its_cursor_never_lands_after_a_later_resolution() {
    let world = World::new().await;
    world.catalogue(&[1]).await;
    world.resolutions_serve(Arc::new(Mutex::new(vec![resolution(1, "proposed")])));
    let mut held = None;
    let running = world.start_with(
        &[condition(1)],
        Arc::clone(&world.store),
        |lane| {
            let sink = HeldLane::new(lane);
            held = Some(Arc::clone(&sink));
            sink
        },
        Sinks::Lifecycle,
    );
    let held = held.unwrap();
    let poller = running.poller.clone();
    let poll = tokio::spawn(async move { poller.poll().await });
    within_a_while(held.reached.notified()).await;

    // The chain resolves the market while the proposal's cursor waits on the lane.
    running.chain.send(chain_resolution(1, 0)).unwrap();
    let chain_done = || async { running.lifecycle.stats().chain_resolutions == 1 };
    // Either outcome is fine here: this only gives the chain a chance to overtake.
    let _overtook = tokio::time::timeout(Duration::from_millis(300), eventually(chain_done)).await;
    held.open();
    within_a_while(poll).await.unwrap().unwrap();
    eventually(chain_done).await;

    let (proposed, resolved) = (
        stage_cursor(1, MarketStageKind::ResolutionProposed, 0),
        stage_cursor(1, MarketStageKind::Resolved, 0),
    );
    assert_eq!(
        lane_order(&running.lane),
        [
            format!(
                "fact {:?}",
                stage(1, MarketStageKind::ResolutionProposed, 0)
            ),
            format!("cursor {proposed:?}"),
            format!("fact {:?}", stage(1, MarketStageKind::Resolved, 0)),
            format!("cursor {resolved:?}"),
        ]
    );
    assert_eq!(
        world.stored_stage(1).await,
        [resolved],
        "never back to proposed"
    );
    running.stop().await;
}

#[test]
fn resolution_times_read_as_epoch_seconds_or_text_and_a_bad_one_is_dropped() {
    let body = format!(
        r#"{{"data":[{{"condition_id":"{c}","status":"resolved","resolved_at":"2026-12-01T10:00:00Z","last_update_timestamp":1796119200}},{{"condition_id":"{c}","status":"proposed","resolved_at":null,"last_update_timestamp":"1796119200"}},{{"condition_id":"{c}","status":"proposed","resolved_at":"","last_update_timestamp":"soon"}},{{"condition_id":"{c}","status":"proposed","last_update_timestamp":1796119200000000}}]}}"#,
        c = condition(1)
    );
    let mut notes = ParseNotes::default();
    let rows = parse_resolutions(body.as_bytes(), &mut notes).unwrap();
    assert_eq!(rows.rejected.len(), 0, "a bad time never rejects the row");
    let times: Vec<_> = rows
        .parsed
        .iter()
        .map(|row| (row.resolved_at, row.updated_at))
        .collect();
    let noon = UtcMillis::from_millis(1_796_119_200_000);
    assert_eq!(
        times,
        [
            (Some(noon), Some(noon)),
            (None, Some(noon)),
            (None, None),
            (None, None),
        ]
    );
    assert_eq!(notes.unknown_fields().count(), 0);
    assert_eq!(
        notes.dropped().collect::<Vec<_>>(),
        [("last_update_timestamp", 2)]
    );
}

#[tokio::test]
async fn markets_stored_before_a_crash_that_beat_their_watermark_are_reported_after_it() {
    let world = World::new().await;
    // The last run stored both, then stopped before the watermarks past them committed.
    world.synced_at(at(0)).await;
    world.catalogue(&[4]).await;
    world.catalogue_as(&[6], true).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("createdAt", vec![gamma_market(4, at(8))]),
        ("closedTime", vec![closed_market(6, at(9))]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    let catalogue = world.first_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(4), stage(6, MarketStageKind::Closed, 0)]
    );
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_hint_whose_lookup_misses_while_gamma_stores_the_market_is_still_listed() {
    let world = World::new().await;
    // Synced, but `createdAt` was never read: its first read is a baseline.
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: at(0),
        })
        .await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(7, at(12))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let gated = GatedStore::new(&world.store);
    gated.hold_next(7);
    let running = world.start_with(
        &[],
        Arc::clone(&gated),
        |lane| Arc::clone(lane) as Arc<dyn FactSink>,
        Sinks::Lifecycle,
    );
    running.hints.send(hint(7)).unwrap();
    // The hint's lookup has read "missing" and is held there.
    within_a_while(gated.reached.notified()).await;

    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    // Gamma commits the market while the hint's lookup is still held.
    within_a_while(gated.stored.notified()).await;
    gated.open();
    running.round_ends(0).await;
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    assert_eq!(running.fact_keys(), [listed(7)]);
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_hint_repeated_after_a_restart_does_not_list_a_stored_market_again() {
    let mut world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(8, at(3))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    world.first_round(&running).await.stop().await;
    assert_eq!(running.fact_keys(), [listed(8)]);
    running.stop().await;

    world.restart().await;
    world.clock.advance(Duration::from_secs(2 * 3_600 + 60));
    let running = world.start(&[]);
    // The socket sends the market's hint again on reconnect.
    running.hints.send(hint(8)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    assert_eq!(
        running.fact_keys(),
        [],
        "Gamma's createdAt read already covered it"
    );
    running.stop().await;
}

#[tokio::test]
async fn a_failing_catalogue_lookup_backs_off_and_still_ends_the_hold() {
    let world = World::new().await;
    world.resolutions_serve(Arc::new(Mutex::new(vec![json!({
        "condition_id": condition(3).to_string(),
        "status": "resolved",
        "payouts": ["1", "0"],
    })])));
    let gated = GatedStore::new(&world.store);
    gated.fail(true);
    let running = world.start_with(
        &[condition(3)],
        Arc::clone(&gated),
        |lane| Arc::clone(lane) as Arc<dyn FactSink>,
        Sinks::Lifecycle,
    );
    // The poller's first lookup fails while lifecycle's own task is idle.
    assert!(running.poller.poll().await.is_err());
    let armed =
        tokio::time::timeout(Duration::from_secs(5), world.clock.wait_for_sleepers(1)).await;
    assert!(
        armed.is_ok(),
        "the hold's timer runs although the lookup failed"
    );

    let reads = gated.reads();
    world.clock.advance(UNTAGGED_HOLD);
    // The try at the hold's end fails, and the next waits for the retry.
    eventually(|| async { gated.reads() == reads + 1 }).await;
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(LOOKUP_RETRY - Duration::from_millis(1));
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(gated.reads(), reads + 1, "no try before the retry is due");
    world.clock.advance(Duration::from_millis(1));
    eventually(|| async { gated.reads() == reads + 2 }).await;
    assert_eq!(running.fact_keys(), []);

    within_a_while(world.clock.wait_for_sleepers(1)).await;
    gated.fail(false);
    world.clock.advance(LOOKUP_RETRY);
    eventually(|| async { !running.lane.stage_cursors().is_empty() }).await;
    assert_eq!(
        running.fact_keys(),
        [stage(3, MarketStageKind::Resolved, 0)]
    );
    assert_eq!(running.lifecycle.stats().untagged, 1);
    running.stop().await;
}

#[tokio::test]
async fn a_stage_cancelled_on_a_held_lane_is_sent_by_the_next_observation() {
    let world = World::new().await;
    world.catalogue(&[1]).await;
    world.resolutions_serve(Arc::new(Mutex::new(vec![resolution(1, "proposed")])));
    let mut held = None;
    let running = world.start_with(
        &[condition(1)],
        Arc::clone(&world.store),
        |lane| {
            let sink = HeldLane::new(lane);
            held = Some(Arc::clone(&sink));
            sink
        },
        Sinks::Lifecycle,
    );
    let held = held.unwrap();
    let poller = running.poller.clone();
    let poll = tokio::spawn(async move { poller.poll().await });
    within_a_while(held.reached.notified()).await;
    poll.abort();
    assert!(within_a_while(poll).await.unwrap_err().is_cancelled());
    held.open();

    running.poller.poll().await.unwrap();
    let proposed = stage_cursor(1, MarketStageKind::ResolutionProposed, 0);
    assert_eq!(running.lane.stage_cursors(), [proposed]);
    assert_eq!(world.stored_stage(1).await, [proposed]);
    running.stop().await;
}

#[tokio::test]
async fn a_listing_cancelled_with_its_catalogue_run_is_sent_by_the_next_run() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(4, at(8))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let mut held = None;
    let running = world.start_with(
        &[],
        Arc::clone(&world.store),
        |lane| {
            let sink = HeldLane::holding(lane, |item| {
                matches!(item, FactsItem::Fact(fact) if matches!(fact.kind, EventKind::MarketListed(_)))
            });
            held = Some(Arc::clone(&sink));
            sink
        },
        Sinks::Both,
    );
    let held = held.unwrap();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(held.reached.notified()).await;
    // Demand ends: the catalogue stops with the listing on a full lane.
    CatalogueRun { stop, task }.stop().await;
    held.open();

    world.first_round(&running).await.stop().await;
    assert_eq!(running.fact_keys(), [listed(4)]);
    running.stop().await;
}

#[tokio::test]
async fn a_replayed_hint_stamped_after_the_markets_creation_lists_nothing() {
    let mut world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(8, at(3))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    world.first_round(&running).await.stop().await;
    assert_eq!(running.fact_keys(), [listed(8)]);
    running.stop().await;

    world.restart().await;
    world.clock.advance(Duration::from_secs(2 * 3_600 + 60));
    let gated = GatedStore::new(&world.store);
    let running = world.start_with(
        &[],
        Arc::clone(&gated),
        |lane| Arc::clone(lane) as Arc<dyn FactSink>,
        Sinks::Lifecycle,
    );
    // The socket replays the frame, stamped after Gamma's createdAt and watermark.
    running.hints.send(hint_at(8, at(4))).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    assert_eq!(running.fact_keys(), [], "Gamma listed it already");

    // Again while the lookup fails, then a read of the overlap that holds the market.
    gated.fail(true);
    running.hints.send(hint_at(8, at(5))).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 2 }).await;
    gated.fail(false);
    world.first_round(&running).await.stop().await;
    assert_eq!(running.fact_keys(), [], "the overlap does not confirm it");
    running.stop().await;
}

#[tokio::test]
async fn a_reads_watermark_never_commits_before_the_listing_it_found() {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(4, at(8))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let mut held = None;
    let running = world.start_with(
        &[],
        Arc::clone(&world.store),
        |lane| {
            let sink = HeldLane::holding(lane, |item| {
                matches!(item, FactsItem::Fact(fact) if matches!(fact.kind, EventKind::MarketListed(_)))
            });
            held = Some(Arc::clone(&sink));
            sink
        },
        Sinks::Both,
    );
    let held = held.unwrap();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(held.reached.notified()).await;

    let created = |running: &Running| {
        running
            .lane
            .watermarks()
            .iter()
            .any(|(order, _)| *order == GammaOrder::CreatedAt)
    };
    let overtook = tokio::time::timeout(
        Duration::from_millis(500),
        eventually(|| async { created(&running) }),
    )
    .await;
    assert!(overtook.is_err(), "the watermark waits behind the listing");
    let key = [CursorKey::GammaWatermark(GammaOrder::CreatedAt)];
    assert_eq!(
        world.store.source_cursors(&key).await.unwrap(),
        [SourceCursor::GammaWatermark {
            order: GammaOrder::CreatedAt,
            newest: at(0),
        }]
    );

    held.open();
    running.round_ends(0).await;
    let order = lane_order(&running.lane);
    let listing = order
        .iter()
        .position(|item| *item == format!("fact {:?}", listed(4)));
    let watermark = order
        .iter()
        .position(|item| item.contains("GammaWatermark") && item.contains("CreatedAt"));
    assert!(listing.is_some() && listing < watermark, "{order:?}");
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_late_market_read_by_id_first_is_still_listed_and_closed() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // Both show up late, inside the overlap; both are in use, so the round reads them by id
    // (an unordered request) before its `createdAt` and `closedTime` reads.
    let (late, closing) = (gamma_market(4, at(5)), closed_market(6, at(6)));
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("open", vec![late.clone(), closing.clone()]),
        ("createdAt", vec![late]),
        ("closedTime", vec![closing]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    within_a_while(running.catalogue.markets(&[condition(4), condition(6)]))
        .await
        .unwrap();
    let catalogue = world.first_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(4), stage(6, MarketStageKind::Closed, 0)]
    );
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_round_whose_store_write_fails_reads_its_markets_again_and_sends_them_before_the_watermark()
 {
    let world = World::new().await;
    world.synced_at(at(0)).await;
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "createdAt",
        vec![gamma_market(4, at(5))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let gated = GatedStore::new(&world.store);
    let running = world.start_with(
        &[],
        Arc::clone(&gated),
        |lane| Arc::clone(lane) as Arc<dyn FactSink>,
        Sinks::Lifecycle,
    );
    // The first round reads market 4 but cannot read the store to hand it over.
    gated.fail(true);
    let mut rounds = running.catalogue.rounds();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row == 1))
        .await
        .unwrap();
    assert_eq!(running.fact_keys(), []);

    // The store is back: the next round lists it, and its watermark comes after the listing.
    gated.fail(false);
    world.next_round(&running).await;
    assert_eq!(running.fact_keys(), [listed(4)]);
    let items = running.lane.items.borrow().clone();
    let listing = items.iter().position(
        |item| matches!(item, FactsItem::Fact(envelope) if envelope.fact_key == listed(4)),
    );
    let watermark = items.iter().position(|item| {
        matches!(
            item,
            FactsItem::Cursor(SourceCursor::GammaWatermark {
                order: GammaOrder::CreatedAt,
                ..
            })
        )
    });
    assert!(
        listing.is_some() && listing < watermark,
        "{listing:?} {watermark:?}"
    );
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_late_market_read_by_id_in_a_failed_round_is_listed_and_closed_once_by_the_ordered_read()
{
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    let (late, closing) = (gamma_market(4, at(5)), closed_market(6, at(6)));
    // The first round reads both by id, then its incremental reads fail.
    let by_id = page(&[late.clone(), closing.clone()]);
    world.gamma.on("/markets/keyset", move |request| {
        if param(request, "order").is_some() {
            return Reply::Body {
                status: 500,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            };
        }
        ok(&by_id)
    });
    let running = world.start(&[]);
    within_a_while(running.catalogue.markets(&[condition(4), condition(6)]))
        .await
        .unwrap();
    let mut rounds = running.catalogue.rounds();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row == 1))
        .await
        .unwrap();
    assert_eq!(running.fact_keys(), [], "a read by id reports nothing");

    // The next round's ordered reads report both, once.
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("open", vec![late.clone(), closing.clone()]),
        ("createdAt", vec![late]),
        ("closedTime", vec![closing]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    world.next_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(4), stage(6, MarketStageKind::Closed, 0)]
    );
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_hint_replayed_after_a_read_by_id_stored_a_historical_market_lists_nothing() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // In use and closed long before the watermarks: the read by id stores it as history.
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "open",
        vec![closed_market(7, at(-100))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    within_a_while(running.catalogue.markets(&[condition(7)]))
        .await
        .unwrap();
    let catalogue = world.first_round(&running).await;
    // The socket repeats market 7's frame.
    running.hints.send(hint(7)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(running.fact_keys(), []);
    catalogue.stop().await;
    running.stop().await;
}

/// Closed market `k` of many, closed at `closed`.
#[cfg(test)]
fn numbered_closure(k: u32, closed: UtcMillis) -> Value {
    let mut bytes = [0x13_u8; 32];
    bytes[28..].copy_from_slice(&k.to_be_bytes());
    let tokens = [0_u8, 1].map(|side| {
        let mut token = bytes;
        token[0] = 0x9b;
        token[1] = side;
        TokenId::from_be_bytes(token).to_string()
    });
    let mut market = closed_market(1, closed);
    market["id"] = json!(format!("{}", 10_000 + k));
    market["conditionId"] = json!(ConditionId::from_bytes(bytes).to_string());
    market["clobTokenIds"] = json!(serde_json::to_string(&tokens).unwrap());
    market
}

#[tokio::test]
async fn a_read_by_id_during_a_closures_baseline_reports_no_closure() {
    let world = World::new().await;
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: at(0),
        })
        .await;
    // 1,001 markets closed at once since the sync's sample: the baseline reads 1,000 a round.
    let closures: Vec<Value> = (0..1_001).map(|k| numbered_closure(k, at(60))).collect();
    let last = closures[1_000]["conditionId"].as_str().unwrap().to_owned();
    world.gamma.on("/markets/keyset", move |request| {
        let asked: Vec<&str> = request
            .query
            .iter()
            .filter(|(key, _)| key == "condition_ids")
            .map(|(_, id)| id.as_str())
            .collect();
        if !asked.is_empty() {
            let found: Vec<Value> = closures
                .iter()
                .filter(|market| asked.contains(&market["conditionId"].as_str().unwrap()))
                .cloned()
                .collect();
            return ok(&page(&found));
        }
        if param(request, "order") != Some("closedTime") {
            return ok(EMPTY_PAGE);
        }
        let limit: usize = param(request, "limit").unwrap().parse().unwrap();
        let offset: usize = param(request, "after_cursor").map_or(0, |at| at.parse().unwrap());
        let end = offset.saturating_add(limit).min(closures.len());
        let next = (end < closures.len()).then(|| end.to_string());
        let body = json!({"markets": closures[offset.min(end)..end], "next_cursor": next});
        ok(&serde_json::to_vec(&body).unwrap())
    });
    let running = world.start(&[]);
    let mut rounds = running.catalogue.rounds();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    // The market the baseline has not reached yet is asked for by id before the next round.
    let unreached: ConditionId = last.parse().unwrap();
    within_a_while(running.catalogue.markets(&[unreached]))
        .await
        .unwrap();
    world.next_round(&running).await;
    assert_eq!(running.fact_keys(), []);
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_hint_waiting_for_a_historical_closed_market_stays_waiting_after_a_read_by_id() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // Closed long ago: only the read by id shows it, as main's ordered reads never would.
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "open",
        vec![closed_market(7, at(-100))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    running.hints.send(hint(7)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    within_a_while(running.catalogue.markets(&[condition(7)]))
        .await
        .unwrap();
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [], "still waiting, as on main");
    catalogue.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_new_market_first_seen_closed_by_id_before_its_hint_is_listed_by_the_closed_time_read() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // New, and already closed when Gamma first shows it: the read by id stores it first.
    let pages = Arc::new(Mutex::new(BTreeMap::from([(
        "open",
        vec![closed_market(8, at(25))],
    )])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    within_a_while(running.catalogue.markets(&[condition(8)]))
        .await
        .unwrap();
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), []);

    // Its CLOB frame comes next and waits, as on main; the `closedTime` read confirms it.
    running.hints.send(hint(8)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    pages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("closedTime", vec![closed_market(8, at(25))]);
    world.next_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(8), stage(8, MarketStageKind::Closed, 0)]
    );
    catalogue.stop().await;
    running.stop().await;
}

/// The store, pausing once right after it writes `watched`, until opened; it counts the lone
/// reads of `watched`.
struct PausingStore {
    store: Arc<SqliteStore>,
    watched: ConditionId,
    paused: AtomicBool,
    written: Notify,
    gate: Semaphore,
    lookups: AtomicUsize,
}

#[cfg(test)]
impl PausingStore {
    fn new(store: &Arc<SqliteStore>, watched: ConditionId) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::clone(store),
            watched,
            paused: AtomicBool::new(false),
            written: Notify::new(),
            gate: Semaphore::new(0),
            lookups: AtomicUsize::new(0),
        })
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl MarketStore for PausingStore {
    async fn upsert_markets(
        &self,
        markets: Vec<CatalogueMarket>,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let writes_watched = markets
            .iter()
            .any(|market| market.condition_id == self.watched);
        MarketStore::upsert_markets(self.store.as_ref(), markets, now).await?;
        if writes_watched && !self.paused.swap(true, Ordering::SeqCst) {
            self.written.notify_one();
            let _opened = self.gate.acquire().await;
        }
        Ok(())
    }

    async fn markets(&self, conditions: &[ConditionId]) -> StoreResult<Vec<CatalogueMarket>> {
        if conditions == [self.watched] {
            self.lookups.fetch_add(1, Ordering::SeqCst);
        }
        MarketStore::markets(self.store.as_ref(), conditions).await
    }

    async fn put_tokens(&self, entries: Vec<TokenEntry>) -> StoreResult<()> {
        MarketStore::put_tokens(self.store.as_ref(), entries).await
    }

    async fn tokens(&self, tokens: &[TokenId]) -> StoreResult<Vec<TokenEntry>> {
        MarketStore::tokens(self.store.as_ref(), tokens).await
    }

    async fn search_markets(
        &self,
        query: &MarketQuery,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<MarketHit>> {
        MarketStore::search_markets(self.store.as_ref(), query, limit).await
    }

    async fn market_by_slug(&self, slug: &MarketSlug) -> StoreResult<Option<MarketHit>> {
        MarketStore::market_by_slug(self.store.as_ref(), slug).await
    }
}

impl SourceCursors for PausingStore {
    async fn source_cursors(&self, keys: &[CursorKey]) -> StoreResult<Vec<SourceCursor>> {
        SourceCursors::source_cursors(self.store.as_ref(), keys).await
    }

    async fn set_coverage(&self, coverage: Vec<(ChainFilter, BlockNumber)>) -> StoreResult<()> {
        SourceCursors::set_coverage(self.store.as_ref(), coverage).await
    }

    async fn delete_source_cursors(&self, keys: Vec<CursorKey>) -> StoreResult<u64> {
        SourceCursors::delete_source_cursors(self.store.as_ref(), keys).await
    }
}

/// Market `n` created at `created` and closed at `closed`.
#[cfg(test)]
fn created_and_closed(n: u8, created: UtcMillis, closed: UtcMillis) -> Value {
    let mut market = closed_market(n, closed);
    market["createdAt"] = json!(iso(created));
    market
}

#[tokio::test]
async fn a_hint_that_reads_the_store_right_after_a_read_by_id_writes_it_still_waits() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // New, already closed when Gamma first shows it, and created long ago by Gamma's clock.
    let market = created_and_closed(8, at(-100), at(25));
    let pages = Arc::new(Mutex::new(BTreeMap::from([("open", vec![market.clone()])])));
    world.gamma_serves(Arc::clone(&pages));
    let store = PausingStore::new(&world.store, condition(8));
    let running = world.start_with(
        &[],
        Arc::clone(&store),
        |lane| Arc::clone(lane) as Arc<dyn FactSink>,
        Sinks::Lifecycle,
    );
    within_a_while(running.catalogue.markets(&[condition(8)]))
        .await
        .unwrap();
    let mut rounds = running.catalogue.rounds();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });

    // The read by id has written the market and is held there; the CLOB frame comes now and
    // reads the store.
    within_a_while(store.written.notified()).await;
    let lookups = store.lookups();
    running.hints.send(hint(8)).unwrap();
    eventually(|| async { store.lookups() > lookups }).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    store.gate.add_permits(1);
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    assert_eq!(running.fact_keys(), []);

    pages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("closedTime", vec![market]);
    world.next_round(&running).await;
    assert_eq!(
        running.fact_keys(),
        [listed(8), stage(8, MarketStageKind::Closed, 0)]
    );
    assert_eq!(
        running.facts()[0].source,
        SourceRef::Clob,
        "the hint's listing"
    );
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn what_a_read_by_id_found_outlasts_two_hours_of_failing_closures() {
    let world = World::new().await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    let market = created_and_closed(8, at(-100), at(25));
    let by_id = page(std::slice::from_ref(&market));
    let closures = Arc::new(Mutex::new(None::<Vec<u8>>));
    let serving = Arc::clone(&closures);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            None => ok(&by_id),
            Some("closedTime") => match serving.lock().unwrap().clone() {
                Some(body) => ok(&body),
                None => Reply::Body {
                    status: 500,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                },
            },
            Some(_) => ok(EMPTY_PAGE),
        }
    });
    let running = world.start(&[]);
    within_a_while(running.catalogue.markets(&[condition(8)]))
        .await
        .unwrap();
    let mut rounds = running.catalogue.rounds();
    let (stop, signal) = stop_signal();
    let catalogue = running.catalogue.clone();
    let task = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row == 1))
        .await
        .unwrap();

    // Over two hours later, still failing, the market is read by id again.
    within_a_while(running.catalogue.markets(&[condition(8)]))
        .await
        .unwrap();
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(Duration::from_secs(2 * 3_600 + 60));
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row == 2))
        .await
        .unwrap();
    assert_eq!(running.fact_keys(), []);

    // A fresh frame, then closures recover.
    running.hints.send(hint(8)).unwrap();
    eventually(|| async { running.lifecycle.stats().hints == 1 }).await;
    *closures.lock().unwrap() = Some(page(&[market]));
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(CATALOGUE_EVERY);
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row == 0))
        .await
        .unwrap();
    assert_eq!(
        running.fact_keys(),
        [listed(8), stage(8, MarketStageKind::Closed, 0)]
    );
    assert_eq!(
        running.facts()[0].source,
        SourceRef::Clob,
        "the hint's listing"
    );
    CatalogueRun { stop, task }.stop().await;
    running.stop().await;
}

#[tokio::test]
async fn a_market_a_read_by_id_closes_below_the_watermark_is_still_closed_by_the_closed_time_read()
{
    let world = World::new().await;
    world.catalogue(&[6]).await;
    world.synced_at(at(10)).await;
    world.clock.advance(Duration::from_secs(20));
    // Stored open; it closed 4 s below the `closedTime` watermark, and is read by id first.
    let closing = closed_market(6, at(6));
    let pages = Arc::new(Mutex::new(BTreeMap::from([
        ("open", vec![closing.clone()]),
        ("closedTime", vec![closing]),
    ])));
    world.gamma_serves(Arc::clone(&pages));
    let running = world.start(&[]);
    within_a_while(running.catalogue.markets(&[condition(6)]))
        .await
        .unwrap();
    let catalogue = world.first_round(&running).await;
    assert_eq!(running.fact_keys(), [stage(6, MarketStageKind::Closed, 0)]);
    catalogue.stop().await;
    running.stop().await;
}
