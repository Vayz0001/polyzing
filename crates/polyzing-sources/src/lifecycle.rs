//! Market lifecycle: `MarketListed` from a CLOB hint confirmed by Gamma, closures, and resolution
//! stages from `/v2/resolutions` and chain events, each emitted once (A §3.4).
//!
//! **Listings.** A market is listed once, whichever source shows it first: Gamma's `createdAt`
//! read, or a CLOB `new_market` hint for a market the catalogue holds. A hint for a market the
//! catalogue does not hold yet waits for Gamma to show it in any read, its first sync and first
//! reads included. Otherwise the sync and an ordering's first read are a baseline, so a start is
//! never a burst of listings.
//!
//! What is new is decided from the store, not from seen facts, so it holds at any downtime. An
//! incremental `createdAt` read lists a market created after the watermark the read started
//! from, or one no read had stored before. A market in the overlap, at or before that watermark
//! and stored already, was found by an earlier read, before a restart too, and is not listed
//! again; a baseline market is stored by the baseline.
//!
//! A read by id (a market in use, refreshed for its tags and the rest) decides nothing: it
//! lists and closes nothing, confirms no hint and marks nothing as stored first. Per run,
//! lifecycle learns what the store held of a market before a read by id writes it, and when
//! that write stores it first or stores it closed, judges the ordered reads (the sync, first
//! and incremental reads) and the hints by what the store held before, until an ordered read
//! handles the market. It is learnt before the write, so a hint never sees the write without
//! it, and kept however long the ordered reads fail, for at most [`BY_ID_MEMORY`] markets: past
//! that the oldest is forgotten, counted in `lifecycle_by_id_memory_evicted_total`. Within a
//! run, listings and closures then come as if no read by id had run.
//!
//! A hint for a market the store holds is news only when an incremental read of this run stored
//! it first, or before any `createdAt` read set a watermark; otherwise Gamma's reads decided it
//! by its `createdAt`, so a frame the socket repeats after a restart, whatever
//! its stamp, lists nothing. A waiting hint is confirmed only by a market new to the store. A
//! listing or closure is recorded only once sent. Listed conditions and waiting hints are
//! remembered for [`LISTING_MEMORY`].
//!
//! **Closures** come from Gamma's `closedTime` read, keyed `mkt:<condition>:closed:0`, by the
//! same rule: closed after the read's starting watermark, or stored open or not at all before.
//! A closed market the store did not hold, open for a while and created no more than the overlap
//! below the `createdAt` watermark or after it, is listed first: the `createdAt` read lists open
//! markets only, so one listed and closed between two 30 s reads would otherwise never be.
//! A watermark commits only after the facts before it, so a market stored before a crash that
//! came before its watermark is still newer than the watermark after the restart, and is
//! reported then; if its fact had committed, seen facts drop the repeat.
//!
//! Known gap: a late market, at or below its ordering's restored watermark, that any Gamma read
//! stored before a crash or a demand stop, and whose listing or closure never committed, is not
//! reported: afterwards it is stored and inside the overlap, like one already reported. A read
//! by id is one such read: a restart between it and the ordered read that would have reported
//! the market forgets what the store held before it, as the `updatedAt` read it replaced did.
//! Telling the two apart needs a durable record of what was reported, which `source_cursors`
//! cannot hold without a migration.
//!
//! Accepted residual: a hinted market Gamma gives no `createdAt` is skipped by the `createdAt`
//! read (counted in `gamma_markets_untimed_total`; 0 of 200 in live data), so only a read that
//! shows it closed, the sync or a first read confirms its waiting hint. If it stays open past
//! [`LISTING_MEMORY`], the hint and its listing are lost; the `updatedAt` read this replaced
//! confirmed it.
//!
//! **Resolution stages** come from the `/v2/resolutions` poller
//! ([`crate::data_api::resolutions`]) for watched markets, and from the chain's finalized
//! resolutions for every market. The last stage emitted per condition is kept in
//! `source_cursors`, sent as `FactsItem::Cursor` after its fact, and only a change from it is
//! emitted, so neither a restart nor a second source repeats a stage. A proposal after a dispute
//! is the next revision: proposed 0, disputed 0, proposed 1. `Resolved` is final. One lock is
//! held from reading a condition's last stage through sending its fact and cursor, so the
//! poller and the chain never interleave: stages only move forward, in memory, on the lane and
//! in the store.
//!
//! Facts carry the catalogue's tags, so rules that select by tag see them. A stage of a market
//! the catalogue does not hold waits for it, up to [`UNTAGGED_HOLD`]: it is emitted as soon as a
//! catalogue read stores the market, or after the hold untagged, counted in
//! `lifecycle_untagged_total`. Nothing is emitted while no rule needs lifecycle events
//! (A §3.12).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use futures_util::future::{self, BoxFuture};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{EventKind, MarketRef, MarketStage, MarketStageKind};
use polyzing_core::ids::{ConditionId, EventId};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{
    CursorKey, EngineStopped, FactSink, FactsItem, GammaOrder, SourceCursor, StopSignal,
};
use polyzing_core::severity::Scope;
use polyzing_store::error::StoreError;
use polyzing_store::markets::CatalogueMarket;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

use crate::chain::ChainResolution;
use crate::clob::MarketHint;
use crate::data_api::client::ApiError;
use crate::data_api::tokens::{DynStore, TokenResolver};
use crate::gamma::catalogue::{
    Catalogue, CatalogueListener, CatalogueRead, OVERLAP, ReadMarket, Stored,
};

/// The most markets lifecycle remembers a read by id stored first or closed; past it the oldest
/// is forgotten and counted in `lifecycle_by_id_memory_evicted_total`.
const BY_ID_MEMORY: usize = 10_000;

/// How long a listed condition and a waiting hint are remembered: the seen-facts horizon, past
/// which a repeat is no longer a no-op anyway.
pub const LISTING_MEMORY: Duration = Duration::from_secs(2 * 60 * 60);

/// How long a stage of a market the catalogue does not hold waits for it before it is emitted
/// without tags: two catalogue rounds, 30 s apart; the first reads the market by id, the second
/// is its retry.
pub const UNTAGGED_HOLD: Duration = Duration::from_secs(60);

/// How long the catalogue lookup of due stages waits after it failed: a third of a catalogue
/// round, so a store that recovers serves the next try well before the next round.
pub const LOOKUP_RETRY: Duration = Duration::from_secs(10);

/// The most conditions whose last stage is kept in memory; past it the memory starts again from
/// the store, which holds every stage emitted.
const STAGE_MEMORY: usize = 100_000;

/// The provider named on stages from chain resolutions. `ChainResolution` does not name the
/// provider that carried it, so these stages name the chain itself until it does.
const CHAIN_PROVIDER: &str = "polygon";

/// What lifecycle needs.
pub struct LifecycleDeps {
    /// The market catalogue: it confirms listings and gives facts their tags.
    pub catalogue: Catalogue,
    /// The token resolver, pre-warmed from new-market hints.
    pub tokens: TokenResolver,
    /// The facts lane: the one the catalogue sends on, so the listings and closures lifecycle
    /// sends while the catalogue hands it a read go before that read's watermark.
    pub facts: Arc<dyn FactSink>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// What rules need: lifecycle events, and the markets whose resolutions are polled.
    pub interest: watch::Receiver<Arc<SourceInterest>>,
}

impl fmt::Debug for LifecycleDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LifecycleDeps").finish_non_exhaustive()
    }
}

/// What lifecycle has counted since it was built.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LifecycleStats {
    /// CLOB hints handled.
    pub hints: u64,
    /// Chain resolutions handled.
    pub chain_resolutions: u64,
    /// `/v2/resolutions` statuses that are no known stage, ignored.
    pub unknown_statuses: u64,
    /// Markets whose stages were emitted without tags: the catalogue did not hold them within
    /// [`UNTAGGED_HOLD`].
    pub untagged: u64,
}

/// Why a lifecycle step stopped.
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    /// A Data API read failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The engine has stopped.
    #[error(transparent)]
    Stopped(#[from] EngineStopped),
}

/// A resolution stage some source observed for a market.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Observed {
    /// The market's condition.
    pub(crate) condition: ConditionId,
    /// A resolution stage: proposed, disputed or resolved.
    pub(crate) stage: MarketStageKind,
    /// The outcome slot proposed or won, when the source names one.
    pub(crate) slot: Option<usize>,
    /// When it happened, as the source tells.
    pub(crate) occurred_at: UtcMillis,
}

/// The process's market lifecycle; clones share it.
#[derive(Clone, Debug)]
pub struct Lifecycle {
    inner: Arc<Inner>,
}

/// A stage emitted and its revision.
type Reached = (MarketStageKind, u16);

struct Inner {
    catalogue: Catalogue,
    tokens: TokenResolver,
    store: Arc<dyn DynStore>,
    facts: Arc<dyn FactSink>,
    clock: Arc<dyn Clock>,
    interest: watch::Receiver<Arc<SourceInterest>>,
    listings: Mutex<Listings>,
    /// Held from reading a condition's last stage through sending its fact and cursor, so two
    /// sources never interleave their stages.
    stages: AsyncMutex<Stages>,
    /// Woken when a stage starts waiting for the catalogue.
    waiting: Notify,
    hints: AtomicU64,
    chain_resolutions: AtomicU64,
    unknown_statuses: AtomicU64,
    untagged: AtomicU64,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lifecycle")
            .field("hints", &self.hints)
            .field("chain_resolutions", &self.chain_resolutions)
            .finish_non_exhaustive()
    }
}

/// Listed conditions, hints waiting for Gamma and markets incremental reads stored, each with
/// when it was remembered.
#[derive(Debug, Default)]
struct Listings {
    listed: HashMap<ConditionId, UtcMillis>,
    /// Hinted conditions the catalogue did not hold yet: the hint's time, and when it came.
    waiting: HashMap<ConditionId, (UtcMillis, UtcMillis)>,
    /// Markets an incremental read stored first, which a later read of this run still lists.
    entered: HashMap<ConditionId, UtcMillis>,
    /// Markets an incremental read stored closed, unknown or open before, which a later read of
    /// this run still closes.
    closing: HashMap<ConditionId, UtcMillis>,
    /// What the store held of markets before a read by id of this run first stored them or
    /// stored them closed, and when, until an ordered read handles them: never by age, at most
    /// [`BY_ID_MEMORY`], the oldest evicted first.
    before_by_id: HashMap<ConditionId, (Stored, UtcMillis)>,
}

impl Listings {
    fn forget_before(&mut self, floor: UtcMillis) {
        self.listed.retain(|_, at| *at >= floor);
        self.waiting.retain(|_, (_, at)| *at >= floor);
        self.entered.retain(|_, at| *at >= floor);
        self.closing.retain(|_, at| *at >= floor);
    }

    /// Remembers what the store held of `row`'s market when a read by id stores it first or
    /// stores it closed, unless an earlier read by id did.
    fn read_by_id(&mut self, row: &ReadMarket, now: UtcMillis) {
        let changes = match row.stored {
            Stored::Absent => true,
            Stored::Open => row.market.closed,
            Stored::Closed => false,
        };
        let condition = row.market.condition_id;
        if !changes || self.before_by_id.contains_key(&condition) {
            return;
        }
        if self.before_by_id.len() >= BY_ID_MEMORY
            && let Some(oldest) = self
                .before_by_id
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(oldest, _)| *oldest)
        {
            self.before_by_id.remove(&oldest);
            metrics::counter!("lifecycle_by_id_memory_evicted_total").increment(1);
        }
        self.before_by_id.insert(condition, (row.stored, now));
    }

    /// Whether the store held `condition`'s market only because a read by id stored it.
    fn absent_but_by_id(&self, condition: &ConditionId) -> bool {
        self.before_by_id
            .get(condition)
            .is_some_and(|(stored, _)| *stored == Stored::Absent)
    }

    /// Records `reported` as sent at `now`.
    fn record(&mut self, reported: Reported, now: UtcMillis) {
        match reported {
            Reported::Listed(condition) => {
                self.claim(condition, now);
                self.entered.remove(&condition);
            }
            Reported::Closed(condition) => {
                self.closing.remove(&condition);
            }
        }
    }

    /// Takes `condition` as listed now, unless it already is: returns the time of its waiting
    /// hint, if any, or `None` when it was listed already.
    fn claim(&mut self, condition: ConditionId, now: UtcMillis) -> Option<Option<UtcMillis>> {
        match self.listed.entry(condition) {
            Entry::Occupied(_) => None,
            Entry::Vacant(slot) => {
                slot.insert(now);
                Some(self.waiting.remove(&condition).map(|(hinted, _)| hinted))
            }
        }
    }
}

/// A listing or closure, recorded in [`Listings`] only once it is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reported {
    Listed(ConditionId),
    Closed(ConditionId),
}

/// The last stage of conditions and the stages waiting for the catalogue.
#[derive(Debug, Default)]
struct Stages {
    last: HashMap<ConditionId, Remembered>,
    /// Stages of markets the catalogue did not hold, by condition, in the order seen.
    pending: HashMap<ConditionId, Pending>,
    /// When to try again after the catalogue lookup of due stages failed.
    retry_at: Option<UtcMillis>,
}

/// A condition's last stage, once read from the store: `None` when none was emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Remembered {
    reached: Option<Reached>,
    /// When this process emitted it; `None` when it came from the store.
    emitted: Option<UtcMillis>,
}

impl Remembered {
    const NONE: Self = Self {
        reached: None,
        emitted: None,
    };
}

/// Stages of one market waiting for the catalogue, since the first came.
#[derive(Debug)]
struct Pending {
    since: UtcMillis,
    seen: VecDeque<Seen>,
}

/// A stage as a source observed it.
#[derive(Clone, Debug)]
struct Seen {
    observed: Observed,
    source: SourceRef,
    finality: Finality,
}

impl Stages {
    /// The stage `condition` reaches once its pending stages are emitted.
    fn latest(&self, condition: ConditionId) -> Option<Reached> {
        let last = self.last.get(&condition).and_then(|last| last.reached);
        self.pending.get(&condition).map_or(last, |pending| {
            pending.seen.iter().fold(last, |last, seen| {
                next_stage(last, seen.observed.stage).or(last)
            })
        })
    }

    /// Makes room for `room` more conditions under `capacity`. Keeps `batch`, the conditions
    /// being decided, those with pending stages, and stages emitted since `floor`, whose
    /// cursors may not be committed yet; any other is in the store as remembered.
    fn evict(&mut self, batch: &[ConditionId], room: usize, floor: UtcMillis, capacity: usize) {
        if self.last.len().saturating_add(room) <= capacity {
            return;
        }
        let pending = &self.pending;
        self.last.retain(|condition, last| {
            batch.contains(condition)
                || pending.contains_key(condition)
                || last.emitted.is_some_and(|at| at >= floor)
        });
    }
}

/// The catalogue's listener. Weak, because lifecycle holds the catalogue.
struct Listener(Weak<Inner>);

impl CatalogueListener for Listener {
    fn before_write(&self, read: CatalogueRead, markets: &[ReadMarket]) {
        if read == CatalogueRead::ById
            && let Some(inner) = self.0.upgrade()
        {
            let now = inner.clock.now();
            let mut listings = inner.listings();
            for row in markets {
                listings.read_by_id(row, now);
            }
        }
    }

    fn read<'a>(
        &'a self,
        read: CatalogueRead,
        markets: &'a [ReadMarket],
    ) -> BoxFuture<'a, Vec<FactsItem>> {
        Box::pin(async move {
            if let Some(inner) = self.0.upgrade() {
                // A failure is logged; the catalogue finds out about a stopped engine itself.
                let _stopped = stopped(inner.report(read, markets).await);
            }
            // Lifecycle sends its facts itself (see `Inner::report`).
            Vec::new()
        })
    }
}

impl Lifecycle {
    /// Lifecycle over `deps`, set as the catalogue's listener. It sends nothing until hints,
    /// chain resolutions, catalogue reads or the resolutions poller give it something.
    #[must_use]
    pub fn new(deps: LifecycleDeps) -> Self {
        let LifecycleDeps {
            catalogue,
            tokens,
            facts,
            clock,
            interest,
        } = deps;
        let inner = Arc::new(Inner {
            store: tokens.store(),
            catalogue,
            tokens,
            facts,
            clock,
            interest,
            listings: Mutex::new(Listings::default()),
            stages: AsyncMutex::new(Stages::default()),
            waiting: Notify::new(),
            hints: AtomicU64::new(0),
            chain_resolutions: AtomicU64::new(0),
            unknown_statuses: AtomicU64::new(0),
            untagged: AtomicU64::new(0),
        });
        inner
            .catalogue
            .set_listener(Arc::new(Listener(Arc::downgrade(&inner))));
        Self { inner }
    }

    /// What lifecycle has counted so far.
    #[must_use]
    pub fn stats(&self) -> LifecycleStats {
        LifecycleStats {
            hints: self.inner.hints.load(Ordering::Relaxed),
            chain_resolutions: self.inner.chain_resolutions.load(Ordering::Relaxed),
            unknown_statuses: self.inner.unknown_statuses.load(Ordering::Relaxed),
            untagged: self.inner.untagged.load(Ordering::Relaxed),
        }
    }

    /// Handles CLOB hints and chain resolutions, and emits stages that waited
    /// [`UNTAGGED_HOLD`] for the catalogue, until `stop` or until the engine stops. A receiver
    /// that falls behind loses some, which Gamma's `createdAt` read and `/v2/resolutions`
    /// recover (A §3.2); a failed step is logged.
    pub async fn run(
        &self,
        stop: StopSignal,
        hints: broadcast::Receiver<MarketHint>,
        resolutions: broadcast::Receiver<ChainResolution>,
    ) {
        let work = pin!(self.inner.work(hints, resolutions));
        future::select(pin!(stop.stopped()), work).await;
    }

    /// The clock lifecycle runs on.
    pub(crate) fn clock(&self) -> &dyn Clock {
        self.inner.clock.as_ref()
    }

    /// The watched markets whose resolutions are polled; none while no rule needs them.
    pub(crate) fn watched(&self) -> Vec<ConditionId> {
        let interest = self.inner.interest.borrow();
        if !interest.parts.contains(&SourcePart::Resolutions) {
            return Vec::new();
        }
        interest.markets.keys().copied().collect()
    }

    /// Counts a `/v2/resolutions` status that is no known stage.
    pub(crate) fn unknown_status(&self, status: &str) {
        self.inner.unknown_statuses.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("lifecycle_unknown_resolution_status_total").increment(1);
        tracing::debug!(status, "ignored an unknown resolution status");
    }

    /// Emits each of `observed` that changes its market's last stage, with `source` and
    /// `finality`, each fact followed by its stage cursor; a market the catalogue does not hold
    /// waits for it first.
    pub(crate) async fn observe(
        &self,
        observed: Vec<Observed>,
        source: &SourceRef,
        finality: Finality,
    ) -> Result<(), LifecycleError> {
        self.inner.observe(observed, source, finality).await
    }
}

/// Whether a step failed only because the engine stopped.
fn stopped(step: Result<(), LifecycleError>) -> bool {
    match step {
        Ok(()) => false,
        Err(LifecycleError::Stopped(_)) => true,
        Err(error) => {
            metrics::counter!("lifecycle_errors_total").increment(1);
            tracing::warn!(%error, "a lifecycle step failed");
            false
        }
    }
}

/// The stage to emit when a market whose last emitted stage is `last` is seen at `seen`, a
/// resolution stage; `None` when that is no change. A proposal after a dispute is the next
/// revision; nothing follows `Resolved`.
fn next_stage(last: Option<Reached>, seen: MarketStageKind) -> Option<Reached> {
    use MarketStageKind::{Closed, ResolutionDisputed, ResolutionProposed, Resolved};
    match (last, seen) {
        (Some((Resolved, _)), _) | (_, Closed) => None,
        (_, Resolved) => Some((Resolved, 0)),
        (Some((ResolutionDisputed, _)), ResolutionDisputed)
        | (Some((ResolutionProposed, _)), ResolutionProposed) => None,
        (Some((ResolutionProposed, revision)), ResolutionDisputed) => {
            Some((ResolutionDisputed, revision))
        }
        (Some((ResolutionDisputed, revision)), ResolutionProposed) => {
            Some((ResolutionProposed, revision.saturating_add(1)))
        }
        (None | Some((Closed, _)), stage) => Some((stage, 0)),
    }
}

/// The one slot of `paying` that is true, if exactly one is: the winning outcome.
pub(crate) fn winner(paying: impl IntoIterator<Item = bool>) -> Option<usize> {
    let mut slots = paying
        .into_iter()
        .enumerate()
        .filter_map(|(slot, pays)| pays.then_some(slot));
    match (slots.next(), slots.next()) {
        (Some(slot), None) => Some(slot),
        _ => None,
    }
}

/// The public envelope of a market fact observed at `observed_at`.
fn envelope(
    fact_key: FactKey,
    kind: EventKind,
    source: SourceRef,
    occurred_at: UtcMillis,
    observed_at: UtcMillis,
    finality: Finality,
) -> FactsItem {
    FactsItem::Fact(Box::new(Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(observed_at),
        fact_key,
        revision: 0,
        scope: Scope::Public,
        source,
        occurred_at,
        observed_at,
        finality,
        delayed: false,
        kind,
    }))
}

/// `market`'s listing.
fn listing(
    market: &CatalogueMarket,
    source: SourceRef,
    occurred_at: UtcMillis,
    now: UtcMillis,
) -> FactsItem {
    let kind = EventKind::MarketListed(MarketRef {
        condition_id: market.condition_id,
        question: market.question.clone(),
        outcome: None,
        tags: market.tags.clone(),
        end_date: market.end_date,
        protocol: market.protocol,
    });
    let key = FactKey::market_listed(market.condition_id);
    envelope(key, kind, source, occurred_at, now, Finality::NotApplicable)
}

/// `market`'s closure at `closed_at`.
fn closure(market: &CatalogueMarket, closed_at: UtcMillis, now: UtcMillis) -> FactsItem {
    let stage = stage_fact(
        market.condition_id,
        (MarketStageKind::Closed, 0),
        None,
        Some(market),
    );
    let key = stage.fact_key();
    let kind = EventKind::MarketLifecycle(stage);
    envelope(
        key,
        kind,
        SourceRef::Gamma,
        closed_at,
        now,
        Finality::NotApplicable,
    )
}

/// The fact of `seen` reaching `reached`, with the tags of its catalogue `market` when known,
/// and the stage cursor that follows it.
fn stage_items(
    seen: Seen,
    reached: Reached,
    market: Option<&CatalogueMarket>,
    now: UtcMillis,
) -> [FactsItem; 2] {
    let Seen {
        observed,
        source,
        finality,
    } = seen;
    let stage = stage_fact(observed.condition, reached, observed.slot, market);
    let fact = envelope(
        stage.fact_key(),
        EventKind::MarketLifecycle(stage),
        source,
        observed.occurred_at,
        now,
        finality,
    );
    let cursor = FactsItem::Cursor(SourceCursor::ResolutionStage {
        condition: observed.condition,
        stage: reached.0,
        revision: reached.1,
    });
    [fact, cursor]
}

/// Records `row` as stored first by a read of this run: entered when the store did not hold
/// it, closing when the store did not hold it closed.
fn first_stored(listings: &mut Listings, row: &ReadMarket, now: UtcMillis) {
    let condition = row.market.condition_id;
    if row.stored == Stored::Absent {
        listings.entered.insert(condition, now);
    }
    if row.market.closed && row.stored != Stored::Closed {
        listings.closing.insert(condition, now);
    }
}

/// What an incremental read of `order` from watermark `mark` reports of `row`: a listing
/// from `createdAt`, a closure from `closedTime`, each only when new (see the module docs).
/// Nothing is recorded as reported until it is sent.
fn news(
    listings: &mut Listings,
    order: GammaOrder,
    mark: UtcMillis,
    row: &ReadMarket,
    now: UtcMillis,
) -> Option<(FactsItem, Reported)> {
    first_stored(listings, row, now);
    let market = &row.market;
    let condition = market.condition_id;
    match order {
        GammaOrder::CreatedAt => {
            let created_at = row.created_at?;
            let entered = listings.entered.contains_key(&condition);
            let new = (entered || created_at > mark) && !listings.listed.contains_key(&condition);
            new.then(|| {
                (
                    listing(market, SourceRef::Gamma, created_at, now),
                    Reported::Listed(condition),
                )
            })
        }
        GammaOrder::ClosedTime => {
            let closed_at = row.closed_time?;
            let closing = listings.closing.contains_key(&condition);
            (market.closed && (closing || closed_at > mark))
                .then(|| (closure(market, closed_at, now), Reported::Closed(condition)))
        }
        GammaOrder::UpdatedAt => None,
    }
}

/// The stage fact of `condition` reaching `reached`, with the outcome in `slot` and the tags
/// of its catalogue `market`, when known.
fn stage_fact(
    condition: ConditionId,
    reached: Reached,
    slot: Option<usize>,
    market: Option<&CatalogueMarket>,
) -> MarketStage {
    let (stage, revision) = reached;
    MarketStage {
        condition_id: condition,
        stage,
        revision,
        outcome: slot
            .zip(market)
            .and_then(|(slot, market)| market.outcomes.get(slot))
            .map(|outcome| outcome.label.clone()),
        tags: market.map(|market| market.tags.clone()).unwrap_or_default(),
    }
}

impl Inner {
    fn listings(&self) -> MutexGuard<'_, Listings> {
        self.listings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a rule needs lifecycle events.
    fn wanted(&self) -> bool {
        self.interest
            .borrow()
            .parts
            .contains(&SourcePart::Lifecycle)
    }

    async fn work(
        &self,
        mut hints: broadcast::Receiver<MarketHint>,
        mut resolutions: broadcast::Receiver<ChainResolution>,
    ) {
        let (mut hints_open, mut resolutions_open) = (true, true);
        loop {
            let step = tokio::select! {
                hint = hints.recv(), if hints_open => match hint {
                    Ok(hint) => self.hint(hint).await,
                    Err(RecvError::Lagged(missed)) => {
                        lagged("hints", missed);
                        Ok(())
                    }
                    Err(RecvError::Closed) => {
                        hints_open = false;
                        Ok(())
                    }
                },
                resolution = resolutions.recv(), if resolutions_open => match resolution {
                    Ok(resolution) => self.chain_resolution(resolution).await,
                    Err(RecvError::Lagged(missed)) => {
                        lagged("chain_resolutions", missed);
                        Ok(())
                    }
                    Err(RecvError::Closed) => {
                        resolutions_open = false;
                        Ok(())
                    }
                },
                () = self.until_due() => self.settle_due().await,
            };
            if stopped(step) {
                return;
            }
        }
    }

    /// Waits until a pending stage has waited [`UNTAGGED_HOLD`]. Cancel-safe: it only waits.
    async fn until_due(&self) {
        loop {
            let (oldest, retry_at) = {
                let stages = self.stages.lock().await;
                let oldest = stages.pending.values().map(|pending| pending.since).min();
                (oldest, stages.retry_at)
            };
            match oldest {
                Some(since) => {
                    let due = since.saturating_add(UNTAGGED_HOLD);
                    let deadline = retry_at.map_or(due, |retry_at| retry_at.max(due));
                    self.clock.sleep_until(deadline).await;
                    return;
                }
                None => self.waiting.notified().await,
            }
        }
    }

    /// Emits the pending stages that have waited [`UNTAGGED_HOLD`]; after a failure, the next
    /// try waits [`LOOKUP_RETRY`].
    async fn settle_due(&self) -> Result<(), LifecycleError> {
        let mut stages = self.stages.lock().await;
        let now = self.clock.now();
        let due: Vec<ConditionId> = stages
            .pending
            .iter()
            .filter(|(_, pending)| pending.since.saturating_add(UNTAGGED_HOLD) <= now)
            .map(|(condition, _)| *condition)
            .collect();
        let settled = self.settle(&mut stages, &due, now).await;
        stages.retry_at = settled.is_err().then(|| now.saturating_add(LOOKUP_RETRY));
        settled
    }

    async fn hint(&self, hint: MarketHint) -> Result<(), LifecycleError> {
        let step = self.listed_hint(&hint).await;
        self.hints.fetch_add(1, Ordering::Relaxed);
        step
    }

    /// Lists the market of a `Listed` hint when the catalogue holds it and it is news, or keeps
    /// the hint until Gamma shows the market. `Resolved` hints add nothing to the chain and
    /// `/v2/resolutions`.
    async fn listed_hint(&self, hint: &MarketHint) -> Result<(), LifecycleError> {
        let MarketHint::Listed {
            condition_id, at, ..
        } = hint
        else {
            return Ok(());
        };
        self.tokens.prewarm(hint);
        if !self.wanted() {
            return Ok(());
        }
        // The catalogue's listener takes this lock too, so a hint either waits before a read
        // stores its market, and that read lists it, or finds the stored market here.
        let _reads = self.stages.lock().await;
        if self.listings().listed.contains_key(condition_id) {
            return Ok(());
        }
        let found = self.catalogue.markets(&[*condition_id]).await;
        let now = self.clock.now();
        let market = match found {
            Ok(markets) => markets.into_iter().next(),
            Err(error) => {
                self.wait_for_gamma(*condition_id, *at, now);
                return Err(error.into());
            }
        };
        // A market only a read by id stored is one the catalogue does not hold yet, as far as
        // lifecycle goes.
        let held = market.filter(|_| !self.listings().absent_but_by_id(condition_id));
        let Some(market) = held else {
            self.wait_for_gamma(*condition_id, *at, now);
            return Ok(());
        };
        if !self.hinted_news(*condition_id).await? {
            return Ok(());
        }
        self.facts
            .send(listing(&market, SourceRef::Clob, *at, now))
            .await?;
        self.listings().record(Reported::Listed(*condition_id), now);
        Ok(())
    }

    /// Keeps a hint at `at` for a market the catalogue does not hold until Gamma shows it.
    fn wait_for_gamma(&self, condition: ConditionId, at: UtcMillis, now: UtcMillis) {
        let mut listings = self.listings();
        listings.forget_before(now.saturating_sub(LISTING_MEMORY));
        listings.waiting.insert(condition, (at, now));
    }

    /// Whether a hint for a market the store holds is news: an incremental read of this run
    /// stored it first, or no `createdAt` read has set a watermark yet, as on a first start.
    /// Otherwise Gamma's `createdAt` reads have decided it by its own `createdAt`, the
    /// catalogue's time, which the frame's time cannot stand in for: a frame the socket sends
    /// again carries a new one.
    async fn hinted_news(&self, condition: ConditionId) -> Result<bool, StoreError> {
        if self.listings().entered.contains_key(&condition) {
            return Ok(true);
        }
        Ok(self.created_mark().await?.is_none())
    }

    /// The stored `createdAt` watermark, if a `createdAt` read set one.
    async fn created_mark(&self) -> Result<Option<UtcMillis>, StoreError> {
        let key = [CursorKey::GammaWatermark(GammaOrder::CreatedAt)];
        Ok(self
            .store
            .source_cursors(&key)
            .await?
            .into_iter()
            .find_map(|cursor| match cursor {
                SourceCursor::GammaWatermark { newest, .. } => Some(newest),
                _ => None,
            }))
    }

    /// The listings and closures of markets a catalogue read found: a waiting hint's market from
    /// any read, and from incremental reads the new listings of `createdAt` and closures of
    /// `closedTime`. None is recorded as reported yet.
    fn catalogued(
        &self,
        read: CatalogueRead,
        markets: &[ReadMarket],
        listed_from: Option<UtcMillis>,
    ) -> Vec<(FactsItem, Reported)> {
        if markets.is_empty() {
            return Vec::new();
        }
        let now = self.clock.now();
        let mut listings = self.listings();
        listings.forget_before(now.saturating_sub(LISTING_MEMORY));
        // A read by id decides nothing: what the store held before it came in `before_write`.
        if read == CatalogueRead::ById {
            return Vec::new();
        }
        let wanted = self.wanted();
        let mut listed_here = HashSet::new();
        let mut items = Vec::new();
        for row in markets {
            let condition = row.market.condition_id;
            // Judged by what the store held before any read by id of this run wrote it.
            let unread = listings
                .before_by_id
                .remove(&condition)
                .map(|(stored, _)| ReadMarket {
                    stored,
                    ..row.clone()
                });
            if !wanted {
                continue;
            }
            let row = unread.as_ref().unwrap_or(row);
            // A waiting hint is confirmed only by a market new to the store, never by one an
            // earlier read stored, which that read decided; a hint whose lookup failed waits
            // without knowing which it is.
            let new = row.stored == Stored::Absent || listings.entered.contains_key(&condition);
            if let Some((hinted_at, _)) = listings.waiting.get(&condition).copied()
                && new
                && !listings.listed.contains_key(&condition)
                && listed_here.insert(condition)
            {
                let item = listing(&row.market, SourceRef::Clob, hinted_at, now);
                items.push((item, Reported::Listed(condition)));
            }
            // Listed and closed between two reads: the `createdAt` read lists open markets only.
            // One closed when it was created was never open, and is not listed.
            if let CatalogueRead::Since {
                order: GammaOrder::ClosedTime,
                ..
            } = read
                && let Some(created_at) = row.created_at
                && row.stored == Stored::Absent
                && row.market.closed
                && row
                    .closed_time
                    .is_some_and(|closed_at| closed_at > created_at)
                && listed_from.is_some_and(|from| created_at >= from)
                && !listings.listed.contains_key(&condition)
                && listed_here.insert(condition)
            {
                let item = listing(&row.market, SourceRef::Gamma, created_at, now);
                items.push((item, Reported::Listed(condition)));
            }
            if let CatalogueRead::Since { order, mark } = read
                && let Some((item, reported)) = news(&mut listings, order, mark, row, now)
                && (reported != Reported::Listed(condition) || listed_here.insert(condition))
            {
                items.push((item, reported));
            }
        }
        items
    }

    /// Handles a catalogue read: emits the pending stages of its markets, now catalogued, then
    /// sends its listings and closures, recording each once sent. Lifecycle sends them on the
    /// catalogue's lane rather than handing them back, because the catalogue's run is cancelled
    /// when demand for it ends: what was not sent then comes again with the next run's overlap.
    async fn report(
        &self,
        read: CatalogueRead,
        markets: &[ReadMarket],
    ) -> Result<(), LifecycleError> {
        if markets.is_empty() {
            return Ok(());
        }
        let listed_from = match read {
            CatalogueRead::Since {
                order: GammaOrder::ClosedTime,
                ..
            } => self
                .created_mark()
                .await?
                .map(|mark| mark.saturating_sub(OVERLAP)),
            _ => None,
        };
        let mut stages = self.stages.lock().await;
        let conditions: Vec<ConditionId> = markets
            .iter()
            .map(|read| read.market.condition_id)
            .collect();
        let now = self.clock.now();
        // A failed release keeps its stages pending; this read's own facts still go out.
        if stopped(self.settle(&mut stages, &conditions, now).await) {
            return Err(EngineStopped.into());
        }
        for (item, reported) in self.catalogued(read, markets, listed_from) {
            self.facts.send(item).await?;
            self.listings().record(reported, now);
        }
        Ok(())
    }

    async fn chain_resolution(&self, resolution: ChainResolution) -> Result<(), LifecycleError> {
        let observed = Observed {
            condition: resolution.condition_id,
            stage: MarketStageKind::Resolved,
            slot: winner(resolution.payouts.iter().map(|payout| !payout.is_zero())),
            occurred_at: resolution.block.time,
        };
        let source = SourceRef::Chain {
            provider: CHAIN_PROVIDER.to_owned(),
        };
        let step = self.observe(vec![observed], &source, Finality::Final).await;
        self.chain_resolutions.fetch_add(1, Ordering::Relaxed);
        step
    }

    /// Reads the last stage of each of `conditions` not in memory yet from the store, making
    /// room for them first. Called under the stages lock, so nothing newer can be in memory.
    async fn recall(
        &self,
        stages: &mut Stages,
        conditions: &[ConditionId],
    ) -> Result<(), StoreError> {
        let unknown: Vec<ConditionId> = conditions
            .iter()
            .filter(|condition| !stages.last.contains_key(condition))
            .copied()
            .collect();
        if unknown.is_empty() {
            return Ok(());
        }
        let keys: Vec<CursorKey> = unknown
            .iter()
            .map(|condition| CursorKey::ResolutionStage(*condition))
            .collect();
        let stored = self.store.source_cursors(&keys).await?;
        // A stage emitted within the seen-facts horizon stays: its cursor may still be on the
        // lane, and the store would read older.
        let floor = self.clock.now().saturating_sub(LISTING_MEMORY);
        stages.evict(conditions, unknown.len(), floor, STAGE_MEMORY);
        for condition in unknown {
            stages.last.insert(condition, Remembered::NONE);
        }
        for cursor in stored {
            if let SourceCursor::ResolutionStage {
                condition,
                stage,
                revision,
            } = cursor
            {
                stages.last.insert(
                    condition,
                    Remembered {
                        reached: Some((stage, revision)),
                        emitted: None,
                    },
                );
            }
        }
        Ok(())
    }

    async fn observe(
        &self,
        observed: Vec<Observed>,
        source: &SourceRef,
        finality: Finality,
    ) -> Result<(), LifecycleError> {
        if observed.is_empty() || !self.wanted() {
            return Ok(());
        }
        let conditions: Vec<ConditionId> = observed.iter().map(|seen| seen.condition).collect();
        let mut stages = self.stages.lock().await;
        self.recall(&mut stages, &conditions).await?;
        let now = self.clock.now();
        for seen in observed {
            if next_stage(stages.latest(seen.condition), seen.stage).is_none() {
                continue;
            }
            stages
                .pending
                .entry(seen.condition)
                .or_insert_with(|| Pending {
                    since: now,
                    seen: VecDeque::new(),
                })
                .seen
                .push_back(Seen {
                    observed: seen,
                    source: source.clone(),
                    finality,
                });
            // Before the lookup, so the hold's timer runs even when the lookup fails.
            self.waiting.notify_one();
        }
        self.settle(&mut stages, &conditions, now).await
    }

    /// Emits the pending stages of `conditions` whose market the catalogue holds or that have
    /// waited [`UNTAGGED_HOLD`], each fact followed by its cursor, in the order seen. The rest
    /// keep waiting.
    async fn settle(
        &self,
        stages: &mut Stages,
        conditions: &[ConditionId],
        now: UtcMillis,
    ) -> Result<(), LifecycleError> {
        let mut pending: Vec<ConditionId> = conditions
            .iter()
            .filter(|condition| stages.pending.contains_key(condition))
            .copied()
            .collect();
        pending.sort_unstable();
        pending.dedup();
        if pending.is_empty() {
            return Ok(());
        }
        let markets = self.catalogue.markets(&pending).await?;
        for condition in pending {
            let market = markets
                .iter()
                .find(|market| market.condition_id == condition);
            let held = stages
                .pending
                .get(&condition)
                .is_some_and(|waiting| now < waiting.since.saturating_add(UNTAGGED_HOLD));
            if market.is_none() && held {
                continue;
            }
            // Each stage is marked emitted, and taken off the queue, only once its fact and
            // cursor are sent: if this is cancelled meanwhile (the catalogue's run ends with
            // demand), the stage stays pending and goes out with the next release. A fact sent
            // without its cursor goes again, and seen facts drop the repeat.
            while let Some(seen) = stages
                .pending
                .get(&condition)
                .and_then(|waiting| waiting.seen.front())
                .cloned()
            {
                let last = stages.last.get(&condition).and_then(|last| last.reached);
                if let Some(reached) = next_stage(last, seen.observed.stage) {
                    for item in stage_items(seen, reached, market, now) {
                        self.facts.send(item).await?;
                    }
                    stages.last.insert(
                        condition,
                        Remembered {
                            reached: Some(reached),
                            emitted: Some(now),
                        },
                    );
                }
                if let Some(waiting) = stages.pending.get_mut(&condition) {
                    waiting.seen.pop_front();
                }
            }
            stages.pending.remove(&condition);
            if market.is_none() {
                self.untagged.fetch_add(1, Ordering::Relaxed);
                metrics::counter!("lifecycle_untagged_total").increment(1);
            }
        }
        Ok(())
    }
}

/// Counts what a broadcast receiver that fell behind missed.
fn lagged(what: &'static str, missed: u64) {
    metrics::counter!("lifecycle_lagged_total", "input" => what).increment(missed);
    tracing::warn!(
        missed,
        input = what,
        "lifecycle fell behind and missed some"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use MarketStageKind::{Closed, ResolutionDisputed, ResolutionProposed, Resolved};

    #[test]
    fn a_stage_is_emitted_only_when_it_changes() {
        let cases = [
            (None, ResolutionProposed, Some((ResolutionProposed, 0))),
            (None, ResolutionDisputed, Some((ResolutionDisputed, 0))),
            (None, Resolved, Some((Resolved, 0))),
            (None, Closed, None),
            (
                Some((Closed, 0)),
                ResolutionProposed,
                Some((ResolutionProposed, 0)),
            ),
            (Some((ResolutionProposed, 0)), ResolutionProposed, None),
            (
                Some((ResolutionProposed, 0)),
                ResolutionDisputed,
                Some((ResolutionDisputed, 0)),
            ),
            (Some((ResolutionDisputed, 0)), ResolutionDisputed, None),
            (
                Some((ResolutionDisputed, 0)),
                ResolutionProposed,
                Some((ResolutionProposed, 1)),
            ),
            (
                Some((ResolutionProposed, 1)),
                ResolutionDisputed,
                Some((ResolutionDisputed, 1)),
            ),
            (Some((ResolutionDisputed, 2)), Resolved, Some((Resolved, 0))),
            (Some((ResolutionProposed, 3)), Resolved, Some((Resolved, 0))),
            (Some((Resolved, 0)), Resolved, None),
            (Some((Resolved, 0)), ResolutionProposed, None),
            (Some((Resolved, 0)), ResolutionDisputed, None),
            (
                Some((ResolutionDisputed, u16::MAX)),
                ResolutionProposed,
                Some((ResolutionProposed, u16::MAX)),
            ),
        ];
        for (last, seen, expected) in cases {
            assert_eq!(next_stage(last, seen), expected, "{last:?} then {seen:?}");
        }
    }

    #[test]
    fn the_winner_is_the_only_paying_slot() {
        assert_eq!(winner([]), None);
        assert_eq!(winner([false, false]), None);
        assert_eq!(winner([true, false]), Some(0));
        assert_eq!(winner([false, false, true]), Some(2));
        assert_eq!(winner([true, true]), None, "a split pays both");
    }

    #[test]
    fn eviction_keeps_the_batch_pending_stages_and_stages_still_on_the_lane() {
        let condition = |n| ConditionId::from_bytes([n; 32]);
        let floor = UtcMillis::from_millis(1_000_000);
        let stored = Remembered {
            reached: Some((Resolved, 0)),
            emitted: None,
        };
        let recent = Remembered {
            reached: Some((ResolutionProposed, 0)),
            emitted: Some(floor),
        };
        let old = Remembered {
            reached: Some((ResolutionProposed, 0)),
            emitted: Some(floor.saturating_sub(Duration::from_millis(1))),
        };
        let mut stages = Stages::default();
        stages.last.extend([
            (condition(1), stored),
            (condition(2), stored),
            (condition(3), recent),
            (condition(4), old),
            (condition(5), Remembered::NONE),
        ]);
        stages.pending.insert(
            condition(5),
            Pending {
                since: floor,
                seen: VecDeque::new(),
            },
        );
        stages.evict(&[condition(1)], 1, floor, 6);
        assert_eq!(stages.last.len(), 5, "room left: nothing goes");

        stages.evict(&[condition(1)], 2, floor, 6);
        let mut kept: Vec<ConditionId> = stages.last.keys().copied().collect();
        kept.sort_unstable();
        assert_eq!(kept, [condition(1), condition(3), condition(5)]);
        assert_eq!(
            stages.last.get(&condition(1)),
            Some(&stored),
            "the batch being decided keeps its stage"
        );
    }

    #[test]
    fn the_latest_stage_counts_pending_ones() {
        let condition = ConditionId::from_bytes([1; 32]);
        let seen = |stage| Seen {
            observed: Observed {
                condition,
                stage,
                slot: None,
                occurred_at: UtcMillis::from_millis(0),
            },
            source: SourceRef::DataApi,
            finality: Finality::NotApplicable,
        };
        let mut stages = Stages::default();
        assert_eq!(stages.latest(condition), None);
        stages.last.insert(
            condition,
            Remembered {
                reached: Some((ResolutionProposed, 0)),
                emitted: None,
            },
        );
        stages.pending.insert(
            condition,
            Pending {
                since: UtcMillis::from_millis(0),
                seen: VecDeque::from([seen(ResolutionDisputed), seen(ResolutionDisputed)]),
            },
        );
        assert_eq!(stages.latest(condition), Some((ResolutionDisputed, 0)));
        stages
            .pending
            .entry(condition)
            .or_insert_with(|| Pending {
                since: UtcMillis::from_millis(0),
                seen: VecDeque::new(),
            })
            .seen
            .push_back(seen(ResolutionProposed));
        assert_eq!(stages.latest(condition), Some((ResolutionProposed, 1)));
    }

    #[test]
    fn a_listing_is_claimed_once_and_forgotten_after_its_memory() {
        let mut listings = Listings::default();
        let condition = ConditionId::from_bytes([1; 32]);
        let start = UtcMillis::from_millis(1_000_000);
        listings.waiting.insert(condition, (start, start));
        assert_eq!(listings.claim(condition, start), Some(Some(start)));
        assert_eq!(listings.claim(condition, start), None);
        assert!(listings.waiting.is_empty());
        listings.forget_before(start.saturating_add(Duration::from_millis(1)));
        assert_eq!(listings.claim(condition, start), Some(None));
    }
}
