//! The market catalogue: lazy sync when first needed, incremental pollers on a server-time
//! watermark sent as `FactsItem::Cursor` after the facts it covers, markets the app uses
//! refreshed by id, market search (A §3.5, §3.12).
//!
//! [`Catalogue::run`] is the only thing that calls Gamma, and runs only while something needs
//! the catalogue: a rule (A §3.12) or a market picker, which [`Catalogue::searches`] reports.
//! The first run on an empty store syncs every open market. It samples the newest `updatedAt`
//! first (or, if none of the sample parses, takes the newest the walk read) and sends it as that
//! ordering's watermark once the walk is done: the mark of a completed sync. A run that finds it
//! never syncs again, so a restart resumes from the stored watermarks; a sync cut short leaves
//! none and starts over.
//!
//! **Incremental reads** (deviation from A §3.5, M2.1): `updatedAt` is not polled, since Gamma
//! bumps it on most active markets all the time and each walk back to its watermark read thousands
//! of markets. Every 10 s `createdAt` (new markets) and `closedTime` (closures) are read newest
//! first, on Gamma's own server time and never local time. Most of these reads read only what is
//! new (U67, deviation from A §3.5): [`GammaLimit::NEW`] markets a page, walking on while a full
//! page holds no market at or below the watermark. Every [`OVERLAP_EVERY`], and first in each run,
//! an ordering's read is an overlap read instead, for late markets (below). Re-reading the 30 s
//! overlap every 10 s was about 90% of what these reads downloaded live, and bursts (dozens of
//! markets listed or closed in one second) were read again every round until 30 s had passed. The
//! markets read are stored and handed to the token resolver, the listener's facts for them go on
//! the facts lane, and the new watermark follows them, so it never commits before them (A §6.7). A
//! market counts as taken only once that succeeded, so a round that fails reads it again. The new
//! watermark is the newest market the read listed, taken now or seen before, so a retry after a
//! failed page still advances it. An ordering with no watermark yet reads a baseline, so a first
//! start is not a burst of listings: back to [`OVERLAP`] below its newest market and, for
//! `closedTime` when a sync completed, below the sync's sample too, so markets that closed while
//! the sync walked are stored closed. Either way the next read finds the markets of its window
//! already seen. A baseline longer than [`CATCH_UP_PAGES`] goes on in the next rounds, instead of
//! their reads from the top, and its watermark is withheld until it is done, so a restart starts it
//! over rather than leave markets stored open behind it.
//!
//! **Late markets.** Gamma can show a market late with a time already behind the watermark: live,
//! about one new market in ten, by up to 6 s; no closure. An overlap read reaches back [`OVERLAP`]
//! below the watermark the previous overlap read started from (a run's first, below the watermark),
//! however many markets are new: after the page that crosses the watermark it reads on until a page
//! holds a market older than that, or the listing ends. Its page size is the markets it has seen in
//! that window plus [`GammaLimit::NEW`], at least 20, so it is usually one page. A market it has
//! not seen within that window is taken, so a late one is found whatever the burst before it: one
//! shown no more than [`OVERLAP`] behind the watermark of its moment is in the window of the next
//! overlap read, at most [`OVERLAP_EVERY`] later, where the reads that came before U67 found it
//! within 10 s. A read of what is new takes such a market too when its pages hold it. Each run
//! remembers, per ordering, the markets it took down to [`OVERLAP`] below the watermark its latest
//! overlap read started from (at most [`SEEN_CAP`]): one of them read again is neither stored again
//! nor handed to the listener. After a restart the memory is empty, so markets at or below the
//! watermark are handed again, with what the store held of each before the read and the watermark
//! the read started from, and the listener tells a market it already reported from a new one at any
//! downtime. A market Gamma shows more than [`OVERLAP`] behind its time is missed. Accepted
//! residual (no live case found): an open market shown that late, with a CLOB frame, was listed by
//! the `updatedAt` walk this replaced, which confirmed the frame, and is not listed here.
//!
//! **Gamma by id** (A §3.2). The markets the app uses are kept fresh without a catalogue-wide
//! poll: those resolution rules watch ([`Catalogue::watch_markets`]), those the token resolver
//! links facts to (traded by a followed wallet, or in an alert), and those lifecycle looks up
//! ([`Catalogue::markets`]). Before its incremental reads each round reads, by condition, the
//! ones not read in the last [`FRESH_FOR`], [`GammaConditions::MAX`] (44) a page, so the URL
//! stays within what Gamma's CDN takes, and at most [`BY_ID_MARKETS`] a round, so a watched
//! market is read again hourly and another one at most hourly while it is used.
//! With S1 (chain trades) on, the token resolver links every market a taker trades, so each of
//! them is read by id about hourly while it trades: [`BY_ID_MARKETS`] bounds that at 1,000
//! markets (23 pages) a round, and the rest wait for the next rounds. A failed read by id is
//! counted (`gamma_by_id_errors_total`) and asked again next round; it does not fail the round,
//! so health judges the catalogue by its ordered reads alone.
//! A read by id only refreshes what the store holds (tags, question, end date and the rest).
//! Lifecycle decides no listing or closure from it: it judges the ordered reads and CLOB hints
//! as if the read by id had not run (see [`crate::lifecycle`]).
//!
//! Accepted residual (orchestrator ruling, M2.1): a quiet market that no resolution rule
//! watches, named by a trade rule, is read by id only once a fact uses it, so that first fact
//! carries the tags, question and end date the store held, which may be old; the read it asks
//! for corrects the next ones. Across about 125,000 markets read in two live runs
//! (2026-12-09, a few minutes apart), tags, questions and end dates changed 0 times, and a
//! trade rule naming a market does not select it by its tags. The same evidence covers a market
//! in use whose tags Gamma edits between two reads by id: the hour until the next read holds the
//! old tags, where the replaced `updatedAt` walk could have picked the edit up within a round.
//! A first `closedTime` baseline that spans pages can also store, as baseline, a market that
//! closed between its page reads; that read runs once per install, for milliseconds.
//!
//! [`Catalogue::rounds`] tells health how the rounds go: when the latest round that read every
//! ordering ended without an error, a round that found nothing new included, and how many rounds
//! have failed in a row since. Reads by id count for neither. It is a report only and never touches a watermark.
//!
//! Frozen by U2C: the name [`Catalogue`].

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::{self, BoxFuture};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::ConditionId;
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::seams::{
    CursorKey, EngineStopped, FactSink, FactsItem, GammaOrder, MarketHit, MarketQuery,
    MarketSearchError, MarketSlug, OutcomeHit, SourceCursor, StopSignal,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::markets::CatalogueMarket;
use tokio::sync::watch;

use super::client::{GammaClient, GammaConditions, GammaLimit, GammaListing};
use super::types::{GammaCursor, GammaMarket};
use crate::data_api::client::ApiError;
use crate::data_api::tokens::{DynStore, TokenResolver};

/// How often the incremental reads and the reads by id run.
pub const POLL_EVERY: Duration = Duration::from_secs(10);

/// How far below its watermark a read still takes a market it has not seen: Gamma can show a
/// market late with an older time.
pub const OVERLAP: Duration = Duration::from_secs(30);

/// How often an ordering's incremental read is an overlap read, which reaches back
/// [`OVERLAP`] below the watermark of the previous one; the reads between read only down to
/// the watermark (U67).
pub const OVERLAP_EVERY: Duration = Duration::from_secs(60);

/// How long a market read by id or by an incremental read counts as fresh.
pub const FRESH_FOR: Duration = Duration::from_secs(3_600);

/// The most markets read by id in one round, [`GammaConditions::MAX`] a page; the rest wait
/// for the next.
pub const BY_ID_MARKETS: usize = 1_000;

/// The most markets per ordering a run remembers near its watermark between reads. It is
/// applied once a read is done, never while it walks, so it bounds what is kept, not a read's
/// peak.
pub const SEEN_CAP: usize = 1_000;

/// The most pages a baseline reads in one round: 1,000 closures, about 45 minutes of them at
/// live rates, far more than a sync takes. A longer one goes on in the next rounds.
pub const CATCH_UP_PAGES: usize = 50;

/// The most markets waiting to be read by id; more are dropped and counted.
const ASKED_CAP: usize = 10_000;

/// The watermarks a run reads: `updatedAt` marks a completed sync.
const ORDERS: [GammaOrder; 3] = [
    GammaOrder::UpdatedAt,
    GammaOrder::CreatedAt,
    GammaOrder::ClosedTime,
];

/// The orderings read every round.
const POLLED: [GammaOrder; 2] = [GammaOrder::CreatedAt, GammaOrder::ClosedTime];

/// Turns the markets a read found into facts: lifecycle (U36) emits listings from `createdAt`
/// and closures from `closedTime`.
pub trait CatalogueListener: Send + Sync {
    /// The items to send for `markets`, read by `order` in an incremental read, before the
    /// watermark that covers them. After a restart the markets of the 30 s overlap come again,
    /// so a fact must be keyed by what it reports (A §3.7) for seen facts to make the repeat a
    /// no-op. The catalogue calls [`CatalogueListener::read`], whose default calls this.
    fn facts<'a>(
        &'a self,
        _order: GammaOrder,
        _markets: &'a [CatalogueMarket],
    ) -> BoxFuture<'a, Vec<FactsItem>> {
        Box::pin(future::ready(Vec::new()))
    }

    /// Told what the store holds of `markets`, found by `read`, before the store writes them,
    /// so the listener can know it before anything else reads the store. The default does
    /// nothing.
    fn before_write(&self, _read: CatalogueRead, _markets: &[ReadMarket]) {}

    /// The items to send for `markets`, found by `read`, before the watermark that covers
    /// them. Each market comes after the store holds it, with what the store held before the
    /// read. The default hands incremental reads to [`CatalogueListener::facts`] and nothing
    /// else.
    fn read<'a>(
        &'a self,
        read: CatalogueRead,
        markets: &'a [ReadMarket],
    ) -> BoxFuture<'a, Vec<FactsItem>> {
        match read {
            CatalogueRead::Since { order, .. } => Box::pin(async move {
                let markets: Vec<CatalogueMarket> =
                    markets.iter().map(|read| read.market.clone()).collect();
                self.facts(order, &markets).await
            }),
            CatalogueRead::Sync | CatalogueRead::First(_) | CatalogueRead::ById => {
                Box::pin(future::ready(Vec::new()))
            }
        }
    }
}

/// Which read found some markets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogueRead {
    /// The first sync's walk of every open market: a baseline.
    Sync,
    /// An ordering's first read, its newest page: a baseline.
    First(GammaOrder),
    /// A read by condition of markets the app uses. It refreshes what the store holds, and a
    /// listener decides nothing from it.
    ById,
    /// An incremental read of `order` from `mark`, its watermark before the read. A market
    /// at or before `mark`, down to [`OVERLAP`] below it or below the watermark of the
    /// ordering's previous overlap read, may be one an earlier read, before a restart, already
    /// found, or one Gamma showed late.
    Since {
        /// The ordering.
        order: GammaOrder,
        /// The ordering's watermark before the read.
        mark: UtcMillis,
    },
}

/// What the store held of a market before a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// Nothing: the read is the first to find it.
    Absent,
    /// The market, open.
    Open,
    /// The market, closed.
    Closed,
}

/// A market a read found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadMarket {
    /// The market, as now stored.
    pub market: CatalogueMarket,
    /// Gamma's `createdAt`, when it gave one.
    pub created_at: Option<UtcMillis>,
    /// Gamma's `closedTime`, when it gave one.
    pub closed_time: Option<UtcMillis>,
    /// What the store held of it before the read.
    pub stored: Stored,
}

/// The process's one market catalogue; clones share it.
#[derive(Clone, Debug)]
pub struct Catalogue {
    inner: Arc<Inner>,
}

struct Inner {
    gamma: GammaClient,
    store: Arc<dyn DynStore>,
    tokens: TokenResolver,
    facts: Arc<dyn FactSink>,
    clock: Arc<dyn Clock>,
    listener: Mutex<Option<Arc<dyn CatalogueListener>>>,
    demand: Arc<Demand>,
    /// The rules' interest, whose watched markets are read by id.
    interest: Mutex<Option<watch::Receiver<Arc<SourceInterest>>>>,
    /// Set once the store is known to hold a synced catalogue.
    synced: AtomicBool,
    searches: watch::Sender<Option<UtcMillis>>,
    rounds: watch::Sender<Rounds>,
}

/// How the rounds of the latest run went, for health ([`Catalogue::rounds`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rounds {
    /// Which run of [`Catalogue::run`] these are of, counting from 1; 0 before any run. A run
    /// starts afresh: no complete round and no failure.
    pub run: u64,
    /// When the run's latest round that read every ordering ended without an error, with the
    /// store holding a synced catalogue, whether or not it found anything new. A round after a
    /// sync that found no market at all is not complete, since search has nothing to serve yet,
    /// until a later round's sync finds one and sets the starting watermark.
    pub last_complete: Option<UtcMillis>,
    /// The run's rounds that failed in a row since then.
    pub failed_in_a_row: u32,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Catalogue")
            .field("synced", &self.synced)
            .finish_non_exhaustive()
    }
}

/// Why a round of reads stopped early.
#[derive(Debug, thiserror::Error)]
enum RoundError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Stopped(#[from] EngineStopped),
}

/// What one run knows of its orderings.
#[derive(Debug, Default)]
struct Polls {
    /// The watermarks, read from the store and then advanced by the reads; a baseline going on
    /// holds its ordering's ahead of the store's.
    marks: Option<BTreeMap<GammaOrder, UtcMillis>>,
    /// Per ordering, the markets this run took down to [`OVERLAP`] below its newest or below
    /// the watermark its latest overlap read started from, by their time in that ordering.
    seen: BTreeMap<GammaOrder, BTreeSet<(UtcMillis, ConditionId)>>,
    /// Per ordering, a baseline that goes on in the next rounds.
    catching_up: BTreeMap<GammaOrder, CatchUp>,
    /// Per ordering, this run's latest overlap read.
    overlapped: BTreeMap<GammaOrder, Overlapped>,
}

/// An overlap read: the watermark it started from, and when.
#[derive(Clone, Copy, Debug)]
struct Overlapped {
    mark: UtcMillis,
    at: UtcMillis,
}

/// The markets the app uses, to be read by id when not fresh (A §3.2). Shared with the token
/// resolver, which reports the markets it links facts to.
#[derive(Debug)]
pub(crate) struct Demand {
    clock: Arc<dyn Clock>,
    state: Mutex<DemandState>,
}

#[derive(Debug, Default)]
struct DemandState {
    /// Markets asked for and not read since.
    asked: BTreeSet<ConditionId>,
    /// When each market was last read by id or by an incremental read, within [`FRESH_FOR`].
    fresh: HashMap<ConditionId, UtcMillis>,
}

impl DemandState {
    fn is_fresh(&self, condition: &ConditionId, now: UtcMillis) -> bool {
        self.fresh
            .get(condition)
            .is_some_and(|read| read.saturating_add(FRESH_FOR) > now)
    }
}

impl Demand {
    fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            state: Mutex::new(DemandState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DemandState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for `conditions` to be read by id at the next round, unless read within
    /// [`FRESH_FOR`].
    pub(crate) fn need(&self, conditions: &[ConditionId]) {
        let now = self.clock.now();
        let mut dropped = 0_u64;
        let mut state = self.lock();
        for condition in conditions {
            if state.is_fresh(condition, now) || state.asked.contains(condition) {
                continue;
            }
            if state.asked.len() >= ASKED_CAP {
                dropped = dropped.saturating_add(1);
                continue;
            }
            state.asked.insert(*condition);
        }
        drop(state);
        if dropped > 0 {
            metrics::counter!("gamma_by_id_dropped_total").increment(dropped);
        }
    }

    /// The markets to read by id now, at most `max`: those asked for and those `watched`,
    /// unless fresh. Forgets reads older than [`FRESH_FOR`].
    fn due(&self, watched: &[ConditionId], max: usize) -> Vec<ConditionId> {
        let now = self.clock.now();
        let mut state = self.lock();
        state
            .fresh
            .retain(|_, read| read.saturating_add(FRESH_FOR) > now);
        let wanted: BTreeSet<ConditionId> = state
            .asked
            .iter()
            .chain(watched)
            .filter(|condition| !state.is_fresh(condition, now))
            .copied()
            .collect();
        wanted.into_iter().take(max).collect()
    }

    /// Records `conditions` as read now.
    fn read(&self, conditions: &[ConditionId]) {
        let now = self.clock.now();
        let mut state = self.lock();
        for condition in conditions {
            state.asked.remove(condition);
            state.fresh.insert(*condition, now);
        }
    }
}

impl Catalogue {
    /// A catalogue reading Gamma through `gamma`, keeping markets in the token resolver's store,
    /// warming `tokens` with every market it stores, and sending facts and watermarks on
    /// `facts`. It calls nothing until [`Catalogue::run`].
    #[must_use]
    pub fn new(
        gamma: GammaClient,
        tokens: TokenResolver,
        facts: Arc<dyn FactSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let (searches, _) = watch::channel(None);
        let (rounds, _) = watch::channel(Rounds::default());
        let demand = Arc::new(Demand::new(Arc::clone(&clock)));
        tokens.set_demand(Arc::clone(&demand));
        Self {
            inner: Arc::new(Inner {
                gamma,
                store: tokens.store(),
                tokens,
                facts,
                clock,
                listener: Mutex::new(None),
                demand,
                interest: Mutex::new(None),
                synced: AtomicBool::new(false),
                searches,
                rounds,
            }),
        }
    }

    /// Sets the listener that turns reads into facts, replacing any before it.
    pub fn set_listener(&self, listener: Arc<dyn CatalogueListener>) {
        *self
            .inner
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(listener);
    }

    /// Follows `interest`: the markets its resolution rules watch are read by id while
    /// watched, each at most once per [`FRESH_FOR`].
    pub fn watch_markets(&self, interest: watch::Receiver<Arc<SourceInterest>>) {
        *self
            .inner
            .interest
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(interest);
    }

    /// The time of the latest search: an open market picker is demand for the catalogue
    /// (A §3.12), which the sources controller reads here.
    #[must_use]
    pub fn searches(&self) -> watch::Receiver<Option<UtcMillis>> {
        self.inner.searches.subscribe()
    }

    /// How the rounds go: see [`Rounds`].
    #[must_use]
    pub fn rounds(&self) -> watch::Receiver<Rounds> {
        self.inner.rounds.subscribe()
    }

    /// Syncs the catalogue if it never was, then polls every 10 s until `stop` or until the
    /// engine stops. A failed round is logged and tried again at the next tick.
    pub async fn run(&self, stop: StopSignal) {
        let work = pin!(self.inner.work());
        future::select(pin!(stop.stopped()), work).await;
    }

    /// Markets whose question or slug matches `query`, best match first, at most `limit`.
    ///
    /// # Errors
    ///
    /// [`MarketSearchError::Unavailable`] before the first sync and when the store fails.
    pub async fn search(
        &self,
        query: &MarketQuery,
        limit: NonZeroU32,
    ) -> Result<Vec<MarketHit>, MarketSearchError> {
        self.inner.searched().await?;
        self.inner
            .store
            .search_markets(query, limit)
            .await
            .map_err(unavailable)
    }

    /// The market with `slug`, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`MarketSearchError::Unavailable`] before the first sync and when the store fails.
    pub async fn by_slug(&self, slug: &MarketSlug) -> Result<Option<MarketHit>, MarketSearchError> {
        self.inner.searched().await?;
        self.inner
            .store
            .market_by_slug(slug)
            .await
            .map_err(unavailable)
    }

    /// The stored markets among `conditions`, such as the tags of a market whose lifecycle
    /// event is emitted. Each is in use, so the next round reads it by id unless it is fresh;
    /// one the store does not hold yet is stored then.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn markets(&self, conditions: &[ConditionId]) -> StoreResult<Vec<CatalogueMarket>> {
        self.inner.demand.need(conditions);
        self.inner.store.markets(conditions).await
    }
}

fn unavailable(error: StoreError) -> MarketSearchError {
    tracing::warn!(%error, "market search failed");
    MarketSearchError::Unavailable
}

/// The catalogue form of a Gamma market.
fn catalogue_market(market: GammaMarket) -> CatalogueMarket {
    CatalogueMarket {
        condition_id: market.condition,
        question: market.question,
        slug: market.slug,
        outcomes: market
            .outcomes
            .into_iter()
            .map(|outcome| OutcomeHit {
                label: outcome.label,
                token: outcome.token,
            })
            .collect(),
        tags: market.tags,
        end_date: market.end_date,
        protocol: market.protocol,
        closed: market.closed,
        updated_at: market.updated_at,
    }
}

/// A market's time in `order`; `None` when Gamma gave none.
const fn time_in(order: GammaOrder, market: &GammaMarket) -> Option<UtcMillis> {
    match order {
        GammaOrder::UpdatedAt => Some(market.updated_at),
        GammaOrder::CreatedAt => market.created_at,
        GammaOrder::ClosedTime => market.closed_time,
    }
}

impl Inner {
    /// Records a search as demand, and answers whether the store holds a synced catalogue.
    async fn searched(&self) -> Result<(), MarketSearchError> {
        self.searches.send_replace(Some(self.clock.now()));
        if self.synced.load(Ordering::Acquire) {
            return Ok(());
        }
        let key = [CursorKey::GammaWatermark(GammaOrder::UpdatedAt)];
        let stored = self.store.source_cursors(&key).await.map_err(unavailable)?;
        if stored.is_empty() {
            return Err(MarketSearchError::Unavailable);
        }
        self.synced.store(true, Ordering::Release);
        Ok(())
    }

    async fn work(&self) {
        let mut polls = Polls::default();
        let mut ticks = self.clock.interval(POLL_EVERY);
        self.rounds.send_modify(|rounds| {
            *rounds = Rounds {
                run: rounds.run.saturating_add(1),
                ..Rounds::default()
            };
        });
        loop {
            match self.round(&mut polls).await {
                Ok(()) => {
                    let synced = self.synced.load(Ordering::Acquire);
                    let now = self.clock.now();
                    self.rounds.send_modify(|rounds| {
                        if synced {
                            rounds.last_complete = Some(now);
                        }
                        rounds.failed_in_a_row = 0;
                    });
                }
                Err(RoundError::Stopped(_)) => return,
                Err(error) => {
                    self.rounds.send_modify(|rounds| {
                        rounds.failed_in_a_row = rounds.failed_in_a_row.saturating_add(1);
                    });
                    metrics::counter!("gamma_catalogue_round_errors_total").increment(1);
                    tracing::warn!(%error, "a catalogue round failed; trying again at the next tick");
                }
            }
            ticks.tick().await;
        }
    }

    async fn round(&self, polls: &mut Polls) -> Result<(), RoundError> {
        let marks = match &mut polls.marks {
            Some(marks) => marks,
            slot @ None => slot.insert(self.watermarks().await?),
        };
        if let Entry::Vacant(unsynced) = marks.entry(GammaOrder::UpdatedAt)
            && let Some(start) = self.sync().await?
        {
            unsynced.insert(start);
        }
        // Before the incremental reads, so a round ends on its `closedTime` watermark, and a
        // stage held for its market's tags waits no longer than it must. A failed read by id
        // is counted and logged but does not fail the round: only the ordered reads say whether
        // the catalogue keeps up, and the markets it did not read are due again next round.
        match self.refresh().await {
            Err(RoundError::Stopped(stopped)) => return Err(stopped.into()),
            Err(error) => {
                metrics::counter!("gamma_by_id_errors_total").increment(1);
                tracing::warn!(%error, "reading markets by id failed; the incremental reads go on");
            }
            Ok(()) => {}
        }
        for order in POLLED {
            self.poll(order, polls).await?;
        }
        Ok(())
    }

    /// The markets the rules' interest watches.
    fn watched(&self) -> Vec<ConditionId> {
        self.interest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|interest| interest.borrow().markets.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Reads by id the markets in use that are not fresh, at most [`BY_ID_MARKETS`].
    async fn refresh(&self) -> Result<(), RoundError> {
        let due = self.demand.due(&self.watched(), BY_ID_MARKETS);
        for chunk in due.chunks(GammaConditions::MAX) {
            let Some(conditions) = GammaConditions::new(chunk.iter().copied()) else {
                continue;
            };
            let page = self.gamma.markets_by_condition(&conditions).await?;
            self.take(CatalogueRead::ById, page.markets.parsed).await?;
            // A condition Gamma does not know is not asked again until it is stale too.
            self.demand.read(chunk);
        }
        Ok(())
    }

    async fn watermarks(&self) -> Result<BTreeMap<GammaOrder, UtcMillis>, RoundError> {
        let keys = ORDERS.map(CursorKey::GammaWatermark);
        let stored = self.store.source_cursors(&keys).await?;
        let marks: BTreeMap<GammaOrder, UtcMillis> = stored
            .into_iter()
            .filter_map(|cursor| match cursor {
                SourceCursor::GammaWatermark { order, newest } => Some((order, newest)),
                _ => None,
            })
            .collect();
        if marks.contains_key(&GammaOrder::UpdatedAt) {
            self.synced.store(true, Ordering::Release);
        }
        Ok(marks)
    }

    /// Stores and warms `markets`.
    async fn keep(&self, markets: &[CatalogueMarket]) -> Result<(), RoundError> {
        if markets.is_empty() {
            return Ok(());
        }
        self.store
            .upsert_markets(markets.to_vec(), self.clock.now())
            .await?;
        self.tokens.catalogued(markets);
        Ok(())
    }

    /// Stores and warms `found`, markets `read` found, and sends the listener's facts for
    /// them, each with what the store held before. Markets not read by the sync count as fresh.
    async fn take(&self, read: CatalogueRead, found: Vec<GammaMarket>) -> Result<(), RoundError> {
        let conditions: Vec<ConditionId> = found.iter().map(|market| market.condition).collect();
        let listener = self
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match listener {
            None => {
                let markets: Vec<CatalogueMarket> =
                    found.into_iter().map(catalogue_market).collect();
                self.keep(&markets).await?;
            }
            Some(listener) => {
                self.hand(listener.as_ref(), read, &conditions, found)
                    .await?
            }
        }
        if read != CatalogueRead::Sync {
            self.demand.read(&conditions);
        }
        Ok(())
    }

    /// Stores and warms `found` and sends `listener`'s facts for them.
    async fn hand(
        &self,
        listener: &dyn CatalogueListener,
        read: CatalogueRead,
        conditions: &[ConditionId],
        found: Vec<GammaMarket>,
    ) -> Result<(), RoundError> {
        let before: BTreeMap<ConditionId, bool> = if conditions.is_empty() {
            BTreeMap::new()
        } else {
            self.store
                .markets(conditions)
                .await?
                .into_iter()
                .map(|market| (market.condition_id, market.closed))
                .collect()
        };
        let rows: Vec<ReadMarket> = found
            .into_iter()
            .map(|market| ReadMarket {
                stored: match before.get(&market.condition) {
                    None => Stored::Absent,
                    Some(false) => Stored::Open,
                    Some(true) => Stored::Closed,
                },
                created_at: market.created_at,
                closed_time: market.closed_time,
                market: catalogue_market(market),
            })
            .collect();
        listener.before_write(read, &rows);
        let markets: Vec<CatalogueMarket> = rows.iter().map(|row| row.market.clone()).collect();
        self.keep(&markets).await?;
        for item in listener.read(read, &rows).await {
            self.facts.send(item).await?;
        }
        Ok(())
    }

    /// One page of `listing`, `limit` markets: its markets converted, how many it listed,
    /// parsed or not, and the next page's cursor.
    async fn page(
        &self,
        listing: GammaListing,
        limit: GammaLimit,
        cursor: Option<&GammaCursor>,
    ) -> Result<Page, RoundError> {
        let page = self.gamma.markets(listing, limit, cursor).await?;
        let listed = page
            .markets
            .parsed
            .len()
            .saturating_add(page.markets.rejected.len())
            .saturating_add(page.untradeable);
        Ok(Page {
            markets: page.markets.parsed,
            full: listed >= usize::from(limit.get()),
            next: page.next,
        })
    }

    /// Walks every open market into the store, and sends the `updatedAt` watermark read before
    /// the walk, the mark of a completed sync; returns it, or `None` when Gamma lists no market
    /// at all. When none of the sample's markets parse (one never deployed, say), the newest
    /// `updatedAt` the walk read stands in, so a completed walk is never repeated.
    async fn sync(&self) -> Result<Option<UtcMillis>, RoundError> {
        tracing::info!("syncing the market catalogue");
        let sample = self
            .page(
                GammaListing::Newest(GammaOrder::UpdatedAt),
                GammaLimit::INCREMENTAL,
                None,
            )
            .await?;
        let sampled = sample.markets.iter().map(|market| market.updated_at).max();
        let mut walked: Option<UtcMillis> = None;
        let mut cursor = None;
        let mut synced = 0_usize;
        loop {
            let page = self
                .page(GammaListing::Open, GammaLimit::MAX, cursor.as_ref())
                .await?;
            synced = synced.saturating_add(page.markets.len());
            walked = walked.max(page.markets.iter().map(|market| market.updated_at).max());
            self.take(CatalogueRead::Sync, page.markets).await?;
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let Some(start) = sampled.or(walked) else {
            return Ok(None);
        };
        self.facts
            .send(FactsItem::Cursor(SourceCursor::GammaWatermark {
                order: GammaOrder::UpdatedAt,
                newest: start,
            }))
            .await?;
        self.synced.store(true, Ordering::Release);
        tracing::info!(markets = synced, "the market catalogue is synced");
        Ok(Some(start))
    }

    /// Reads `order` newest first (see [`Inner::walk`]) and sends what it found before the new
    /// watermark. With no watermark the read is a baseline: back to [`OVERLAP`] below its
    /// newest market and, for closures after a completed sync, below the sync's `updatedAt`
    /// sample too, so markets that closed while the sync walked are stored closed. A baseline
    /// longer than [`CATCH_UP_PAGES`] goes on in the next rounds, instead of their reads from
    /// the top, and its watermark is withheld until it is done: a restart reads it again rather
    /// than leave the markets behind it stored open.
    async fn poll(&self, order: GammaOrder, polls: &mut Polls) -> Result<(), RoundError> {
        let Polls {
            marks,
            seen,
            catching_up,
            overlapped,
        } = polls;
        let marks = marks.get_or_insert_with(BTreeMap::new);
        let mark = marks.get(&order).copied();
        let seen = seen.entry(order).or_default();
        // While a baseline goes on, the read from the top waits for it: a market it has not
        // reached yet would otherwise be taken as news.
        let walked = if catching_up.contains_key(&order) {
            Walked {
                newest: None,
                left: None,
            }
        } else {
            match mark {
                Some(mark) => {
                    let read = CatalogueRead::Since { order, mark };
                    let now = self.clock.now();
                    let last = overlapped.get(&order).copied();
                    // A run's first read of an ordering is an overlap read from its watermark.
                    let from = last.map_or(mark, |last| last.mark);
                    let due = last.is_none_or(|last| now >= last.at.saturating_add(OVERLAP_EVERY));
                    let reach = if due {
                        Reach::Overlap { mark, from }
                    } else {
                        Reach::New { mark, from }
                    };
                    let walked = self.walk(order, read, reach, None, seen).await?;
                    if due {
                        overlapped.insert(order, Overlapped { mark, at: now });
                    }
                    walked
                }
                None => {
                    let sample = match order {
                        GammaOrder::ClosedTime => marks.get(&GammaOrder::UpdatedAt).copied(),
                        _ => None,
                    };
                    let read = CatalogueRead::First(order);
                    self.walk(order, read, Reach::Baseline(sample), None, seen)
                        .await?
                }
            }
        };
        // Only once the read is done: its later pages still reach down to its own floor. The
        // next overlap read takes what it has not seen down to OVERLAP below the watermark the
        // latest one started from, so what was seen down there is kept.
        if let Some(newest) = walked.newest {
            let kept = overlapped
                .get(&order)
                .map_or(newest, |last| last.mark.min(newest));
            forget_seen(seen, kept.saturating_sub(OVERLAP));
        }
        let mut caught_up = false;
        if let Some(left) = walked.left {
            catching_up.insert(order, left);
        } else if let Some(left) = catching_up.get(&order).cloned() {
            let read = CatalogueRead::First(order);
            let reach = Reach::Fixed(left.stop);
            let more = self
                .walk(order, read, reach, Some(left.cursor), &mut BTreeSet::new())
                .await?;
            match more.left {
                Some(left) => {
                    catching_up.insert(order, left);
                }
                None => {
                    catching_up.remove(&order);
                    caught_up = true;
                }
            }
        }
        let advanced = walked.newest.filter(|newest| Some(*newest) > mark);
        if catching_up.contains_key(&order) {
            if let Some(newest) = advanced {
                marks.insert(order, newest);
            }
            return Ok(());
        }
        if let Some(newest) = advanced.or(mark.filter(|_| caught_up)) {
            self.facts
                .send(FactsItem::Cursor(SourceCursor::GammaWatermark {
                    order,
                    newest,
                }))
                .await?;
            marks.insert(order, newest);
        }
        Ok(())
    }

    /// Reads `order` newest first from `cursor`, and takes each market it has not seen, unless
    /// it is more than [`OVERLAP`] below where an incremental read starts from (see the module
    /// docs on late markets). It walks on while a full page holds no market older than where
    /// `reach` stops, and a baseline while it has read no time yet; a baseline at most
    /// [`CATCH_UP_PAGES`] pages. Returns the newest time read, whether taken now or seen
    /// before, so a retry after a failed page still advances the watermark, and where a
    /// baseline cut short goes on.
    async fn walk(
        &self,
        order: GammaOrder,
        read: CatalogueRead,
        reach: Reach,
        mut cursor: Option<GammaCursor>,
        seen: &mut BTreeSet<(UtcMillis, ConditionId)>,
    ) -> Result<Walked, RoundError> {
        let floor = match reach {
            Reach::Overlap { from, .. } | Reach::New { from, .. } => {
                Some(from.saturating_sub(OVERLAP))
            }
            Reach::Baseline(_) | Reach::Fixed(_) => None,
        };
        let mut newest = match reach {
            Reach::Overlap { mark, .. } | Reach::New { mark, .. } => Some(mark),
            Reach::Baseline(_) | Reach::Fixed(_) => None,
        };
        let limit = match reach {
            Reach::New { .. } => GammaLimit::NEW,
            Reach::Overlap { from, .. } => overlap_limit(seen, from.saturating_sub(OVERLAP)),
            Reach::Baseline(_) | Reach::Fixed(_) => GammaLimit::INCREMENTAL,
        };
        let mut pages = 0_usize;
        loop {
            let page = self
                .page(GammaListing::Newest(order), limit, cursor.as_ref())
                .await?;
            pages = pages.saturating_add(1);
            let first = page
                .markets
                .iter()
                .find_map(|market| time_in(order, market));
            let stop = match reach {
                Reach::Overlap { .. } => floor,
                // A market at or below the watermark: what is new has all been read.
                Reach::New { mark, .. } => Some(mark.saturating_add(Duration::from_millis(1))),
                Reach::Fixed(stop) => Some(stop),
                Reach::Baseline(sample) => [sample, newest.or(first)]
                    .into_iter()
                    .flatten()
                    .min()
                    .map(|at| at.saturating_sub(OVERLAP)),
            };
            // A baseline that has read no time yet walks on while pages are full.
            let mut walk_on = page.full;
            let mut fresh: Vec<GammaMarket> = Vec::new();
            let mut taken: Vec<(UtcMillis, ConditionId)> = Vec::new();
            for market in page.markets {
                // A market Gamma gives no time in this ordering cannot be placed against the
                // watermark: it is skipped, and the read walks on past it.
                let Some(at) = time_in(order, &market) else {
                    metrics::counter!("gamma_markets_untimed_total").increment(1);
                    tracing::debug!(
                        ?order,
                        condition = %market.condition,
                        "a market with no time in its ordering was skipped"
                    );
                    continue;
                };
                newest = newest.max(Some(at));
                if stop.is_some_and(|stop| at < stop) {
                    walk_on = false;
                }
                if floor.is_some_and(|floor| at < floor) {
                    continue;
                }
                let key = (at, market.condition);
                if seen.contains(&key) || taken.contains(&key) {
                    continue;
                }
                taken.push(key);
                fresh.push(market);
            }
            // Seen only once handled: a failed round reads them again.
            self.take(read, fresh).await?;
            seen.extend(taken);
            let Some(next) = page.next.filter(|_| walk_on) else {
                return Ok(Walked { newest, left: None });
            };
            if pages >= CATCH_UP_PAGES && floor.is_none() {
                // One that still has read no time starts over next round.
                let left = stop.map(|stop| CatchUp { cursor: next, stop });
                return Ok(Walked { newest, left });
            }
            cursor = Some(next);
        }
    }
}

/// Where a read stops: it walks on while a full page holds no market older than this.
#[derive(Clone, Copy, Debug)]
enum Reach {
    /// An overlap read: [`OVERLAP`] below `from`, the watermark the previous overlap read
    /// started from (or `mark`, the watermark, for a run's first).
    Overlap { mark: UtcMillis, from: UtcMillis },
    /// A read of what is new: down to `mark`, the watermark, taking the markets it reads that
    /// it has not seen down to [`OVERLAP`] below `from`, as an overlap read would.
    New { mark: UtcMillis, from: UtcMillis },
    /// A baseline: [`OVERLAP`] below its newest market, and below the sync's sample, if any.
    Baseline(Option<UtcMillis>),
    /// A baseline going on, which stops where it was set to when it started.
    Fixed(UtcMillis),
}

/// What a read found: the newest time it read, and where a baseline cut short goes on.
struct Walked {
    newest: Option<UtcMillis>,
    left: Option<CatchUp>,
}

/// A baseline cut short at [`CATCH_UP_PAGES`]: its next page, and where it stops.
#[derive(Clone, Debug)]
struct CatchUp {
    cursor: GammaCursor,
    stop: UtcMillis,
}

/// One page of an incremental or sync read.
struct Page {
    markets: Vec<GammaMarket>,
    /// Whether Gamma listed as many markets as asked for, parsed or not: more may follow.
    full: bool,
    next: Option<GammaCursor>,
}

/// The page size of an overlap read down to `floor`: the markets it has seen there, plus
/// [`GammaLimit::NEW`] for those it has not (late ones, new ones and the first below `floor`),
/// so it is usually one page; at least [`GammaLimit::INCREMENTAL`], so a run's first, which
/// has seen nothing and may read back across a downtime, walks in pages of 20 as before U67;
/// at most [`GammaLimit::MAX`].
fn overlap_limit(seen: &BTreeSet<(UtcMillis, ConditionId)>, floor: UtcMillis) -> GammaLimit {
    let window = seen.iter().rev().take_while(|(at, _)| *at >= floor).count();
    let wanted = window
        .saturating_add(usize::from(GammaLimit::NEW.get()))
        .max(usize::from(GammaLimit::INCREMENTAL.get()));
    u8::try_from(wanted)
        .ok()
        .and_then(GammaLimit::new)
        .unwrap_or(GammaLimit::MAX)
}

/// Keeps the markets of `seen` at or after `floor`, and at most [`SEEN_CAP`] of them, the
/// newest.
fn forget_seen(seen: &mut BTreeSet<(UtcMillis, ConditionId)>, floor: UtcMillis) {
    seen.retain(|(at, _)| *at >= floor);
    while seen.len() > SEEN_CAP {
        seen.pop_first();
    }
}
