//! The market catalogue: lazy sync when first needed, incremental pollers on a server-time
//! watermark sent as `FactsItem::Cursor` after the facts it covers, market search (A §3.5,
//! §3.12).
//!
//! [`Catalogue::run`] is the only thing that calls Gamma, and runs only while something needs
//! the catalogue: a rule (A §3.12) or a market picker, which [`Catalogue::searches`] reports.
//! The first run on an empty store syncs every open market, after reading the newest
//! `updatedAt` as the starting watermark so changes during the walk are polled afterwards. Later
//! starts never sync again: the store holds the catalogue and the watermarks.
//!
//! Every 10 s each ordering (`updatedAt`, `createdAt`, `closedTime`) is read newest first,
//! back to its watermark minus 30 s, Gamma's own server time and never local time. The markets
//! read are stored and handed to the token resolver, the listener's facts for them go on the
//! facts lane, and the new watermark follows them, so it never commits before them (A §6.7). An
//! ordering with no watermark yet starts from its newest page, a baseline, so a first start is
//! not a burst of listings. Within one run a market the listener already had in the overlap is
//! not handed to it again. After a restart the overlap is, with what the store held of each
//! market before the read and the watermark the read started from, so the listener can tell a
//! market it already reported from a new one at any downtime.
//!
//! [`Catalogue::rounds`] tells health how the rounds go: when the latest round that read every
//! ordering ended without an error, a round that found nothing new included, and how many rounds
//! have failed in a row since. It is a report only and never touches a watermark.
//!
//! Frozen by U2C: the name [`Catalogue`].

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::{self, BoxFuture};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::ConditionId;
use polyzing_core::seams::{
    CursorKey, EngineStopped, FactSink, FactsItem, GammaOrder, MarketHit, MarketQuery,
    MarketSearchError, MarketSlug, OutcomeHit, SourceCursor, StopSignal,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::markets::CatalogueMarket;
use tokio::sync::watch;

use super::client::{GammaClient, GammaLimit, GammaListing};
use super::types::{GammaCursor, GammaMarket};
use crate::data_api::client::ApiError;
use crate::data_api::tokens::{DynStore, TokenResolver};

/// How often each ordering is polled.
pub const POLL_EVERY: Duration = Duration::from_secs(10);

/// How far behind its watermark an incremental read goes back: Gamma can show a change late
/// with an older timestamp.
pub const OVERLAP: Duration = Duration::from_secs(30);

const ORDERS: [GammaOrder; 3] = [
    GammaOrder::UpdatedAt,
    GammaOrder::CreatedAt,
    GammaOrder::ClosedTime,
];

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
            CatalogueRead::Sync | CatalogueRead::First(_) => Box::pin(future::ready(Vec::new())),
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
    /// An incremental read of `order` back to `mark`, its watermark before the read, minus
    /// [`OVERLAP`]. A market at or before `mark` may be one an earlier read, in this run or
    /// before a restart, already found.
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
    /// until an `updatedAt` poll finds the first market and sets the starting watermark.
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
    /// The watermarks, once read from the store.
    marks: Option<BTreeMap<GammaOrder, UtcMillis>>,
    /// Per ordering, the markets of the overlap already handed to the listener in this run, by
    /// their time in that ordering.
    handed: BTreeMap<GammaOrder, BTreeSet<(UtcMillis, ConditionId)>>,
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
        Self {
            inner: Arc::new(Inner {
                gamma,
                store: tokens.store(),
                tokens,
                facts,
                clock,
                listener: Mutex::new(None),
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
    /// event is emitted.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn markets(&self, conditions: &[ConditionId]) -> StoreResult<Vec<CatalogueMarket>> {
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
        for order in ORDERS {
            self.poll(order, polls).await?;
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
    /// them, each with what the store held before.
    async fn take(&self, read: CatalogueRead, found: Vec<GammaMarket>) -> Result<(), RoundError> {
        let listener = self
            .listener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(listener) = listener else {
            let markets: Vec<CatalogueMarket> = found.into_iter().map(catalogue_market).collect();
            return self.keep(&markets).await;
        };
        let conditions: Vec<ConditionId> = found.iter().map(|market| market.condition).collect();
        let before: BTreeMap<ConditionId, bool> = if conditions.is_empty() {
            BTreeMap::new()
        } else {
            self.store
                .markets(&conditions)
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
        let markets: Vec<CatalogueMarket> = rows.iter().map(|row| row.market.clone()).collect();
        self.keep(&markets).await?;
        for item in listener.read(read, &rows).await {
            self.facts.send(item).await?;
        }
        Ok(())
    }

    /// One page of `listing`, its markets converted.
    async fn page(
        &self,
        listing: GammaListing,
        cursor: Option<&GammaCursor>,
    ) -> Result<(Vec<GammaMarket>, Option<GammaCursor>), RoundError> {
        let page = self.gamma.markets(listing, GammaLimit::MAX, cursor).await?;
        Ok((page.markets.parsed, page.next))
    }

    /// Walks every open market into the store, and sends the `updatedAt` watermark read before
    /// the walk; returns it, or `None` when Gamma lists no market at all.
    async fn sync(&self) -> Result<Option<UtcMillis>, RoundError> {
        tracing::info!("syncing the market catalogue");
        let (newest, _) = self
            .page(GammaListing::Newest(GammaOrder::UpdatedAt), None)
            .await?;
        let start = newest.iter().map(|market| market.updated_at).max();
        let mut cursor = None;
        let mut synced = 0_usize;
        loop {
            let (markets, next) = self.page(GammaListing::Open, cursor.as_ref()).await?;
            synced = synced.saturating_add(markets.len());
            self.take(CatalogueRead::Sync, markets).await?;
            match next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let Some(start) = start else {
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

    /// Reads `order` back to its watermark minus the overlap, or only its newest page when it
    /// has none, and sends what it found before the new watermark.
    async fn poll(&self, order: GammaOrder, polls: &mut Polls) -> Result<(), RoundError> {
        let marks = polls.marks.get_or_insert_with(BTreeMap::new);
        let mark = marks.get(&order).copied();
        let since = mark.map(|mark| mark.saturating_sub(OVERLAP));
        let handed = polls.handed.entry(order).or_default();
        let read = match mark {
            Some(mark) => CatalogueRead::Since { order, mark },
            None => CatalogueRead::First(order),
        };
        let mut newest = mark;
        let mut cursor = None;
        loop {
            let (page, next) = self
                .page(GammaListing::Newest(order), cursor.as_ref())
                .await?;
            let mut reached = next.is_none() || since.is_none();
            let mut fresh: Vec<GammaMarket> = Vec::new();
            for market in page {
                let Some(at) = time_in(order, &market) else {
                    continue;
                };
                if since.is_some_and(|since| at < since) {
                    reached = true;
                    continue;
                }
                newest = newest.max(Some(at));
                if handed.insert((at, market.condition)) {
                    fresh.push(market);
                }
            }
            self.take(read, fresh).await?;
            match next {
                Some(next) if !reached => cursor = Some(next),
                _ => break,
            }
        }
        // Only the overlap can come again; older entries are dropped.
        if let Some(floor) = newest.map(|newest| newest.saturating_sub(OVERLAP)) {
            handed.retain(|(at, _)| *at >= floor);
        }
        if let Some(newest) = newest
            && Some(newest) > mark
        {
            self.facts
                .send(FactsItem::Cursor(SourceCursor::GammaWatermark {
                    order,
                    newest,
                }))
                .await?;
            marks.insert(order, newest);
            // A first `updatedAt` mark set by a poll, after a sync that found no market, is
            // the starting watermark that sync would have sent: the store is synced from here.
            if order == GammaOrder::UpdatedAt {
                self.synced.store(true, Ordering::Release);
            }
        }
        Ok(())
    }
}
