//! Market lifecycle: `MarketListed` from a CLOB hint confirmed by Gamma, closures, and resolution
//! stages from `/v2/resolutions` and chain events, each emitted once (A §3.4).
//!
//! **Listings.** A market is listed once, whichever source shows it first: Gamma's `createdAt`
//! read, or a CLOB `new_market` hint for a market the catalogue holds. A hint for a market the
//! catalogue does not hold yet waits for Gamma to show it in any ordering. The catalogue hands
//! nothing to its listener during its first sync or an ordering's first read, so a start is never
//! a burst of listings. Listed conditions and waiting hints are remembered for
//! [`LISTING_MEMORY`]; after a restart, seen facts make a repeat in Gamma's overlap a no-op.
//!
//! **Closures** come from Gamma's `closedTime` read, keyed `mkt:<condition>:closed:0`, so the
//! watermark and seen facts make each one once.
//!
//! **Resolution stages** come from the `/v2/resolutions` poller
//! ([`crate::data_api::resolutions`]) for watched markets, and from the chain's finalized
//! resolutions for every market. The last stage emitted per condition is kept in
//! `source_cursors`, sent as `FactsItem::Cursor` after its fact, and only a change from it is
//! emitted, so neither a restart nor a second source repeats a stage. A proposal after a dispute
//! is the next revision: proposed 0, disputed 0, proposed 1. `Resolved` is final.
//!
//! Facts carry the catalogue's tags, so rules that select by tag see them. Nothing is emitted
//! while no rule needs lifecycle events (A §3.12).

use std::collections::HashMap;
use std::collections::hash_map::Entry;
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
use tokio::sync::watch;

use crate::chain::ChainResolution;
use crate::clob::MarketHint;
use crate::data_api::client::ApiError;
use crate::data_api::tokens::{DynStore, TokenResolver};
use crate::gamma::catalogue::{Catalogue, CatalogueListener};

/// How long a listed condition and a waiting hint are remembered: the seen-facts horizon, past
/// which a repeat is no longer a no-op anyway.
pub const LISTING_MEMORY: Duration = Duration::from_secs(2 * 60 * 60);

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
    /// The facts lane.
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
    /// The last stage emitted per condition, once read from the store; `None` when none was.
    stages: Mutex<HashMap<ConditionId, Option<Reached>>>,
    hints: AtomicU64,
    chain_resolutions: AtomicU64,
    unknown_statuses: AtomicU64,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lifecycle")
            .field("hints", &self.hints)
            .field("chain_resolutions", &self.chain_resolutions)
            .finish_non_exhaustive()
    }
}

/// Listed conditions and hints waiting for Gamma, each with when it was remembered.
#[derive(Debug, Default)]
struct Listings {
    listed: HashMap<ConditionId, UtcMillis>,
    /// Hinted conditions the catalogue did not hold yet: the hint's time, and when it came.
    waiting: HashMap<ConditionId, (UtcMillis, UtcMillis)>,
}

impl Listings {
    fn forget_before(&mut self, floor: UtcMillis) {
        self.listed.retain(|_, at| *at >= floor);
        self.waiting.retain(|_, (_, at)| *at >= floor);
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

/// The catalogue's listener. Weak, because lifecycle holds the catalogue.
struct Listener(Weak<Inner>);

impl CatalogueListener for Listener {
    fn facts<'a>(
        &'a self,
        order: GammaOrder,
        markets: &'a [CatalogueMarket],
    ) -> BoxFuture<'a, Vec<FactsItem>> {
        let items = self
            .0
            .upgrade()
            .map_or_else(Vec::new, |inner| inner.catalogued(order, markets));
        Box::pin(future::ready(items))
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
            stages: Mutex::new(HashMap::new()),
            hints: AtomicU64::new(0),
            chain_resolutions: AtomicU64::new(0),
            unknown_statuses: AtomicU64::new(0),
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
        }
    }

    /// Handles CLOB hints and chain resolutions until `stop` or until the engine stops. A
    /// receiver that falls behind loses some, which Gamma's `createdAt` read and
    /// `/v2/resolutions` recover (A §3.2); a failed step is logged.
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
    /// `finality`, each fact followed by its stage cursor.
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

    fn stages(&self) -> MutexGuard<'_, HashMap<ConditionId, Option<Reached>>> {
        self.stages.lock().unwrap_or_else(PoisonError::into_inner)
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
        while hints_open || resolutions_open {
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
            };
            if stopped(step) {
                return;
            }
        }
        // Both senders are gone: nothing more comes, so only the stop signal ends this.
        future::pending::<()>().await;
    }

    async fn hint(&self, hint: MarketHint) -> Result<(), LifecycleError> {
        let step = self.listed_hint(&hint).await;
        self.hints.fetch_add(1, Ordering::Relaxed);
        step
    }

    /// Lists the market of a `Listed` hint when the catalogue holds it, or keeps the hint until
    /// Gamma shows the market. `Resolved` hints add nothing to the chain and `/v2/resolutions`.
    async fn listed_hint(&self, hint: &MarketHint) -> Result<(), LifecycleError> {
        let MarketHint::Listed {
            condition_id, at, ..
        } = hint
        else {
            return Ok(());
        };
        self.tokens.prewarm(hint);
        if !self.wanted() || self.listings().listed.contains_key(condition_id) {
            return Ok(());
        }
        let markets = self.catalogue.markets(&[*condition_id]).await;
        let now = self.clock.now();
        let market = match markets {
            Ok(markets) => markets.into_iter().next(),
            Err(error) => {
                // Kept waiting: Gamma lists it later.
                self.listings().waiting.insert(*condition_id, (*at, now));
                return Err(error.into());
            }
        };
        let item = {
            let mut listings = self.listings();
            listings.forget_before(now.saturating_sub(LISTING_MEMORY));
            match market {
                Some(market) => listings
                    .claim(*condition_id, now)
                    .map(|_| listing(&market, SourceRef::Clob, *at, now)),
                None => {
                    listings.waiting.insert(*condition_id, (*at, now));
                    None
                }
            }
        };
        match item {
            Some(item) => Ok(self.facts.send(item).await?),
            None => Ok(()),
        }
    }

    /// The facts of markets a catalogue read found: listings from `createdAt` and from any
    /// ordering for a waiting hint, closures from `closedTime`.
    fn catalogued(&self, order: GammaOrder, markets: &[CatalogueMarket]) -> Vec<FactsItem> {
        if markets.is_empty() || !self.wanted() {
            return Vec::new();
        }
        let now = self.clock.now();
        if order == GammaOrder::ClosedTime {
            return markets
                .iter()
                .map(|market| {
                    let stage = stage_fact(
                        market.condition_id,
                        (MarketStageKind::Closed, 0),
                        None,
                        Some(market),
                    );
                    let key = stage.fact_key();
                    let kind = EventKind::MarketLifecycle(stage);
                    let at = market.updated_at;
                    envelope(
                        key,
                        kind,
                        SourceRef::Gamma,
                        at,
                        now,
                        Finality::NotApplicable,
                    )
                })
                .collect();
        }
        let mut listings = self.listings();
        listings.forget_before(now.saturating_sub(LISTING_MEMORY));
        markets
            .iter()
            .filter_map(|market| {
                let condition = market.condition_id;
                let hinted = listings.waiting.contains_key(&condition);
                if order != GammaOrder::CreatedAt && !hinted {
                    return None;
                }
                match listings.claim(condition, now)? {
                    Some(hinted_at) => Some(listing(market, SourceRef::Clob, hinted_at, now)),
                    None => Some(listing(market, SourceRef::Gamma, market.updated_at, now)),
                }
            })
            .collect()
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

    /// Reads the last stage of each of `conditions` not in memory yet from the store.
    async fn recall(&self, conditions: &[ConditionId]) -> Result<(), StoreError> {
        let unknown: Vec<CursorKey> = {
            let stages = self.stages();
            conditions
                .iter()
                .filter(|condition| !stages.contains_key(condition))
                .map(|condition| CursorKey::ResolutionStage(*condition))
                .collect()
        };
        if unknown.is_empty() {
            return Ok(());
        }
        let stored = self.store.source_cursors(&unknown).await?;
        let mut stages = self.stages();
        if stages.len().saturating_add(unknown.len()) > STAGE_MEMORY {
            stages.clear();
        }
        for key in unknown {
            if let CursorKey::ResolutionStage(condition) = key {
                stages.entry(condition).or_insert(None);
            }
        }
        for cursor in stored {
            if let SourceCursor::ResolutionStage {
                condition,
                stage,
                revision,
            } = cursor
            {
                stages.insert(condition, Some((stage, revision)));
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
        self.recall(&conditions).await?;
        let changed: Vec<ConditionId> = {
            let stages = self.stages();
            observed
                .iter()
                .filter(|seen| {
                    let last = stages.get(&seen.condition).copied().flatten();
                    next_stage(last, seen.stage).is_some()
                })
                .map(|seen| seen.condition)
                .collect()
        };
        if changed.is_empty() {
            return Ok(());
        }
        let markets = self.catalogue.markets(&changed).await?;
        let now = self.clock.now();
        // Decided again under the lock: another source may have emitted meanwhile.
        let items: Vec<FactsItem> = {
            let mut stages = self.stages();
            observed
                .into_iter()
                .filter_map(|seen| {
                    let last = stages.get(&seen.condition).copied().flatten();
                    let reached = next_stage(last, seen.stage)?;
                    stages.insert(seen.condition, Some(reached));
                    let market = markets
                        .iter()
                        .find(|market| market.condition_id == seen.condition);
                    let stage = stage_fact(seen.condition, reached, seen.slot, market);
                    let fact = envelope(
                        stage.fact_key(),
                        EventKind::MarketLifecycle(stage),
                        source.clone(),
                        seen.occurred_at,
                        now,
                        finality,
                    );
                    let cursor = FactsItem::Cursor(SourceCursor::ResolutionStage {
                        condition: seen.condition,
                        stage: reached.0,
                        revision: reached.1,
                    });
                    Some([fact, cursor])
                })
                .flatten()
                .collect()
        };
        for item in items {
            self.facts.send(item).await?;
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
