//! One engine batch: the overlay of staged rule state, the items in commit order, and the rebuild
//! after a `CommitError::Conflict` (A §6.7).
//!
//! [`Core::run_batch`] reads the batch's lookups on the engine's reader ([`Lookups::load`]),
//! plans every item in order on an [`Overlay`] of the committed firing state, and commits the
//! plan as one `commit_batch`. Only after COMMIT does it apply the overlay, the rule-state LRU and
//! the open detector alerts, and answer ingest. A conflict the lookups missed rolls the batch
//! back whole: the item that caused it is left out (a connector event is answered `duplicate`),
//! `commit_conflict_total` counts it, and the batch is planned again from fresh lookups, so no
//! gate decision commits without its prerequisite. Items keep the id they were taken with, so
//! what was left out stays left out when a failed attempt answers and drops the requests.
//!
//! Rule state keeps at most [`MAX_GROUPS_PER_RULE`] groups per rule generation (A §5, §6.5): a
//! batch that would hold more, counting committed groups and the ones it fires, removes the least
//! recently fired, as rule-state writes in the same commit, and drops them from memory once it
//! commits.
//!
//! A chain finality step (`FactsItem::Finality`) or a source cursor advance (`FactsItem::Cursor`)
//! is not evaluated: the batch that takes it commits it after its other writes, in lane order, so
//! it lands in the commit of the facts sent before it, or a later one, never an earlier one
//! (A §6.7).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::DestinationClass;
use polyzing_core::entitlements::Entitlements;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::connector::ItemOutcome;
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, GroupKey, SignalEdge};
use polyzing_core::ids::{DestinationId, EventId, RuleId, RuleVersion, StateGeneration, TenantId};
use polyzing_core::render::format::{RenderSpec, notify};
use polyzing_core::rules::catalog::{TriggerKind, example_envelope, facts};
use polyzing_core::rules::compile::{CompiledFrequency, FireMode};
use polyzing_core::rules::eval::{eval_where, severity};
use polyzing_core::rules::firing::{
    FLOOD_LATCH, FiringState, FloodTripRecord, FloodTripped, Gate, GateTimes, GroupState, Matched,
    Overlay, StateDelta, StateKey, Suppression,
};
use polyzing_core::rules::index::{Scratch, SetRule};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::rules::mute::AlertSubjects;
use polyzing_core::rules::policy::{Notify, RouteCtx, RouteOutcome, RouteTarget, route_decision};
use polyzing_core::schedule::{QuietWindow, quiet_window};
use polyzing_core::seams::{
    EngineUnavailable, FactsItem, IngestBatch, Lane, RuleTest, SubmitOutcome,
};
use polyzing_core::severity::Scope;
use polyzing_core::usage::UsageMetric;
use polyzing_store::alerts::{
    AlertMatch, AlertOrigin, AlertState, Firing, FiringDelivery, FloodAssignment, FloodTrip,
    NewAlert,
};
use polyzing_store::batch::{Batch, BatchItem, BatchLane, CommitError};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{EventOrigin, NewEvent};
use polyzing_store::outbox::{DeliveryStatus, NewDelivery};
use polyzing_store::rules::{
    NewSuppression, RuleCountersIncrement, RuleStateWrite, StateChange, StateEntry,
};
use polyzing_store::seen::{SEEN_HORIZON, SeenChange, SeenFactWrite};
use polyzing_store::usage::{UsageIncrement, UtcDay};
use serde_json::{Map, Value};
use tokio::sync::watch;
use tracing::{error, warn};

use crate::activate::{Activations, Installed, VersionCache, prepare};
use crate::dedup::{
    Lookups, PublicRow, Sighting, SignalKey, block_time, content_hash, dedup_lookup,
    other_role_key, seen_state,
};
use crate::engine::{EngineError, EngineStore, Reply, Request, Taken};

/// The most rule-state groups kept per rule generation (A §5).
pub(crate) const MAX_GROUPS_PER_RULE: usize = 10_000;
/// How long a batch waits before its first retry after a storage failure.
const RETRY_FIRST: Duration = Duration::from_millis(100);
/// The longest wait between retries.
const RETRY_MAX: Duration = Duration::from_secs(5);
/// Failed attempts of one batch, other than a full writer queue, after which the engine stops.
const MAX_FAILURES: u32 = 5;

/// One item of a batch, in lane order.
#[derive(Debug)]
pub(crate) enum Item {
    /// Connector events, answered after COMMIT.
    Ingest {
        batch: IngestBatch,
        reply: Reply<SubmitOutcome>,
    },
    /// A synthetic test alert, answered after COMMIT.
    TestRule {
        tenant: TenantId,
        rule: RuleId,
        reply: Reply<RuleTest>,
    },
    /// A public fact, detector edge or system event.
    Fact(Box<Envelope>),
    /// An open detector alert cleared at start; it carries the facts of its latest transition.
    RestartClear(Box<AlertMatch>),
    /// An open detector incident of a rule version an activation replaced.
    Retire(SignalKey),
}

impl Item {
    const fn is_control(&self) -> bool {
        matches!(self, Self::Ingest { .. } | Self::TestRule { .. })
    }

    /// The events it brings to a batch: each of an ingest request's, else one.
    pub(crate) fn events(&self) -> usize {
        match self {
            Self::Ingest { batch, .. } => batch.events().len(),
            Self::TestRule { .. } | Self::Fact(_) | Self::RestartClear(_) | Self::Retire(_) => 1,
        }
    }
}

/// Where a batch item came from: the id its lane item got when the batch took it, and for ingest
/// the event within it. The id outlives the requests a failed attempt answers and drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Origin {
    item: usize,
    event: usize,
}

/// A detector alert open in this process, so a clear or a coalesced edge can close it (A §6.4).
/// Incident numbers count per rule version, which every detector state belongs to.
#[derive(Clone, Debug)]
pub(crate) struct OpenSignal {
    pub(crate) tenant: TenantId,
    pub(crate) rule_version: RuleVersion,
    pub(crate) fact_key: FactKey,
    pub(crate) incident: u32,
    pub(crate) facts: Map<String, Value>,
}

/// The engine's state: installed sets, committed firing state, open detector alerts.
pub(crate) struct Core<S> {
    pub(crate) store: Arc<S>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entitlements: Arc<dyn Entitlements>,
    pub(crate) interest: watch::Sender<Arc<SourceInterest>>,
    pub(crate) tenants: HashMap<TenantId, Installed>,
    pub(crate) firing: FiringState,
    pub(crate) groups: Groups,
    pub(crate) activations: Activations,
    pub(crate) signals: HashMap<SignalKey, OpenSignal>,
    /// The newest block time of a chain fact committed so far: `max_age`'s reference for chain
    /// facts, so a lagging feed never ages its own facts out (A §3.9).
    newest_block: Option<UtcMillis>,
    /// When the engine last looked for system notices that came due.
    pub(crate) notices_looked: UtcMillis,
    /// Whether the engine must look again: a tenant has had a destination since the last look, or
    /// that look left notices it could not raise.
    pub(crate) notices_watched: bool,
    /// Deliveries assigned per tenant on the current UTC day, for `Limits::deliveries_per_day`.
    /// Kept in memory only, so it starts again from zero after a restart; that matters only under
    /// a plan with a daily cap, and self-host is unlimited by default.
    delivered: HashMap<TenantId, (UtcDay, u32)>,
    /// What corrections read of each rule version seen: its trigger kind, labels and routes.
    pub(crate) versions: VersionCache,
    scratch: Scratch,
    /// Writes taken from the facts lane for the next batch, in lane order: finality steps and
    /// source cursor advances. They commit at its end, after every fact sent before them, which
    /// the batch or an earlier one holds (A §6.7).
    lane_writes: Vec<BatchItem>,
    /// Facts-lane items taken since the last batch committed.
    facts_taken: u64,
    /// Facts-lane items taken whose batch committed (`EngineStats::facts_done`).
    facts_done: u64,
}

impl<S: EngineStore> Core<S> {
    /// Activates every tenant, rebuilds flood holds, restores the flood guards' last minute of
    /// immediate deliveries, clears open detector alerts (A §6.4, §6.5), and raises the
    /// `system.rule_route_dropped` warnings activation found still to raise and the system
    /// notices due (A §7.3).
    pub(crate) async fn start(
        store: S,
        clock: Arc<dyn Clock>,
        entitlements: Arc<dyn Entitlements>,
        interest: watch::Sender<Arc<SourceInterest>>,
    ) -> Result<Self, EngineError> {
        let mut core = Self {
            store: Arc::new(store),
            clock,
            entitlements,
            interest,
            tenants: HashMap::new(),
            firing: FiringState::new(),
            groups: Groups::default(),
            activations: Activations::default(),
            signals: HashMap::new(),
            newest_block: None,
            notices_looked: UtcMillis::UNIX_EPOCH,
            notices_watched: false,
            delivered: HashMap::new(),
            versions: VersionCache::default(),
            scratch: Scratch::new(),
            lane_writes: Vec::new(),
            facts_taken: 0,
            facts_done: 0,
        };
        let tenants = core.store.tenants().await.map_err(EngineError::Failed)?;
        let mut dropped = Vec::new();
        for tenant in tenants {
            let limits = core.entitlements.limits(tenant.id);
            let now = core.clock.now();
            let known = core.known_versions();
            let compiled = prepare(Arc::clone(&core.store), tenant.id, limits, known, now).await;
            let lost = core
                .install_compiled(*compiled.1.map_err(EngineError::Failed)?)
                .await
                .map_err(EngineError::Failed)?;
            dropped.push((tenant.id, lost));
        }
        let trips = core
            .store
            .flood_trips_since(UtcMillis::UNIX_EPOCH)
            .await
            .map_err(EngineError::Failed)?;
        core.rebuild_floods_from(&trips);
        core.restore_flood_windows(&trips)
            .await
            .map_err(EngineError::Failed)?;
        core.clear_open_signals().await?;
        // After the flood windows are restored, so the warnings' and notices' deliveries count in
        // them once.
        for (tenant, lost) in dropped {
            core.raise_dropped_routes(tenant, &lost).await?;
        }
        core.raise_notices().await?;
        Ok(core)
    }

    /// The engine's clock.
    pub(crate) fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// Rebuilds every destination's flood hold from the durable trips (A §6.5). Every trip the
    /// store keeps is read: a latched hold lasts until acknowledged, however old.
    ///
    /// Whether a trip latched is stored with it, while `FiringState` decides by counting the
    /// trips before it, which retention may have pruned. So an unacknowledged latched trip is
    /// handed over [`FLOOD_LATCH`] times, which latches it whatever is left of its history.
    pub(crate) async fn rebuild_floods(&mut self) -> StoreResult<()> {
        let trips = self.store.flood_trips_since(UtcMillis::UNIX_EPOCH).await?;
        self.rebuild_floods_from(&trips);
        Ok(())
    }

    /// [`Self::rebuild_floods`] from `trips`, every trip the store keeps.
    fn rebuild_floods_from(&mut self, trips: &[FloodTrip]) {
        let mut records = Vec::with_capacity(trips.len());
        for trip in trips {
            let record = FloodTripRecord {
                destination: trip.destination,
                at: trip.at,
                acknowledged: trip.acknowledged_at.is_some(),
            };
            let latched = trip.until_acknowledged && !record.acknowledged;
            let copies = if latched { FLOOD_LATCH } else { 1 };
            records.extend(std::iter::repeat_n(record, copies));
        }
        self.firing.rebuild_floods(&records, self.clock.now());
    }

    /// Restores each Human destination's rolling window of immediate deliveries, once at start,
    /// from the assignments the store recorded within the last minute (A §6.5), so a restart
    /// inside the minute keeps each destination's count and every entry still expires a minute
    /// after its own batch. An assignment at or before its destination's latest trip in
    /// `trips` stays out: that trip emptied the window. An acknowledgement rebuilds only trips
    /// and holds, so it never adds these entries again.
    async fn restore_flood_windows(&mut self, trips: &[FloodTrip]) -> StoreResult<()> {
        let assignments = self
            .store
            .recent_flood_assignments(self.clock.now())
            .await?;
        let mut overlay = Overlay::new();
        for assignment in after_latest_trips(assignments, trips) {
            let tripped = overlay.record_delivery(
                &self.firing,
                assignment.destination,
                DestinationClass::Human,
                &RouteOutcome::Pending(Notify::Push),
                assignment.at,
            );
            debug_assert!(tripped.is_none(), "an immediate delivery only counts");
        }
        self.firing.apply(overlay);
        Ok(())
    }

    /// Adds a lane item to the batch, or answers a request that is not part of one.
    pub(crate) async fn take(&mut self, taken: Taken, items: &mut Vec<Item>) {
        match taken {
            Taken::Request(Request::Ingest { batch, reply }) => {
                items.push(Item::Ingest { batch, reply });
            }
            Taken::Request(Request::TestRule {
                tenant,
                rule,
                reply,
            }) => items.push(Item::TestRule {
                tenant,
                rule,
                reply,
            }),
            Taken::Request(Request::Activate {
                tenant,
                saved,
                reply,
            }) => self.activate(tenant, saved, reply),
            Taken::Request(Request::AcknowledgeFlood {
                tenant,
                alert,
                reply,
            }) => {
                let rebuilt = self.rebuild_floods().await.map_err(|error| {
                    warn!(%tenant, %alert, %error, "flood holds were not rebuilt after an acknowledgement");
                    EngineUnavailable::Failed
                });
                let _ = reply.send(rebuilt);
            }
            Taken::Edge(edge) => {
                items.push(Item::Fact(Box::new(edge_envelope(edge, self.clock.now()))))
            }
            Taken::Fact(item) => {
                self.facts_taken = self.facts_taken.saturating_add(1);
                match *item {
                    FactsItem::Fact(envelope) => items.push(Item::Fact(envelope)),
                    FactsItem::Finality(commit) => {
                        self.lane_writes.push(BatchItem::FinalityCommit {
                            through_block: commit.through_block,
                            positions: commit.positions.into(),
                        });
                    }
                    FactsItem::Cursor(cursor) => {
                        self.lane_writes.push(BatchItem::SourceCursor(cursor));
                    }
                }
            }
        }
    }

    /// The finality steps and cursor advances held for the next batch.
    pub(crate) fn lane_writes(&self) -> usize {
        self.lane_writes.len()
    }

    /// Facts-lane items whose batch committed, each counted once: every item a batch took is in
    /// its commit, as a fact, a finality step or a cursor advance, even one the batch planned
    /// to nothing or left out after a conflict.
    pub(crate) const fn facts_done(&self) -> u64 {
        self.facts_done
    }

    /// Plans and commits `items` as one batch, with the lane writes taken since the last one at
    /// its end, rebuilding it after a conflict, and answers its requests after COMMIT. A batch of
    /// lane writes alone commits too.
    pub(crate) async fn run_batch(&mut self, items: Vec<Item>) -> Result<(), EngineError> {
        let mut items: Vec<(usize, Item)> = items.into_iter().enumerate().collect();
        let lane_writes = std::mem::take(&mut self.lane_writes);
        let mut excluded = HashSet::new();
        let mut failures = 0;
        while !items.is_empty() || !lane_writes.is_empty() {
            let now = self.clock.now();
            let lookups = match Lookups::load(&*self.store, &items, &self.signals, now).await {
                Ok(lookups) => lookups,
                Err(error) => {
                    failures += 1;
                    warn!(%error, failures, "the batch's lookups failed");
                    answer_control(&mut items, EngineUnavailable::Failed);
                    if failures >= MAX_FAILURES {
                        return Err(EngineError::Failed(error));
                    }
                    self.back_off(failures).await;
                    continue;
                }
            };
            let plan = self.plan(&items, lookups, &excluded, &lane_writes, now);
            let lane = if items.iter().any(|(_, item)| item.is_control()) {
                BatchLane::Control
            } else {
                BatchLane::Facts
            };
            let batch = Batch {
                items: plan.items,
                lane,
            };
            match self.store.commit_batch(batch).await {
                Ok(_) => {
                    // Every facts-lane item taken since the last commit is in this batch: `take`
                    // and `run_batch` alternate, and a failed attempt keeps the facts to retry.
                    self.facts_done = self
                        .facts_done
                        .saturating_add(std::mem::take(&mut self.facts_taken));
                    self.apply(plan.effects);
                    answer(items, plan.outcomes);
                    return Ok(());
                }
                Err(CommitError::Conflict(index)) => {
                    metrics::counter!("commit_conflict_total").increment(1);
                    let origin = plan.origins.get(index).copied().flatten();
                    match origin {
                        Some(origin) if excluded.insert(origin) => {
                            warn!(
                                index,
                                "a batch item conflicted with a committed row; rebuilding without it"
                            );
                        }
                        _ => {
                            answer_control(&mut items, EngineUnavailable::Failed);
                            return Err(EngineError::Failed(StoreError::Conflict));
                        }
                    }
                }
                Err(CommitError::Store(error @ StoreError::Fatal(_))) => {
                    answer_control(&mut items, EngineUnavailable::Stopped);
                    return Err(EngineError::Fatal(error));
                }
                Err(CommitError::Store(StoreError::Closed)) => {
                    answer_control(&mut items, EngineUnavailable::Stopped);
                    return Err(EngineError::Failed(StoreError::Closed));
                }
                Err(CommitError::Store(StoreError::Saturated)) => {
                    // A full writer queue never ends the engine: ingest answers 503 and the
                    // facts wait for room.
                    answer_control(&mut items, EngineUnavailable::Saturated(Lane::Control));
                    self.back_off(1).await;
                }
                Err(CommitError::Store(error)) => {
                    failures += 1;
                    warn!(%error, failures, "the batch did not commit");
                    answer_control(&mut items, EngineUnavailable::Failed);
                    if failures >= MAX_FAILURES {
                        return Err(EngineError::Failed(error));
                    }
                    self.back_off(failures).await;
                }
            }
        }
        Ok(())
    }

    /// Waits before retry `attempt`: 100 ms, doubling, at most 5 s.
    async fn back_off(&self, attempt: u32) {
        let wait = RETRY_FIRST
            .saturating_mul(2_u32.saturating_pow(attempt.saturating_sub(1)))
            .min(RETRY_MAX);
        self.clock.sleep(wait).await;
    }

    /// Plans every item of the batch on a fresh overlay, then the batch's lane writes.
    fn plan(
        &mut self,
        items: &[(usize, Item)],
        lookups: Lookups,
        excluded: &HashSet<Origin>,
        lane_writes: &[BatchItem],
        now: UtcMillis,
    ) -> Plan {
        // A block time ahead of the clock is clock skew or a bad fact; counting it would age
        // every later chain fact out.
        let newest_block = items
            .iter()
            .filter_map(|(_, item)| match item {
                Item::Fact(envelope) => block_time(envelope),
                _ => None,
            })
            .chain(self.newest_block)
            .max()
            .map(|newest| newest.min(now));
        let day = UtcDay::of(now);
        let delivered = self
            .delivered
            .iter()
            .filter(|(_, (counted, _))| *counted == day)
            .map(|(tenant, (_, count))| (*tenant, *count))
            .collect();
        let mut scratch = std::mem::take(&mut self.scratch);
        let mut planner = Planner {
            tenants: &self.tenants,
            firing: &self.firing,
            groups: &self.groups,
            versions: &self.versions,
            base_signals: &self.signals,
            scratch: &mut scratch,
            excluded,
            lookups,
            now,
            day,
            newest_block,
            origin: None,
            items: Vec::new(),
            origins: Vec::new(),
            overlay: Overlay::new(),
            states: HashMap::new(),
            touched: HashMap::new(),
            counters: Vec::new(),
            usage: Vec::new(),
            signals: HashMap::new(),
            trips: Vec::new(),
            delivered,
            lane_writes,
        };
        let outcomes = items
            .iter()
            .map(|(id, item)| planner.item(*id, item))
            .collect();
        let plan = planner.finish(outcomes);
        self.scratch = scratch;
        plan
    }

    /// Applies what a committed batch staged.
    fn apply(&mut self, effects: Effects) {
        self.firing.apply(effects.overlay);
        let evicted: HashSet<StateKey> = effects.evicted.into_iter().collect();
        for ((rule, generation), (_, groups)) in effects.touched {
            for (group, at) in groups {
                let key = StateKey {
                    rule,
                    generation,
                    group: Some(group),
                };
                if !evicted.contains(&key)
                    && let Some(group) = key.group
                {
                    self.groups.touch((rule, generation), group, at);
                }
            }
        }
        if !evicted.is_empty() {
            self.firing.retain_state(|key| !evicted.contains(key));
            for key in &evicted {
                self.groups.remove(key);
            }
            metrics::counter!("rule_state_evictions_total")
                .increment(u64::try_from(evicted.len()).unwrap_or(u64::MAX));
        }
        for (key, open) in effects.signals {
            match open {
                Some(open) => self.signals.insert(key, open),
                None => self.signals.remove(&key),
            };
        }
        self.newest_block = effects.newest_block;
        for (tenant, count) in effects.delivered {
            self.delivered.insert(tenant, (effects.day, count));
        }
    }
}

/// Answers every control item of a batch that did not commit with `answer`, and leaves only
/// the facts and edges to retry: ingest is never retried behind the client's back.
fn answer_control(items: &mut Vec<(usize, Item)>, answer: EngineUnavailable) {
    for (id, item) in std::mem::take(items) {
        match item {
            Item::Ingest { reply, .. } => {
                let _ = reply.send(Err(answer));
            }
            Item::TestRule { reply, .. } => {
                let _ = reply.send(Err(answer));
            }
            item @ (Item::Fact(_) | Item::RestartClear(_) | Item::Retire(_)) => {
                items.push((id, item));
            }
        }
    }
}

/// Answers the requests of a committed batch.
fn answer(items: Vec<(usize, Item)>, outcomes: Vec<Outcome>) {
    for ((_, item), outcome) in items.into_iter().zip(outcomes) {
        match (item, outcome) {
            (Item::Ingest { reply, .. }, Outcome::Ingest(items)) => {
                let _ = reply.send(items.map(|items| SubmitOutcome { items }));
            }
            (Item::TestRule { reply, .. }, Outcome::Test(test)) => {
                let _ = reply.send(test);
            }
            _ => {}
        }
    }
}

/// A detector edge as the envelope the engine evaluates: a public CLOB fact keyed
/// `sig:<rule>:<group>:<edge_ts>` (A §3.7).
fn edge_envelope(edge: SignalEdge, now: UtcMillis) -> Envelope {
    Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(now),
        fact_key: edge.fact_key(),
        revision: 0,
        scope: Scope::Public,
        source: SourceRef::Clob,
        occurred_at: edge.at,
        observed_at: now,
        finality: Finality::NotApplicable,
        delayed: false,
        kind: EventKind::SignalEdge(edge),
    }
}

/// What one lane item gets once the batch commits.
#[derive(Debug)]
pub(crate) enum Outcome {
    Ingest(Result<Vec<ItemOutcome>, EngineUnavailable>),
    Test(Result<RuleTest, EngineUnavailable>),
    None,
}

/// A planned batch.
struct Plan {
    items: Vec<BatchItem>,
    /// The origin of each item; `None` for the batch's aggregate rows.
    origins: Vec<Option<Origin>>,
    outcomes: Vec<Outcome>,
    effects: Effects,
}

/// What a batch changes in memory once it commits.
struct Effects {
    overlay: Overlay,
    touched: Touched,
    evicted: Vec<StateKey>,
    signals: HashMap<SignalKey, Option<OpenSignal>>,
    newest_block: Option<UtcMillis>,
    day: UtcDay,
    delivered: HashMap<TenantId, u32>,
}

/// The cooldown groups a batch fired, per rule generation, with their tenant.
type Touched = HashMap<(RuleId, StateGeneration), (TenantId, HashMap<GroupKey, UtcMillis>)>;

/// One batch being planned: reads the engine's committed state, writes only its own.
pub(crate) struct Planner<'a> {
    pub(crate) tenants: &'a HashMap<TenantId, Installed>,
    pub(crate) firing: &'a FiringState,
    groups: &'a Groups,
    pub(crate) versions: &'a VersionCache,
    pub(crate) base_signals: &'a HashMap<SignalKey, OpenSignal>,
    scratch: &'a mut Scratch,
    excluded: &'a HashSet<Origin>,
    pub(crate) lookups: Lookups,
    pub(crate) now: UtcMillis,
    day: UtcDay,
    newest_block: Option<UtcMillis>,
    origin: Option<Origin>,
    items: Vec<BatchItem>,
    origins: Vec<Option<Origin>>,
    pub(crate) overlay: Overlay,
    states: HashMap<StateKey, (TenantId, StateEntry)>,
    touched: Touched,
    /// Matches, fires and suppressions per rule.
    counters: Vec<((TenantId, RuleId), [u32; 3])>,
    usage: Vec<((TenantId, UsageMetric), u32)>,
    pub(crate) signals: HashMap<SignalKey, Option<OpenSignal>>,
    pub(crate) trips: Vec<(TenantId, FloodTripped)>,
    delivered: HashMap<TenantId, u32>,
    /// The finality steps and source cursors the batch commits after everything else.
    lane_writes: &'a [BatchItem],
}

/// Which rules a sighting is evaluated on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Candidates {
    /// Every candidate rule without an alert on the fact.
    Every,
    /// Only those whose provisional alert in the other role the fact replaces: a replay.
    Replacements,
}

/// Which counter of a rule to add to.
#[derive(Clone, Copy)]
enum Count {
    Match = 0,
    Fire = 1,
    Suppression = 2,
}

/// How a firing finds the event row it reflects.
#[derive(Clone, Copy)]
pub(crate) enum Row {
    /// A tenant event already in the batch, or none.
    Stored(Option<EventId>),
    /// A public fact, inserted once per content of a revision when an alert first needs it.
    Public,
}

/// A new alert to commit.
pub(crate) struct NewFiring<'e> {
    pub(crate) tenant: TenantId,
    pub(crate) rule: &'e SetRule,
    /// The event the facts and mute subjects come from.
    pub(crate) envelope: &'e Envelope,
    pub(crate) fact_key: FactKey,
    pub(crate) facts: Map<String, Value>,
    pub(crate) hash: ContentHash,
    pub(crate) event: Option<EventId>,
    pub(crate) origin: AlertOrigin,
}

impl<'a> Planner<'a> {
    /// Plans one lane item.
    fn item(&mut self, index: usize, item: &Item) -> Outcome {
        self.origin = Some(Origin {
            item: index,
            event: 0,
        });
        let outcome = match item {
            Item::Ingest { batch, .. } => Outcome::Ingest(self.ingest(index, batch)),
            Item::TestRule { tenant, rule, .. } => Outcome::Test(self.test_rule(*tenant, *rule)),
            Item::Fact(envelope) => {
                if !self.is_excluded() {
                    self.fact(envelope);
                }
                Outcome::None
            }
            Item::RestartClear(alert) => {
                if !self.is_excluded() {
                    self.restart_clear(alert);
                }
                Outcome::None
            }
            Item::Retire(key) => {
                if !self.is_excluded() {
                    self.retire(key);
                }
                Outcome::None
            }
        };
        self.raise_trips();
        outcome
    }

    fn is_excluded(&self) -> bool {
        self.origin
            .is_some_and(|origin| self.excluded.contains(&origin))
    }

    /// Adds a write to the batch.
    pub(crate) fn push(&mut self, item: BatchItem) {
        self.items.push(item);
        self.origins.push(self.origin);
    }

    /// Connector events of one request: dedup, store, evaluate on the tenant's set.
    fn ingest(
        &mut self,
        index: usize,
        batch: &IngestBatch,
    ) -> Result<Vec<ItemOutcome>, EngineUnavailable> {
        let (tenant, source) = (batch.tenant(), batch.source());
        let mut outcomes = Vec::with_capacity(batch.events().len());
        for (position, accepted) in batch.events().iter().enumerate() {
            self.origin = Some(Origin {
                item: index,
                event: position,
            });
            let event = &accepted.event;
            let lookup = dedup_lookup(tenant, source, event.dedup_key());
            let hit = lookup
                .as_ref()
                .and_then(|lookup| self.lookups.dedup_hit(lookup));
            if let Some((retained, hash)) = hit {
                outcomes.push(if hash == event.content_hash() {
                    ItemOutcome::Duplicate(retained)
                } else {
                    ItemOutcome::Conflict(retained)
                });
                continue;
            }
            if self.is_excluded() {
                // Its write conflicted with a committed row the lookups missed (A §6.7).
                outcomes.push(ItemOutcome::Duplicate(accepted.id));
                continue;
            }
            let envelope = Envelope::connector(
                accepted.id,
                tenant,
                source,
                batch.received_at(),
                event.clone(),
            );
            let payload = event_v1(&envelope).map_err(|error| {
                error!(%error, "an accepted connector event could not be written");
                EngineUnavailable::Failed
            })?;
            if let Some(lookup) = lookup {
                self.lookups
                    .retain(lookup, accepted.id, event.content_hash());
            }
            self.push(BatchItem::Event(NewEvent {
                id: accepted.id,
                origin: EventOrigin::Connector {
                    tenant,
                    source,
                    dedup_key: event.dedup_key().clone(),
                    severity: event.severity(),
                },
                fact_key: envelope.fact_key.clone(),
                revision: envelope.revision,
                kind: event.kind().as_str().to_owned(),
                occurred_at: envelope.occurred_at,
                observed_at: envelope.observed_at,
                payload,
                content_hash: event.content_hash(),
            }));
            self.add_usage(tenant, UsageMetric::EventsIngested);
            self.evaluate(
                tenant,
                &envelope,
                event.content_hash(),
                Row::Stored(Some(accepted.id)),
                &HashSet::new(),
            );
            outcomes.push(ItemOutcome::Created(accepted.id));
        }
        Ok(outcomes)
    }

    /// A fact from the facts or edges lane.
    fn fact(&mut self, envelope: &Envelope) {
        let hash = match content_hash(envelope) {
            Ok(hash) => hash,
            Err(error) => {
                warn!(fact = %envelope.fact_key, %error, "a fact could not be hashed; it is dropped");
                return;
            }
        };
        match (&envelope.scope, &envelope.kind) {
            (Scope::Tenant(tenant), _) => self.tenant_fact(*tenant, envelope, hash),
            (Scope::Public, EventKind::Retraction { of, reason }) => {
                self.retraction(of, *reason, envelope);
            }
            (Scope::Public, EventKind::SignalEdge(edge)) => self.edge(edge, envelope, hash),
            (Scope::Public, _) => self.public_fact(envelope, hash),
        }
    }

    /// A public fact: a no-op replay, a revision of its alerts, or a new fact for every tenant's
    /// rules without an alert on it (A §6.7). A replay of a chain trade leg can still replace a
    /// provisional alert in the other role ([`Self::replace_on_replay`]).
    fn public_fact(&mut self, envelope: &Envelope, hash: ContentHash) {
        // Read before `sight` records this sighting.
        let replay = self.lookups.sighting(envelope, hash) == Sighting::Same;
        let tenants = self.tenants;
        match self.sight(envelope, hash) {
            Some(with_alert) => {
                for tenant in tenants.keys() {
                    self.evaluate(*tenant, envelope, hash, Row::Public, &with_alert);
                }
            }
            None if replay => self.replace_on_replay(envelope, hash),
            None => {}
        }
    }

    /// An identical replay of a chain trade leg fires only as the replacement of a provisional
    /// alert in the other role, for a rule without an alert on the leg. The leg can be seen
    /// first and stopped, by a cooldown say, before the Data API's leg of the same trade fires
    /// in the other role; once that is retracted as a role mismatch, only a replay of the chain
    /// leg is left to alert (F1). Every other rule leaves the replay a no-op.
    fn replace_on_replay(&mut self, envelope: &Envelope, hash: ContentHash) {
        let with_alert: HashSet<(TenantId, RuleId)> = self
            .lookups
            .alerts_of(&envelope.fact_key)
            .iter()
            .map(|alert| (alert.tenant, alert.rule))
            .collect();
        let tenants = self.tenants;
        for tenant in tenants.keys() {
            self.evaluate_rules(
                *tenant,
                envelope,
                hash,
                Row::Public,
                &with_alert,
                Candidates::Replacements,
            );
        }
    }

    /// Records a sighting of a public fact and corrects its alerts; a chain trade leg that
    /// confirms one without a block hash with the same trade only moves their finality (decision
    /// D4). Returns the rules that have an alert on it, or `None` when nothing new is left to
    /// evaluate.
    pub(crate) fn sight(
        &mut self,
        envelope: &Envelope,
        hash: ContentHash,
    ) -> Option<HashSet<(TenantId, RuleId)>> {
        let key = &envelope.fact_key;
        let sighting = self.lookups.sighting(envelope, hash);
        let confirms = self.lookups.confirms(envelope, hash);
        let change = match sighting {
            Sighting::Stale => return None,
            Sighting::Same => None,
            Sighting::New => Some(SeenChange::First(seen_state(envelope, hash))),
            Sighting::Revised | Sighting::Reinstated => {
                Some(SeenChange::Update(seen_state(envelope, hash)))
            }
        };
        if let Some(change) = change {
            self.push(BatchItem::SeenFact(SeenFactWrite {
                fact_key: key.clone(),
                at: self.now,
                change,
            }));
            self.lookups.see(envelope, hash);
        }
        let mut with_alert = HashSet::new();
        for alert in self.lookups.alerts(key) {
            with_alert.insert((alert.tenant, alert.rule));
            if !(confirms && self.confirm(&alert, envelope, hash)) {
                self.revise(&alert, envelope, hash);
            }
        }
        (sighting != Sighting::Same).then_some(with_alert)
    }

    /// Evaluates `envelope` on the tenant's set: subject lookups, `where`, the gate, then a
    /// fire or a suppression for each candidate rule without an alert on it. A chain trade leg
    /// that replaces a rule's provisional alert in the other role skips that rule's `max_age`
    /// and frequency stops ([`Self::replaced_rules`]).
    pub(crate) fn evaluate(
        &mut self,
        tenant: TenantId,
        envelope: &Envelope,
        hash: ContentHash,
        row: Row,
        with_alert: &HashSet<(TenantId, RuleId)>,
    ) {
        self.evaluate_rules(tenant, envelope, hash, row, with_alert, Candidates::Every);
    }

    /// [`Self::evaluate`] on the `candidates` rules.
    fn evaluate_rules(
        &mut self,
        tenant: TenantId,
        envelope: &Envelope,
        hash: ContentHash,
        row: Row,
        with_alert: &HashSet<(TenantId, RuleId)>,
        candidates: Candidates,
    ) {
        let tenants = self.tenants;
        let Some(installed) = tenants.get(&tenant) else {
            return;
        };
        let replaced = self.replaced_rules(tenant, envelope);
        if candidates == Candidates::Replacements && replaced.is_empty() {
            return;
        }
        let slots = installed.set.candidates(envelope, self.scratch).to_vec();
        let chain_time = block_time(envelope);
        // A chain fact is aged against the newest block time, so a lagging feed never ages its
        // own facts out (A §3.9). One older than the seen horizon cannot be told from a replay
        // (after downtime, say, when no newer block has arrived yet): it is aged against the
        // batch time, so `max_age` stops it.
        let horizon = self.now.saturating_sub(SEEN_HORIZON);
        let age_reference = match chain_time {
            Some(occurred) if occurred >= horizon => self.newest_block.unwrap_or(self.now),
            Some(_) | None => self.now,
        };
        let times = GateTimes {
            now: self.now,
            age_reference,
        };
        for slot in slots {
            let Some(rule) = installed.set.rules().get(slot) else {
                continue;
            };
            let replaces = replaced.contains(&rule.id);
            if with_alert.contains(&(tenant, rule.id))
                || (candidates == Candidates::Replacements && !replaces)
            {
                continue;
            }
            // Chain facts older than the version's first activation are recorded, not
            // delivered (A §3.3).
            let before_activation = chain_time
                .zip(installed.activated.get(&rule.id))
                .is_some_and(|(occurred, activated)| occurred < *activated);
            if before_activation {
                continue;
            }
            let Some(matched) = Matched::of(eval_where(&rule.rule, envelope)) else {
                continue;
            };
            let times = if replaces {
                // Measured at its own time, the leg is never older than `max_age`.
                GateTimes {
                    age_reference: envelope.occurred_at,
                    ..times
                }
            } else {
                times
            };
            let gate = match self
                .firing
                .gate(&self.overlay, rule, envelope, matched, times)
            {
                // The provisional alert it replaces consumed the rule's frequency state, so the
                // replacement neither checks nor consumes any.
                Gate::Fire { incomplete, .. } if replaces => Gate::Fire {
                    delta: StateDelta::default(),
                    incomplete,
                },
                Gate::Suppressed(
                    Suppression::Once | Suppression::MaxFires | Suppression::Cooldown,
                ) if replaces => Gate::Fire {
                    delta: StateDelta::default(),
                    incomplete: matched == Matched::Unknown,
                },
                gate => gate,
            };
            // A replay the gate still stops was counted and recorded when it was first seen.
            if candidates == Candidates::Replacements && matches!(gate, Gate::Suppressed(_)) {
                continue;
            }
            self.count(tenant, rule.id, Count::Match);
            match gate {
                Gate::Suppressed(reason) => {
                    self.count(tenant, rule.id, Count::Suppression);
                    self.push(BatchItem::Suppression(NewSuppression {
                        tenant,
                        rule: rule.id,
                        version: rule.version,
                        fact: envelope.fact_key.clone(),
                        reason,
                        at: self.now,
                    }));
                }
                Gate::Fire { delta, .. } => {
                    let facts = match facts(envelope) {
                        Ok(facts) => facts,
                        Err(error) => {
                            warn!(fact = %envelope.fact_key, %error, "a fire's facts could not be made; it is dropped");
                            continue;
                        }
                    };
                    self.stage(tenant, rule, delta);
                    self.count(tenant, rule.id, Count::Fire);
                    self.add_usage(tenant, UsageMetric::AlertsCreated);
                    let event = self.event_row(envelope, hash, row);
                    self.fire(NewFiring {
                        tenant,
                        rule,
                        envelope,
                        fact_key: envelope.fact_key.clone(),
                        facts,
                        hash,
                        event,
                        origin: AlertOrigin::Rule,
                    });
                }
            }
        }
    }

    /// The tenant's rules whose provisional alert `envelope` replaces: a chain trade leg replaces
    /// the alert a rule has on the leg's other-role key while that alert still reflects the Data
    /// API's provisional sighting, retracted as a role mismatch or not yet. Without it the
    /// retraction could leave no alert for a real trade: by then the chain leg is often past
    /// `max_age`, and the provisional fire holds the rule's cooldown or `once` (F1). An alert
    /// the chain has confirmed is a leg of its own, so it replaces nothing.
    fn replaced_rules(&self, tenant: TenantId, envelope: &Envelope) -> HashSet<RuleId> {
        let Some(other) = other_role_key(envelope) else {
            return HashSet::new();
        };
        self.lookups
            .alerts_of(&other)
            .iter()
            .filter(|alert| alert.tenant == tenant && alert.finality == Finality::Provisional)
            .map(|alert| alert.rule)
            .collect()
    }

    /// Stages a passing fire's rule state.
    fn stage(&mut self, tenant: TenantId, rule: &SetRule, delta: StateDelta) {
        for (key, state) in delta.writes() {
            let entry = StateEntry {
                state: *state,
                expires_at: expiry(&rule.rule.frequency, key, state),
                holds_open_alert: false,
            };
            self.states.insert(key.clone(), (tenant, entry));
            if let Some(group) = &key.group {
                self.touched
                    .entry((key.rule, key.generation))
                    .or_insert_with(|| (tenant, HashMap::new()))
                    .1
                    .insert(group.clone(), state.last_fired_at);
            }
        }
        self.overlay.stage(delta);
    }

    /// The event row an alert on `envelope`, with content `hash`, reflects.
    pub(crate) fn event_row(
        &mut self,
        envelope: &Envelope,
        hash: ContentHash,
        row: Row,
    ) -> Option<EventId> {
        match row {
            Row::Stored(event) => event,
            Row::Public => self.public_event(envelope, hash),
        }
    }

    /// The public fact's event row for its revision and content `hash` (`content_hash` of the
    /// envelope, the hash of its payload): the row that content already has, under the id of the
    /// envelope that first carried it; otherwise a new row under this envelope's id. Each content
    /// of a revision has its own row, so a transition always names the payload it reflects.
    ///
    /// A stored row is written again, once per batch, with its own id and payload: the pruner may
    /// remove it between the batch's read and its commit, and the commit then restores it instead
    /// of failing on a transition that names no row.
    fn public_event(&mut self, envelope: &Envelope, hash: ContentHash) -> Option<EventId> {
        match self.lookups.name_public_event(envelope, hash) {
            Some(PublicRow::Written(id)) => return Some(id),
            Some(PublicRow::Stored(stored)) => {
                let id = stored.id;
                self.push(BatchItem::Event(stored.into_event()));
                return Some(id);
            }
            None => {}
        }
        let payload = match event_v1(envelope) {
            Ok(payload) => payload,
            Err(error) => {
                warn!(fact = %envelope.fact_key, %error, "a public fact could not be written");
                return None;
            }
        };
        self.push(BatchItem::Event(NewEvent {
            id: envelope.id,
            origin: EventOrigin::Public,
            fact_key: envelope.fact_key.clone(),
            revision: envelope.revision,
            kind: envelope.kind.type_name().to_owned(),
            occurred_at: envelope.occurred_at,
            observed_at: envelope.observed_at,
            payload,
            content_hash: hash,
        }));
        self.lookups.publish(envelope, hash);
        Some(envelope.id)
    }

    /// Commits a new alert with its `fired` transition and delivery rows, and remembers it for
    /// later items of the batch.
    pub(crate) fn fire(&mut self, firing: NewFiring<'_>) -> polyzing_core::ids::AlertId {
        let NewFiring {
            tenant,
            rule,
            envelope,
            fact_key,
            facts,
            hash,
            event,
            origin,
        } = firing;
        let level = severity(&rule.rule.severity, envelope);
        let id = alert_id(tenant, rule.id, &fact_key);
        let fired = AlertTransition {
            alert_id: id,
            id: transition_id(id, NonZeroU32::MIN),
            n: NonZeroU32::MIN,
            kind: TransitionKind::Fired,
            at: self.now,
            rule_id: rule.id,
            rule_version: rule.version,
            severity: level,
            facts,
            corrects: None,
        };
        let subjects = AlertSubjects::of(rule.id, &rule.rule.labels, envelope);
        let targets = polyzing_core::rules::policy::fire_targets(&rule.rule.routes, level);
        let deliveries = self.deliveries(
            tenant,
            rule.rule.trigger.kind(),
            &targets,
            &fired,
            &subjects,
        );
        let firing = Firing {
            rule_version: rule.version,
            severity: level,
            at: self.now,
            deliveries: deliveries
                .iter()
                .map(|row| FiringDelivery {
                    destination: row.destination,
                    status: DeliveryStatus::of(row.decision.outcome),
                    digest: row.decision.digest,
                })
                .collect(),
        };
        if let (EventKind::SignalEdge(edge), AlertOrigin::Rule) = (&envelope.kind, origin) {
            let open = OpenSignal {
                tenant,
                rule_version: rule.version,
                fact_key: fact_key.clone(),
                incident: edge.incident,
                facts: fired.facts.clone(),
            };
            self.signals
                .insert((edge.rule_id, edge.group.clone()), Some(open));
        }
        let alert = AlertMatch {
            tenant,
            id,
            rule: rule.id,
            rule_version: rule.version,
            fact_key: fact_key.clone(),
            fact_revision: envelope.revision,
            content_hash: hash,
            finality: envelope.finality,
            severity: level,
            state: AlertState::Open,
            origin,
            last_n: NonZeroU32::MIN,
            latest_facts: fired.facts.clone(),
            firing,
        };
        self.lookups.record_alert(alert);
        self.push(BatchItem::Alert(NewAlert {
            tenant,
            fact_key,
            fact_revision: envelope.revision,
            content_hash: hash,
            finality: envelope.finality,
            origin,
            fired,
            event,
            deliveries,
        }));
        id
    }

    /// One delivery row per target, each with its route decision (A §7.1).
    pub(crate) fn deliveries(
        &mut self,
        tenant: TenantId,
        kind: TriggerKind,
        targets: &[RouteTarget<'_>],
        transition: &AlertTransition,
        subjects: &AlertSubjects<'_>,
    ) -> Vec<NewDelivery> {
        let tenants = self.tenants;
        let Some(installed) = tenants.get(&tenant) else {
            return Vec::new();
        };
        let policy = installed.set.policy();
        let mut rows = Vec::with_capacity(targets.len());
        for target in targets {
            // A deleted destination has no row: its kind and generation are gone with it.
            let Some(info) = installed.destinations.get(&target.destination) else {
                continue;
            };
            let destination = policy.destination(target.destination);
            let quiet = destination
                .and_then(|destination| destination.quiet.as_ref())
                .map_or(QuietWindow::Outside, |schedule| {
                    quiet_window(schedule, self.now)
                });
            let ctx = RouteCtx {
                transition: transition.kind,
                target,
                destination,
                severity: transition.severity,
                subjects,
                mutes: policy.mutes(),
                quiet,
                limits: &installed.limits,
                delivered_today: self.delivered.get(&tenant).copied().unwrap_or(0),
                flood_guarded: self.firing.flood_guarded(
                    &self.overlay,
                    target.destination,
                    self.now,
                ),
                now: self.now,
            };
            let mut decision = route_decision(&ctx);
            if let (RouteOutcome::Pending(quiet_notify), Some(route)) =
                (decision.outcome, target.route)
            {
                // The one place that decides silence: never silent with a mention (A §7.4).
                decision.outcome = RouteOutcome::Pending(notify(
                    route,
                    transition.severity,
                    transition.kind,
                    quiet_notify,
                ));
            }
            let trip = self.overlay.record_delivery(
                self.firing,
                target.destination,
                info.class,
                &decision.outcome,
                self.now,
            );
            self.trips.extend(trip.map(|trip| (tenant, trip)));
            if matches!(
                decision.outcome,
                RouteOutcome::Pending(_) | RouteOutcome::Digested { .. }
            ) {
                let count = self.delivered.entry(tenant).or_default();
                *count = count.saturating_add(1);
            }
            let spec = RenderSpec::resolve(
                kind,
                info.class,
                target.route.and_then(|route| route.format.as_ref()),
                info.default_format.as_ref(),
            );
            rows.push(NewDelivery {
                id: delivery_id(transition.id, target.destination),
                transition: transition.id,
                destination: target.destination,
                destination_kind: info.kind,
                destination_generation: info.generation,
                decision,
                render_spec: render_spec(&spec),
                due_at: self.now,
            });
        }
        rows
    }

    /// A synthetic TEST alert of the rule from its trigger's example facts, through its real
    /// routes (A §6.8).
    fn test_rule(&mut self, tenant: TenantId, rule: RuleId) -> Result<RuleTest, EngineUnavailable> {
        if self.is_excluded() {
            return Err(EngineUnavailable::Failed);
        }
        let tenants = self.tenants;
        let Some((_, rule)) = tenants
            .get(&tenant)
            .and_then(|installed| installed.rule(rule))
        else {
            return Ok(RuleTest::UnknownRule);
        };
        let mut example = example_envelope(rule.rule.trigger.kind()).map_err(|error| {
            error!(%error, "the example event of a trigger kind is invalid");
            EngineUnavailable::Failed
        })?;
        // A test alert reflects no chain fact, so it never shows as pending finality.
        example.finality = Finality::NotApplicable;
        let facts = facts(&example).map_err(|error| {
            error!(%error, "the example facts of a trigger kind are invalid");
            EngineUnavailable::Failed
        })?;
        let hash = ContentHash::of_object(&facts);
        let id = self.fire(NewFiring {
            tenant,
            rule,
            envelope: &example,
            fact_key: FactKey::event(EventId::new(self.now)),
            facts,
            hash,
            event: None,
            origin: AlertOrigin::Test,
        });
        Ok(RuleTest::Fired(id))
    }

    fn count(&mut self, tenant: TenantId, rule: RuleId, count: Count) {
        let key = (tenant, rule);
        let index = match self.counters.iter().position(|(known, _)| *known == key) {
            Some(index) => index,
            None => {
                self.counters.push((key, [0; 3]));
                self.counters.len() - 1
            }
        };
        if let Some((_, counts)) = self.counters.get_mut(index) {
            let slot = &mut counts[count as usize];
            *slot = slot.saturating_add(1);
        }
    }

    fn add_usage(&mut self, tenant: TenantId, metric: UsageMetric) {
        let key = (tenant, metric);
        match self.usage.iter_mut().find(|(known, _)| *known == key) {
            Some((_, count)) => *count = count.saturating_add(1),
            None => self.usage.push((key, 1)),
        }
    }

    /// Adds the batch's rule state, evictions, counters and usage, and hands the plan over.
    fn finish(mut self, outcomes: Vec<Outcome>) -> Plan {
        self.origin = None;
        let mut evicted = Vec::new();
        for (pair, (tenant, groups)) in &self.touched {
            for group in self.groups.evictions(*pair, groups, MAX_GROUPS_PER_RULE) {
                let key = StateKey {
                    rule: pair.0,
                    generation: pair.1,
                    group: Some(group),
                };
                evicted.push((*tenant, key));
            }
        }
        let mut states = std::mem::take(&mut self.states);
        // A group evicted in the batch that fired it is not written at all.
        for (_, key) in &evicted {
            states.remove(key);
        }
        for (key, (tenant, entry)) in states {
            self.push(BatchItem::RuleState(RuleStateWrite {
                tenant,
                key,
                change: StateChange::Replace(entry),
            }));
        }
        for (tenant, key) in &evicted {
            self.push(BatchItem::RuleState(RuleStateWrite {
                tenant: *tenant,
                key: key.clone(),
                change: StateChange::Remove,
            }));
        }
        for ((tenant, rule), [matches, fires, suppressions]) in std::mem::take(&mut self.counters) {
            self.push(BatchItem::RuleCounters(RuleCountersIncrement {
                tenant,
                rule,
                at: self.now,
                matches,
                fires,
                suppressions,
            }));
        }
        for ((tenant, metric), count) in std::mem::take(&mut self.usage) {
            match UsageIncrement::new(tenant, metric, self.now, count) {
                Ok(increment) => self.push(BatchItem::Usage(increment)),
                Err(error) => error!(%error, "a usage increment was refused"),
            }
        }
        for write in self.lane_writes {
            self.push(write.clone());
        }
        Plan {
            items: self.items,
            origins: self.origins,
            outcomes,
            effects: Effects {
                overlay: self.overlay,
                touched: self.touched,
                evicted: evicted.into_iter().map(|(_, key)| key).collect(),
                signals: self.signals,
                newest_block: self.newest_block,
                day: self.day,
                delivered: self.delivered,
            },
        }
    }
}

/// When a staged state entry stops mattering: a cooldown group at the end of its window; the
/// rule's own entry too when only a cooldown reads it. A `once` or `max_fires` count is kept
/// while its generation is current.
fn expiry(frequency: &CompiledFrequency, key: &StateKey, state: &GroupState) -> Option<UtcMillis> {
    match &frequency.mode {
        FireMode::Cooldown { window, .. }
            if key.group.is_some() || frequency.max_fires.is_none() =>
        {
            Some(state.last_fired_at.saturating_add(*window))
        }
        FireMode::Cooldown { .. } | FireMode::EveryTime | FireMode::Once => None,
    }
}

/// The stored form of a resolved format. Serializing it cannot fail; if it ever did, the row
/// fails to render, which pages the operator (A §7.1).
fn render_spec(spec: &RenderSpec) -> Value {
    serde_json::to_value(spec).unwrap_or_else(|error| {
        error!(%error, "a render spec could not be serialized");
        Value::Null
    })
}

/// The rule-state groups kept per rule generation, by when each last fired, so the oldest are
/// evicted first.
#[derive(Debug, Default)]
pub(crate) struct Groups {
    rules: HashMap<(RuleId, StateGeneration), RuleGroups>,
}

#[derive(Debug, Default)]
struct RuleGroups {
    last: HashMap<GroupKey, UtcMillis>,
    order: BTreeSet<(UtcMillis, GroupKey)>,
}

impl Groups {
    /// Records that `group` of the rule generation fired at `at`.
    pub(crate) fn touch(
        &mut self,
        pair: (RuleId, StateGeneration),
        group: GroupKey,
        at: UtcMillis,
    ) {
        let groups = self.rules.entry(pair).or_default();
        if let Some(previous) = groups.last.insert(group.clone(), at) {
            groups.order.remove(&(previous, group.clone()));
        }
        groups.order.insert((at, group));
    }

    /// Records a stored group loaded at activation.
    pub(crate) fn restore(&mut self, key: &StateKey, at: UtcMillis) {
        if let Some(group) = &key.group {
            self.touch((key.rule, key.generation), group.clone(), at);
        }
    }

    /// Forgets one group.
    fn remove(&mut self, key: &StateKey) {
        let Some(group) = &key.group else {
            return;
        };
        if let Some(groups) = self.rules.get_mut(&(key.rule, key.generation))
            && let Some(at) = groups.last.remove(group)
        {
            groups.order.remove(&(at, group.clone()));
        }
    }

    /// Keeps only the rule generations `keep` accepts.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&(RuleId, StateGeneration)) -> bool) {
        self.rules.retain(|pair, _| keep(pair));
    }

    /// The groups to evict so that the rule generation keeps at most `cap` once `touched` is
    /// applied: the least recently fired, counting the batch's fires as their latest, whether the
    /// group is committed or new in the batch.
    fn evictions(
        &self,
        pair: (RuleId, StateGeneration),
        touched: &HashMap<GroupKey, UtcMillis>,
        cap: usize,
    ) -> Vec<GroupKey> {
        let committed = self.rules.get(&pair);
        let known = committed.map_or(0, |groups| groups.last.len());
        let added = touched
            .keys()
            .filter(|group| committed.is_none_or(|groups| !groups.last.contains_key(*group)))
            .count();
        let excess = (known + added).saturating_sub(cap);
        if excess == 0 {
            return Vec::new();
        }
        let mut untouched = committed
            .into_iter()
            .flat_map(|groups| groups.order.iter())
            .filter(|(_, group)| !touched.contains_key(group))
            .map(|(at, group)| (*at, group))
            .peekable();
        let mut staged: Vec<(UtcMillis, &GroupKey)> =
            touched.iter().map(|(group, at)| (*at, group)).collect();
        staged.sort_unstable();
        let mut staged = staged.into_iter().peekable();
        // Both runs are in fire order; the oldest of their heads goes first.
        let mut evicted = Vec::with_capacity(excess);
        while evicted.len() < excess {
            let take_untouched = match (untouched.peek(), staged.peek()) {
                (Some(old), Some(new)) => old <= new,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let next = if take_untouched {
                untouched.next()
            } else {
                staged.next()
            };
            evicted.extend(next.map(|(_, group)| group.clone()));
        }
        evicted
    }
}

/// The `assignments` after their destination's latest trip in `trips`, in order: a trip
/// empties its destination's window, so nothing assigned at or before it counts again.
///
/// While a trip's hold lasts (at least `FLOOD_HOLD`, longer than `FLOOD_WINDOW`) the guard
/// digests whatever the window holds, so leaving these out changes no route decision today; it
/// keeps the restored window equal to the one the engine had.
fn after_latest_trips(
    assignments: Vec<FloodAssignment>,
    trips: &[FloodTrip],
) -> Vec<FloodAssignment> {
    let mut latest_trip: HashMap<DestinationId, UtcMillis> = HashMap::new();
    for trip in trips {
        let latest = latest_trip.entry(trip.destination).or_insert(trip.at);
        *latest = (*latest).max(trip.at);
    }
    assignments
        .into_iter()
        .filter(|assignment| {
            latest_trip
                .get(&assignment.destination)
                .is_none_or(|trip| assignment.at > *trip)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use polyzing_core::entitlements::ConfigEntitlements;
    use polyzing_core::event::kinds::MarketStageKind;
    use polyzing_core::ids::{
        BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, Wallet,
    };
    use polyzing_core::money::{Shares, Usdc};
    use polyzing_core::seams::{
        ChainBlock, FinalityCommit, FinalizedPosition, GammaOrder, PositionState, SourceCursor,
        TradeFeed,
    };
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;
    use crate::engine::Taken;

    /// An engine core on a fresh store with no tenant, and the receiver that keeps its interest
    /// watch open.
    async fn core(dir: &TempDir) -> (Core<SqliteStore>, watch::Receiver<Arc<SourceInterest>>) {
        let clock = ManualClock::new(at(1_764_504_000));
        let path = dir.path().join("polyzing.db");
        let store = SqliteStore::open(&path, Arc::new(clock.clone()))
            .await
            .unwrap();
        let (interest, watched) = watch::channel(Arc::new(SourceInterest::default()));
        let entitlements = Arc::new(ConfigEntitlements::default());
        let core = Core::start(store, Arc::new(clock), entitlements, interest)
            .await
            .unwrap();
        (core, watched)
    }

    /// A finality step through `block` that finalizes one position of 12 shares.
    fn finality(block: u64) -> FinalityCommit {
        let wallet: Wallet = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        FinalityCommit {
            through_block: ChainBlock {
                number: BlockNumber::new(block),
                hash: BlockHash::from_bytes([7; 32]),
                time: at(1_764_503_990),
            },
            positions: vec![FinalizedPosition {
                wallet,
                token: TokenId::from_be_bytes([9; 32]),
                protocol: ProtocolVersion::CtfV1,
                size: Shares::from_micros(12_000_000).unwrap(),
                cost_basis: Usdc::from_micros(6_000_000).unwrap(),
                baseline_block: BlockNumber::new(block - 5),
                applied_through: BlockNumber::new(block),
                state: PositionState::Known,
            }],
        }
    }

    fn committed(step: &FinalityCommit) -> BatchItem {
        BatchItem::FinalityCommit {
            through_block: step.through_block,
            positions: step.positions.clone().into(),
        }
    }

    /// Plans `items` with `writes` on fresh lookups, as one attempt of `run_batch` does.
    async fn planned(core: &mut Core<SqliteStore>, items: Vec<Item>, writes: &[BatchItem]) -> Plan {
        let items: Vec<(usize, Item)> = items.into_iter().enumerate().collect();
        let now = core.clock.now();
        let lookups = Lookups::load(&*core.store, &items, &core.signals, now)
            .await
            .unwrap();
        core.plan(&items, lookups, &HashSet::new(), writes, now)
    }

    #[tokio::test]
    async fn a_finality_step_commits_last_after_the_facts_sent_before_it() {
        let dir = TempDir::new().unwrap();
        let (mut core, _interest) = core(&dir).await;
        let fact = example_envelope(TriggerKind::Trade).unwrap();
        let mut items = Vec::new();
        for item in [
            FactsItem::Fact(Box::new(fact.clone())),
            FactsItem::Finality(finality(10)),
        ] {
            core.take(Taken::Fact(Box::new(item)), &mut items).await;
        }
        // The step is held for the batch, never evaluated as a fact.
        assert_eq!(items.len(), 1);
        assert_eq!(core.lane_writes, [committed(&finality(10))]);
        let writes = std::mem::take(&mut core.lane_writes);
        let plan = planned(&mut core, items, &writes).await;
        let seen = plan.items.iter().position(
            |item| matches!(item, BatchItem::SeenFact(write) if write.fact_key == fact.fact_key),
        );
        let step = plan.items.iter().position(|item| *item == writes[0]);
        assert!(seen.is_some(), "{:?}", plan.items);
        assert_eq!(step, Some(plan.items.len() - 1), "{:?}", plan.items);
        // No lane item owns it, so a conflict on it is never blamed on the fact.
        assert_eq!(plan.origins.last(), Some(&None));
        assert_eq!(plan.origins.len(), plan.items.len());
    }

    #[tokio::test]
    async fn finality_steps_without_facts_make_a_batch_of_their_own_in_lane_order() {
        let dir = TempDir::new().unwrap();
        let (mut core, _interest) = core(&dir).await;
        let mut items = Vec::new();
        for block in [10, 13] {
            let item = FactsItem::Finality(finality(block));
            core.take(Taken::Fact(Box::new(item)), &mut items).await;
        }
        assert!(items.is_empty());
        let writes = std::mem::take(&mut core.lane_writes);
        let plan = planned(&mut core, items, &writes).await;
        assert_eq!(
            plan.items,
            [committed(&finality(10)), committed(&finality(13))]
        );
        // And a batch without one carries none.
        let plan = planned(&mut core, Vec::new(), &[]).await;
        assert!(plan.items.is_empty());
    }

    #[tokio::test]
    async fn cursor_advances_commit_with_the_facts_they_cover_in_lane_order() {
        let dir = TempDir::new().unwrap();
        let (mut core, _interest) = core(&dir).await;
        let fact = example_envelope(TriggerKind::Trade).unwrap();
        let condition: ConditionId =
            "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .parse()
                .unwrap();
        let reconciled = SourceCursor::ReconciledThrough {
            feed: TradeFeed::Taker,
            through: at(1_764_503_995),
        };
        let watermark = SourceCursor::GammaWatermark {
            order: GammaOrder::CreatedAt,
            newest: at(1_764_503_999),
        };
        let stage = SourceCursor::ResolutionStage {
            condition,
            stage: MarketStageKind::Resolved,
            revision: 0,
        };
        let mut items = Vec::new();
        for item in [
            FactsItem::Fact(Box::new(fact.clone())),
            FactsItem::Cursor(reconciled),
            FactsItem::Finality(finality(10)),
            FactsItem::Cursor(watermark),
            FactsItem::Cursor(stage),
        ] {
            core.take(Taken::Fact(Box::new(item)), &mut items).await;
        }
        // Cursors are held for the batch like finality steps, in the order they were sent.
        assert_eq!(items.len(), 1);
        let expected = [
            BatchItem::SourceCursor(reconciled),
            committed(&finality(10)),
            BatchItem::SourceCursor(watermark),
            BatchItem::SourceCursor(stage),
        ];
        assert_eq!(core.lane_writes, expected);
        let writes = std::mem::take(&mut core.lane_writes);
        let plan = planned(&mut core, items, &writes).await;
        // The fact's writes come first and the cursors close the batch, owned by no lane item.
        let seen = plan.items.iter().position(
            |item| matches!(item, BatchItem::SeenFact(write) if write.fact_key == fact.fact_key),
        );
        assert!(seen.is_some_and(|seen| seen < plan.items.len() - expected.len()));
        assert_eq!(plan.items[plan.items.len() - expected.len()..], expected);
        assert!(
            plan.origins[plan.origins.len() - expected.len()..]
                .iter()
                .all(Option::is_none)
        );
    }

    fn group(text: &str) -> GroupKey {
        text.parse().unwrap()
    }

    fn at(seconds: i64) -> UtcMillis {
        UtcMillis::from_millis(seconds * 1_000)
    }

    fn pair() -> (RuleId, StateGeneration) {
        (RuleId::new(at(1)), StateGeneration::new(1).unwrap())
    }

    #[test]
    fn groups_past_the_cap_evict_the_least_recently_fired_untouched_ones() {
        let pair = pair();
        let mut groups = Groups::default();
        for (name, seconds) in [("a", 3), ("b", 1), ("c", 2)] {
            groups.touch(pair, group(name), at(seconds));
        }
        // Under the cap, and at it, nothing goes.
        assert!(groups.evictions(pair, &HashMap::new(), 3).is_empty());
        let touched = HashMap::from([(group("d"), at(9))]);
        assert!(groups.evictions(pair, &touched, 4).is_empty());
        // One new group past a cap of 3 evicts the oldest, b.
        assert_eq!(groups.evictions(pair, &touched, 3), vec![group("b")]);
        // A touched old group is never evicted: b fired again in this batch, so c goes.
        let touched = HashMap::from([(group("d"), at(9)), (group("b"), at(9))]);
        assert_eq!(groups.evictions(pair, &touched, 3), vec![group("c")]);
        // Refiring known groups adds nothing.
        let touched = HashMap::from([(group("a"), at(9))]);
        assert!(groups.evictions(pair, &touched, 3).is_empty());
        // A cap of zero evicts every group, those the batch fired last.
        assert_eq!(
            groups.evictions(pair, &touched, 0),
            vec![group("b"), group("c"), group("a")]
        );
        assert_eq!(groups.evictions(pair, &HashMap::new(), 0).len(), 3);
    }

    #[test]
    fn a_batch_firing_more_new_groups_than_the_cap_keeps_only_the_cap() {
        let pair = pair();
        let groups = Groups::default();
        // A fresh generation: nothing committed, three new groups, room for two.
        let touched = HashMap::from([
            (group("x"), at(5)),
            (group("y"), at(4)),
            (group("z"), at(4)),
        ]);
        assert_eq!(groups.evictions(pair, &touched, 2), vec![group("y")]);
        assert!(groups.evictions(pair, &touched, 3).is_empty());
        assert!(groups.evictions(pair, &HashMap::new(), 0).is_empty());
    }

    #[test]
    fn removing_and_refiring_keeps_the_order_consistent() {
        let pair = pair();
        let mut groups = Groups::default();
        groups.touch(pair, group("a"), at(1));
        groups.touch(pair, group("b"), at(2));
        groups.touch(pair, group("a"), at(3));
        assert_eq!(groups.evictions(pair, &HashMap::new(), 1), vec![group("b")]);
        let key = StateKey {
            rule: pair.0,
            generation: pair.1,
            group: Some(group("b")),
        };
        groups.remove(&key);
        assert!(groups.evictions(pair, &HashMap::new(), 1).is_empty());
        groups.retain(|_| false);
        assert!(groups.evictions(pair, &HashMap::new(), 0).is_empty());
    }
    #[test]
    fn a_restored_window_keeps_only_assignments_after_their_destinations_latest_trip() {
        let tenant = TenantId::new(at(1));
        let (tripped, untripped) = (DestinationId::new(at(1)), DestinationId::new(at(2)));
        let assigned = |destination, seconds| FloodAssignment {
            tenant,
            destination,
            at: at(seconds),
        };
        let trip = |seconds, acknowledged: bool| FloodTrip {
            tenant,
            destination: tripped,
            alert: alert_id(
                tenant,
                RuleId::new(at(seconds)),
                &FactKey::event(EventId::new(at(seconds))),
            ),
            at: at(seconds),
            until_acknowledged: true,
            acknowledged_at: acknowledged.then(|| at(seconds + 1)),
        };
        let assignments = vec![
            assigned(tripped, 10),
            assigned(untripped, 10),
            assigned(tripped, 20),
            assigned(tripped, 21),
            assigned(untripped, 21),
        ];
        // An acknowledged trip emptied the window as much as any other; the latest one counts.
        let trips = [trip(5, true), trip(20, true), trip(15, false)];
        assert_eq!(
            after_latest_trips(assignments.clone(), &trips),
            [
                assigned(untripped, 10),
                assigned(tripped, 21),
                assigned(untripped, 21)
            ]
        );
        assert_eq!(after_latest_trips(assignments.clone(), &[]), assignments);
    }
}
