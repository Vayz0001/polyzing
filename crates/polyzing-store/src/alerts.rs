//! Alerts and their transitions (A §3.7, §6.7, §7.8).
//!
//! Alerts and transitions are written only by `commit_batch` (`BatchItem::Alert`, `Transition`
//! and `AlertFinality`); the one other write is acknowledging.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::alert::{AlertTransition, TransitionKind};
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{AlertId, DestinationId, EventId, RuleId, RuleVersion, Seq, TenantId};
use polyzing_core::rules::policy::DigestWindow;
use polyzing_core::severity::Severity;
use serde_json::{Map, Value};

use crate::error::StoreResult;
use crate::outbox::{DeliveryRecord, DeliveryStatus, NewDelivery};

/// A new alert in a batch: the alert row, its `fired` transition (n = 1, with `facts_json` and
/// a `seq`), and one delivery row per destination with its route outcome. Ids are UUIDv8 of
/// natural keys, computed before the commit (A §3.7).
///
/// The alert's id and rule are the firing's. It conflicts with a committed alert of the same id,
/// or of the same tenant, rule and fact key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAlert {
    /// The tenant.
    pub tenant: TenantId,
    /// The fact it is about.
    pub fact_key: FactKey,
    /// The fact revision it reflects.
    pub fact_revision: u16,
    /// The content hash of that revision.
    pub content_hash: ContentHash,
    /// How settled the fact is.
    pub finality: Finality,
    /// What raised it.
    pub origin: AlertOrigin,
    /// Its firing: n = 1, kind `Fired`.
    pub fired: AlertTransition,
    /// The stored event the firing reflects (a tenant event of the same tenant, or a public
    /// fact at the revision it fired on), committed in this batch or an earlier one. A delivery
    /// with `include_event` sends exactly this event on every retry, whatever revision comes
    /// later (A §7.2, §7.5).
    pub event: Option<EventId>,
    /// The firing's delivery rows, each for this transition.
    pub deliveries: Vec<NewDelivery>,
}

/// What raised an alert, as far as the store reads it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlertOrigin {
    /// A rule matched a fact.
    Rule,
    /// `POST /v1/rules/{id}/test` made a synthetic alert, shown with a TEST badge.
    Test,
    /// A Human destination's flood guard tripped: the durable `system.flood` alert that
    /// `AlertStore::flood_trips_since` reads back (A §6.5).
    FloodTrip {
        /// The destination that tripped.
        destination: DestinationId,
        /// The trip held the destination on digest until acknowledged.
        until_acknowledged: bool,
    },
}

/// A later transition of an existing alert in a batch: `updated`, `cleared` or `retracted`, with
/// the alert row's new fact revision, content hash and severity, and the delivery rows of the
/// destinations its firing used (A §6.7, §7.1).
///
/// It must be the alert's next transition: a committed alert of another tenant or rule, or one
/// whose latest transition is not `n - 1`, is a conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTransition {
    /// The tenant.
    pub tenant: TenantId,
    /// The fact revision the alert now reflects.
    pub fact_revision: u16,
    /// Its content hash.
    pub content_hash: ContentHash,
    /// How settled the fact now is.
    pub finality: Finality,
    /// The transition; its severity and rule version become the alert's.
    pub transition: AlertTransition,
    /// The stored event this transition reflects, as for [`NewAlert::event`].
    pub event: Option<EventId>,
    /// Its delivery rows, each for this transition.
    pub deliveries: Vec<NewDelivery>,
}

/// A change of an alert's finality that leaves its content alone: the alert row only, no
/// transition (A §6.7 Revisions). A missing alert is a conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertFinalityChange {
    /// The tenant.
    pub tenant: TenantId,
    /// The alert.
    pub alert: AlertId,
    /// Its new finality.
    pub finality: Finality,
}

/// Where an alert stands, from its latest transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlertState {
    /// Fired or updated.
    Open,
    /// A detector condition cleared.
    Cleared,
    /// Its fact was retracted.
    Retracted,
}

impl AlertState {
    /// The state a transition of `kind` leaves.
    #[must_use]
    pub const fn after(kind: TransitionKind) -> Self {
        match kind {
            TransitionKind::Fired | TransitionKind::Updated => Self::Open,
            TransitionKind::Cleared => Self::Cleared,
            TransitionKind::Retracted => Self::Retracted,
        }
    }
}

/// An existing alert found for a fact key: tenant, rule and version, fact revision, content
/// hash, finality, whether it is open or retracted, the facts of its latest transition, and the
/// destinations and outcomes of its firing, which corrections follow (A §6.7 step 3, §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertMatch {
    /// The tenant.
    pub tenant: TenantId,
    /// The alert.
    pub id: AlertId,
    /// Its rule.
    pub rule: RuleId,
    /// The rule version of its latest transition.
    pub rule_version: RuleVersion,
    /// Its fact.
    pub fact_key: FactKey,
    /// The fact revision it reflects.
    pub fact_revision: u16,
    /// That revision's content hash.
    pub content_hash: ContentHash,
    /// How settled the fact is.
    pub finality: Finality,
    /// Its severity at its latest transition.
    pub severity: Severity,
    /// Where it stands.
    pub state: AlertState,
    /// What raised it.
    pub origin: AlertOrigin,
    /// The number of its latest transition; the next one is `last_n + 1`.
    pub last_n: NonZeroU32,
    /// The facts of its latest transition (`last_n`) as committed, such as a retraction's, read
    /// on the same connection as the rest of the match.
    pub latest_facts: Map<String, Value>,
    /// Its firing.
    pub firing: Firing,
}

/// An alert's firing as corrections read it: the rule version and severity that decided its
/// routes, and its delivery rows (A §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Firing {
    /// The rule version of the firing.
    pub rule_version: RuleVersion,
    /// The alert's severity at the firing.
    pub severity: Severity,
    /// When it fired.
    pub at: UtcMillis,
    /// One row per destination, in destination order.
    pub deliveries: Vec<FiringDelivery>,
}

/// One delivery row of a firing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiringDelivery {
    /// The destination.
    pub destination: DestinationId,
    /// Where the row stands now.
    pub status: DeliveryStatus,
    /// The window a digested firing row belongs to now.
    pub digest: Option<DigestWindow>,
}

/// Filters of the alert pull, stream and inbox: rule, minimum severity, acknowledged state,
/// test alerts (A §7.6, §8.1). An empty list or `None` selects everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertFilter {
    /// Alerts of any of these rules.
    pub rules: Vec<RuleId>,
    /// Transitions (or, in the inbox, alerts) at or above this severity.
    pub min_severity: Option<Severity>,
    /// Only acknowledged alerts (`Some(true)`) or only unacknowledged ones (`Some(false)`).
    pub acknowledged: Option<bool>,
    /// Only test alerts (`Some(true)`) or only real ones (`Some(false)`).
    pub test: Option<bool>,
}

/// An alert as the inbox lists it: severity, rule, latest transition, badges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertSummary {
    /// The tenant.
    pub tenant: TenantId,
    /// The alert.
    pub id: AlertId,
    /// Its rule.
    pub rule: RuleId,
    /// The rule version of its latest transition.
    pub rule_version: RuleVersion,
    /// Its fact.
    pub fact_key: FactKey,
    /// Its severity at its latest transition.
    pub severity: Severity,
    /// Where it stands.
    pub state: AlertState,
    /// How settled its fact is.
    pub finality: Finality,
    /// What raised it.
    pub origin: AlertOrigin,
    /// When it fired.
    pub created_at: UtcMillis,
    /// When it was first acknowledged.
    pub acknowledged_at: Option<UtcMillis>,
    /// Its latest transition's number.
    pub last_n: NonZeroU32,
    /// Its latest transition's kind.
    pub last_kind: TransitionKind,
    /// When its latest transition was committed.
    pub last_at: UtcMillis,
    /// Its latest transition's `seq`; the inbox pages by it.
    pub last_seq: Seq,
}

/// One alert with its transitions (and their `facts_json`) and every delivery row with status,
/// reason, attempts and external id (A §7.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertDetail {
    /// The alert.
    pub summary: AlertSummary,
    /// Its transitions, in order.
    pub transitions: Vec<TransitionRow>,
    /// Its delivery rows, by transition, then destination.
    pub deliveries: Vec<DeliveryRecord>,
}

/// A committed transition as pull and SSE read it, with its `seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionRow {
    /// The tenant.
    pub tenant: TenantId,
    /// Its commit order.
    pub seq: Seq,
    /// The alert's fact.
    pub fact_key: FactKey,
    /// The transition.
    pub transition: AlertTransition,
}

/// A flood-guard trip of one Human destination, read from its durable `system.flood` alert:
/// tenant, destination, the alert's id, the trip time and `acknowledged_at` (A §6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloodTrip {
    /// The tenant.
    pub tenant: TenantId,
    /// The destination that tripped.
    pub destination: DestinationId,
    /// The `system.flood` alert.
    pub alert: AlertId,
    /// When it tripped: the alert's firing time.
    pub at: UtcMillis,
    /// The trip held the destination on digest until acknowledged.
    pub until_acknowledged: bool,
    /// When the alert was acknowledged.
    pub acknowledged_at: Option<UtcMillis>,
}

/// An immediate delivery a Human destination was assigned, as the engine's flood guard counted
/// it (A §6.5): recorded when its batch commits, from the route outcome, so a row the store then
/// moved into a digest window still counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FloodAssignment {
    /// The tenant.
    pub tenant: TenantId,
    /// The Human destination.
    pub destination: DestinationId,
    /// The batch time it was assigned at.
    pub at: UtcMillis,
}

/// Reads of alerts, and acknowledgement.
pub trait AlertStore: Send + Sync {
    /// Every alert on any of `keys`, across tenants, in one query on the engine's reader
    /// (A §6.7 step 3), each with its latest transition's facts. Alerts are found by fact key, not
    /// through current candidates, so a revision below every threshold still reaches them.
    fn alerts_for_facts(
        &self,
        keys: &[FactKey],
    ) -> impl Future<Output = StoreResult<Vec<AlertMatch>>> + Send;

    /// Every flood-guard trip at or after `since`, across tenants, read from the durable
    /// `system.flood` alerts. The engine rebuilds each Human destination's flood hold from them
    /// at start and after an acknowledgement (a third trip in 24 h holds until acknowledged,
    /// A §6.5), so trips and holds need no table or batch item of their own. The acknowledgement
    /// reaches the engine through a U00b3 `EngineHandle` seam.
    fn flood_trips_since(
        &self,
        since: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<FloodTrip>>> + Send;

    /// The immediate deliveries Human destinations were assigned within `FLOOD_WINDOW` up to
    /// `now` (`at` in `(now - FLOOD_WINDOW, now]`), across tenants, oldest first, at most the
    /// latest `FLOOD_LIMIT` per destination; duplicates of one batch time all count. The engine
    /// seeds its flood guards from them once at start, so a restart keeps each destination's
    /// rolling window (A §6.5).
    fn recent_flood_assignments(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<FloodAssignment>>> + Send;

    /// Every detector alert, across tenants, that has fired and not cleared or been retracted.
    /// On restart the engine clears them with reason `restart` (A §6.4).
    fn open_signal_alerts(&self) -> impl Future<Output = StoreResult<Vec<AlertMatch>>> + Send;

    /// The tenant's transitions with `seq` greater than `after` that pass `filter`, in `seq`
    /// order, at most `limit` (pull and SSE, A §7.6).
    ///
    /// A caller that merges both topics into one cursor (SSE, U18) must not skip a row committed
    /// between its reads of the two topics: it reads the writer's high-water `seq` first, drops
    /// rows above it, and advances the cursor only to the lowest of that high-water mark and the
    /// last `seq` of any topic that returned a full page. U18's acceptance covers event 11 and
    /// transition 12 committing between the two reads while one topic returns a full page.
    fn transitions_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<TransitionRow>>> + Send;

    /// The tenant's alerts, newest first, whose latest transition is below `before` (all when
    /// `None`), at most `limit` (the inbox).
    fn recent_alerts(
        &self,
        tenant: TenantId,
        before: Option<Seq>,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<AlertSummary>>> + Send;

    /// One alert of the tenant with its transitions and deliveries.
    fn alert(
        &self,
        tenant: TenantId,
        id: AlertId,
    ) -> impl Future<Output = StoreResult<Option<AlertDetail>>> + Send;

    /// The tenant's alert of `rule` on `fact`, the recorded decision that explain returns
    /// (A §6.8, U48).
    fn alert_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> impl Future<Output = StoreResult<Option<AlertDetail>>> + Send;

    /// The tenant's newest alert on `fact`, whatever its rule: the alert a connector test event
    /// raised (A §9, U22), found however many alerts committed since.
    fn newest_alert_on_fact(
        &self,
        tenant: TenantId,
        fact: &FactKey,
    ) -> impl Future<Output = StoreResult<Option<AlertId>>> + Send;

    /// Marks the alert acknowledged at `now` (system alerts and flood trips, A §7.3, §6.5).
    /// Acknowledging twice keeps the first time. For a `system.flood` alert the caller then
    /// signals the engine through a U00b3 `EngineHandle` seam, and the engine rebuilds its flood
    /// holds from `flood_trips_since`.
    fn acknowledge(
        &self,
        tenant: TenantId,
        id: AlertId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}
