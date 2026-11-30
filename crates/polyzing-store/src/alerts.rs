//! Alerts and their transitions (A §3.7, §6.7, §7.8).
//!
//! Stub: U08 fills the types and the SQLite implementation. Alerts and transitions are written
//! only by `commit_batch` (`BatchItem::Alert`, `Transition` and `AlertFinality`); the one other
//! write is acknowledging.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{AlertId, RuleId, Seq, TenantId};

use crate::error::StoreResult;

/// A new alert in a batch: the alert row, its `fired` transition (n = 1, with `facts_json` and
/// a `seq`), and one delivery row per destination with its route outcome. Ids are UUIDv8 of
/// natural keys, computed before the commit (A §3.7). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAlert {}

/// A later transition of an existing alert in a batch: `updated`, `cleared` or `retracted`, with
/// the alert row's new fact revision, content hash and severity, and the delivery rows of the
/// destinations its firing used (A §6.7, §7.1). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTransition {}

/// A change of an alert's finality that leaves its content alone: the alert row only, no
/// transition (A §6.7 Revisions). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertFinalityChange {}

/// An existing alert found for a fact key: tenant, rule and version, fact revision, content
/// hash, finality, whether it is open or retracted, and the destinations and outcomes of its
/// firing, which corrections follow (A §6.7 step 3, §7.1). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertMatch {}

/// Filters of the alert pull, stream and inbox: rule, minimum severity, acknowledged state,
/// test alerts (A §7.6, §8.1). Fields: U08.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertFilter {}

/// An alert as the inbox lists it: severity, rule, latest transition, badges. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertSummary {}

/// One alert with its transitions (and their `facts_json`) and every delivery row with status,
/// reason, attempts and external id (A §7.8). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertDetail {}

/// A committed transition as pull and SSE read it, with its `seq`. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionRow {}

/// A flood-guard trip of one Human destination, read from its durable `system.flood` alert:
/// tenant, destination, the alert's id, the trip time and `acknowledged_at` (A §6.5).
/// Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloodTrip {}

/// Reads of alerts, and acknowledgement.
pub trait AlertStore: Send + Sync {
    /// Every alert on any of `keys`, across tenants, in one query on the engine's reader
    /// (A §6.7 step 3). Alerts are found by fact key, not through current candidates, so a
    /// revision below every threshold still reaches them.
    fn alerts_for_facts(
        &self,
        keys: &[FactKey],
    ) -> impl Future<Output = StoreResult<Vec<AlertMatch>>> + Send;

    /// Every flood-guard trip at or after `since`, across tenants, read from the durable
    /// `system.flood` alerts. The engine rebuilds each Human destination's flood hold from them
    /// at start and after an acknowledgement (a third trip in 24 h holds until acknowledged,
    /// A §6.5), so the guard needs no table or batch item of its own. The acknowledgement
    /// reaches the engine through a U00b3 `EngineHandle` seam.
    fn flood_trips_since(
        &self,
        since: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<FloodTrip>>> + Send;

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
