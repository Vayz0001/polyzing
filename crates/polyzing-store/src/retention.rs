//! The pruner (A §10.4): every [`PRUNE_EVERY`] it removes the rows past their retention period,
//! in batches of at most [`PRUNE_BATCH`] rows (an alert larger than that goes whole in a batch of
//! its own), each batch one writer job on the facts lane. The next batch is queued only after the
//! previous one committed, so a large prune never holds the writer longer than one batch and
//! every other job runs between batches.
//!
//! What is kept, and why:
//! - Rows an open alert or a pending delivery references are never pruned (A §10.4). An alert
//!   counts as open while the store still acts on it: an open detector signal (the engine clears
//!   it), a latched flood trip not acknowledged yet (the flood guard holds its destination until
//!   then), and an open, unacknowledged alert of the built-in system rule (its banner stays until
//!   acknowledged). An alert with a delivery that may still be sent (pending, leased, retrying,
//!   or digested into a window not yet sent or whose delivery a replay can send again) is kept
//!   too, and so is an event a kept alert's transition reflects. An open detector signal also keeps its firing delivery rows, digested
//!   or not, past the deliveries period: its clear goes to the destinations they name (A §7.2).
//! - Pruning an alert removes its transitions and delivery rows with it, so the alerts period
//!   bounds the delivery history: a deliveries period longer than the alerts period is refused
//!   by configuration.
//! - A `system.rule_route_dropped` event is kept while its rule is undeleted at the version it
//!   names: activation raises it once per rule version and destination by checking that it is
//!   stored, so pruning it earlier would raise it again.
//! - Deleted rules and their versions go once no alert references them and the deletion is
//!   older than [`DELETED_GRACE`], the time a retrying delivery may still render from them; a
//!   deleted destination's tombstone goes once nothing names the destination any more.
//! - Durable system notices and flood assignments are never touched: they retire themselves.
//!
//! Pruning a tenant's events or alerts records the highest pruned `seq` of that stream as its
//! retention mark, in the same transaction, so a stream resuming below it gets a gap (A §7.6).
//! Retained rows may sit below the mark.
//!
//! Tenant rows are pruned per tenant by the periods of [`RetentionPeriods::tenant`]; seen facts,
//! suppressions, rule counters, usage and public events are instance-wide sweeps across every
//! tenant, under periods that are the same for all of them.

use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::Retention;
use polyzing_core::ids::TenantId;

use crate::error::StoreResult;
use crate::rules::RuleStateStore;
use crate::seen::SEEN_HORIZON;
use crate::tenancy::TenantStore;

/// How often the pruner runs.
pub const PRUNE_EVERY: Duration = Duration::from_secs(10 * 60);

/// The most rows one batch removes, one writer job each.
pub const PRUNE_BATCH: NonZeroU32 = match NonZeroU32::new(500) {
    Some(batch) => batch,
    None => NonZeroU32::MIN,
};

/// How long a deleted rule's versions, and a deleted destination's tombstone, are kept at least:
/// a retrying delivery renders from its rule version for up to 24 h after commit (A §7.2).
pub const DELETED_GRACE: Duration = Duration::from_secs(86_400);

const DAY: Duration = Duration::from_secs(86_400);

/// The instance-wide retention periods: the same for every tenant (A §10.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceRetention {
    /// Suppressions (default 7 days).
    pub suppressions: Duration,
    /// Daily rule counters (default 400 days).
    pub rule_counters: Duration,
    /// Daily usage rows (default 400 days).
    pub usage: Duration,
    /// Public facts no alert references any more (default 90 days, as fills).
    pub public_events: Duration,
}

impl Default for InstanceRetention {
    /// A §10.4: suppressions 7 days, rule counters and usage 400, public facts 90.
    fn default() -> Self {
        Self {
            suppressions: DAY.saturating_mul(7),
            rule_counters: DAY.saturating_mul(400),
            usage: DAY.saturating_mul(400),
            public_events: DAY.saturating_mul(90),
        }
    }
}

/// Every retention period the pruner applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPeriods {
    /// The periods of each tenant's alerts, events, deliveries and audit log. Deliveries go with
    /// their alert, so they are kept no longer than the alerts period whatever theirs.
    pub tenant: Retention,
    /// The instance-wide periods.
    pub instance: InstanceRetention,
}

/// One kind of row the pruner removes, for one tenant or across all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PruneTarget {
    /// Alerts whose latest transition is older, with their transitions and delivery rows; the
    /// `alerts` stream's mark moves.
    Alerts(TenantId),
    /// Delivery rows of alerts, created before, that can no longer be sent.
    Deliveries(TenantId),
    /// Digest windows closed before whose delivery can no longer be sent, with their rows.
    Digests(TenantId),
    /// Connector and system events observed before; the `events` stream's mark moves.
    Events(TenantId),
    /// Audit log entries.
    AuditLog(TenantId),
    /// Rules deleted before that no alert references, with their versions.
    DeletedRules(TenantId),
    /// Tombstones of destinations deleted before that nothing names any more.
    DeletedDestinations(TenantId),
    /// Seen public facts last written before. Instance-wide.
    SeenFacts,
    /// Suppressions. Instance-wide.
    Suppressions,
    /// Rule counters of the UTC days that ended before. Instance-wide.
    RuleCounters,
    /// Usage rows of the UTC days that ended before. Instance-wide.
    Usage,
    /// Public facts observed before that no alert transition references. Instance-wide.
    PublicEvents,
}

/// Where a target's next batch starts. Its meaning is the backend's; a pass starts each target
/// at [`PruneCursor::START`] and hands every batch the cursor the previous one returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PruneCursor(i64);

impl PruneCursor {
    /// Before the first row.
    pub const START: Self = Self(0);

    /// The cursor a backend stores as `raw`.
    #[must_use]
    pub const fn from_raw(raw: i64) -> Self {
        Self(raw)
    }

    /// The backend's value.
    #[must_use]
    pub const fn raw(self) -> i64 {
        self.0
    }
}

/// One batch: at most `limit` rows of `target` older than `before`, from `from`. The limit counts
/// every row deleted, children included. An alert is never split: a batch takes one only when
/// all its rows fit, and one larger than the whole limit goes alone, its size bounded by its
/// revisions times its destinations. A digest window or a deleted rule larger than the limit
/// goes over several batches, a window's delivery row first so nothing sends it part-deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneBatch {
    /// What to prune.
    pub target: PruneTarget,
    /// Rows older than this go (strictly before it).
    pub before: UtcMillis,
    /// Where the batch starts.
    pub from: PruneCursor,
    /// The most rows the batch removes.
    pub limit: NonZeroU32,
}

/// What one batch did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pruned {
    /// Rows removed, every table counted: an alert's transitions and delivery rows too.
    pub removed: u32,
    /// Where the next batch of the target starts; `None` once the target is done for this pass.
    pub next: Option<PruneCursor>,
}

/// The pruner's writes.
pub trait RetentionStore: Send + Sync {
    /// Runs one batch in one writer transaction, together with the retention mark it moves.
    fn prune(&self, batch: PruneBatch) -> impl Future<Output = StoreResult<Pruned>> + Send;

    /// Samples the tenant's gauges (A §11) into `usage_daily` for the day of `at`, each row
    /// keeping the day's largest sample.
    fn sample_gauges(
        &self,
        tenant: TenantId,
        at: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

/// Every target of one pass over `tenants` with the time before which its rows go, in the order
/// they run: alerts first, so the rows only they referenced go in the same pass.
#[must_use]
pub fn plan(
    tenants: &[TenantId],
    periods: &RetentionPeriods,
    now: UtcMillis,
) -> Vec<(PruneTarget, UtcMillis)> {
    let before = |period: Duration| now.saturating_sub(period);
    let tenant = &periods.tenant;
    let instance = &periods.instance;
    let mut targets = Vec::with_capacity(tenants.len().saturating_mul(7).saturating_add(5));
    for &id in tenants {
        targets.extend([
            (PruneTarget::Alerts(id), before(tenant.alerts)),
            (PruneTarget::Digests(id), before(tenant.deliveries)),
            (PruneTarget::Deliveries(id), before(tenant.deliveries)),
            (PruneTarget::Events(id), before(tenant.events)),
            (PruneTarget::AuditLog(id), before(tenant.audit_log)),
            (PruneTarget::DeletedRules(id), before(DELETED_GRACE)),
            (PruneTarget::DeletedDestinations(id), before(DELETED_GRACE)),
        ]);
    }
    targets.extend([
        (PruneTarget::SeenFacts, before(SEEN_HORIZON)),
        (PruneTarget::Suppressions, before(instance.suppressions)),
        (PruneTarget::RuleCounters, before(instance.rule_counters)),
        (PruneTarget::Usage, before(instance.usage)),
        (PruneTarget::PublicEvents, before(instance.public_events)),
    ]);
    targets
}

/// Runs one pass at `now`: every target of [`plan`] over every tenant, batch after batch of at
/// most `limit` rows, then the expired rule state in batches of at most [`PRUNE_BATCH`] rows.
/// Returns the rows removed.
///
/// # Errors
///
/// The first store error; the batches before it stay committed, and the next pass goes on from
/// there.
pub async fn prune_pass<S>(
    store: &S,
    periods: &RetentionPeriods,
    now: UtcMillis,
    limit: NonZeroU32,
) -> StoreResult<u64>
where
    S: RetentionStore + TenantStore + RuleStateStore,
{
    let tenants: Vec<TenantId> = store
        .tenants()
        .await?
        .into_iter()
        .map(|tenant| tenant.id)
        .collect();
    let mut removed = 0_u64;
    for (target, before) in plan(&tenants, periods, now) {
        let mut from = PruneCursor::START;
        loop {
            let batch = PruneBatch {
                target,
                before,
                from,
                limit,
            };
            let pruned = store.prune(batch).await?;
            removed = removed.saturating_add(u64::from(pruned.removed));
            match pruned.next {
                Some(next) => from = next,
                None => break,
            }
        }
    }
    let state = store.prune_rule_state(now).await?;
    Ok(removed.saturating_add(state))
}

/// Samples every tenant's gauges for the day of `at`.
///
/// # Errors
///
/// The first store error; tenants sampled before it keep their rows.
pub async fn sample_all_gauges<S>(store: &S, at: UtcMillis) -> StoreResult<()>
where
    S: RetentionStore + TenantStore,
{
    for tenant in store.tenants().await? {
        store.sample_gauges(tenant.id, at).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    #[test]
    fn a_pass_prunes_alerts_before_what_they_reference_and_every_tenant_alike() {
        let (a, b) = (TenantId::new(NOW), TenantId::new(NOW));
        let periods = RetentionPeriods::default();
        let targets = plan(&[a, b], &periods, NOW);
        assert_eq!(targets.len(), 19);
        let position = |target| targets.iter().position(|(found, _)| *found == target);
        for tenant in [a, b] {
            let alerts = position(PruneTarget::Alerts(tenant));
            assert!(alerts < position(PruneTarget::Deliveries(tenant)));
            assert!(alerts < position(PruneTarget::Events(tenant)));
            assert!(alerts < position(PruneTarget::DeletedRules(tenant)));
            assert!(
                position(PruneTarget::Deliveries(tenant))
                    < position(PruneTarget::DeletedDestinations(tenant))
            );
        }
        assert!(position(PruneTarget::Alerts(b)) < position(PruneTarget::PublicEvents));
    }

    #[test]
    fn each_target_goes_back_by_its_period() {
        let day = 86_400_000_i64;
        let tenant = TenantId::new(NOW);
        let targets = plan(&[tenant], &RetentionPeriods::default(), NOW);
        let ago = |target| {
            targets
                .iter()
                .find(|(found, _)| *found == target)
                .map(|(_, before)| (NOW.as_millis() - before.as_millis()) / day)
        };
        assert_eq!(ago(PruneTarget::Alerts(tenant)), Some(90));
        assert_eq!(ago(PruneTarget::Events(tenant)), Some(30));
        assert_eq!(ago(PruneTarget::Deliveries(tenant)), Some(30));
        assert_eq!(ago(PruneTarget::Digests(tenant)), Some(30));
        assert_eq!(ago(PruneTarget::AuditLog(tenant)), Some(365));
        assert_eq!(ago(PruneTarget::DeletedRules(tenant)), Some(1));
        assert_eq!(ago(PruneTarget::DeletedDestinations(tenant)), Some(1));
        assert_eq!(ago(PruneTarget::Suppressions), Some(7));
        assert_eq!(ago(PruneTarget::RuleCounters), Some(400));
        assert_eq!(ago(PruneTarget::Usage), Some(400));
        assert_eq!(ago(PruneTarget::PublicEvents), Some(90));
        let seen = targets
            .iter()
            .find(|(found, _)| *found == PruneTarget::SeenFacts)
            .map(|(_, before)| NOW.as_millis() - before.as_millis());
        assert_eq!(seen, Some(2 * 3_600_000));
    }

    #[test]
    fn no_tenant_leaves_only_the_instance_sweeps_and_time_saturates() {
        let targets = plan(
            &[],
            &RetentionPeriods::default(),
            UtcMillis::from_millis(i64::MIN),
        );
        assert_eq!(targets.len(), 5);
        assert!(
            targets
                .iter()
                .all(|(_, before)| before.as_millis() == i64::MIN)
        );
    }
}
