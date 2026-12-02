//! The retention component: the pruner every 10 minutes and the daily gauge samples (A §10.4,
//! §11).
//!
//! One task runs a pass at start and then [`PRUNE_EVERY`] after each pass ends, so passes never
//! overlap; each pass prunes in writer batches of at most [`PRUNE_BATCH`] rows on the facts lane,
//! so engine batches and web saves run between them. The first pass of each UTC day first samples
//! every tenant's gauges. A failed pass is logged and the next one goes on from where it stopped;
//! only a fatal storage error ends the task. Every tenant gets the configured periods
//! (`POLYZING_RETENTION_*`): on self-host they are the plan's retention.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::seams::StopSignal;
use polyzing_store::error::StoreError;
use polyzing_store::retention::{
    PRUNE_BATCH, PRUNE_EVERY, RetentionPeriods, RetentionStore, prune_pass, sample_all_gauges,
};
use polyzing_store::rules::RuleStateStore;
use polyzing_store::tenancy::TenantStore;
use polyzing_store::usage::UtcDay;

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError};
use crate::config::retention::RetentionConfig;

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// Starts the pruner.
///
/// # Errors
///
/// Never: the pruner works in its task, which ends with a fatal storage failure only. The
/// signature leaves room for a start step that can fail.
pub async fn start(ctx: &StartCtx, cfg: &RetentionConfig) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Retention);
    let pruner = Pruner {
        store: ctx.store.clone(),
        clock: Arc::clone(&ctx.clock),
        periods: cfg.periods.clone(),
    };
    let handle = tokio::spawn(async move { pruner.run(stop).await });
    component.tasks.push(Task {
        name: "pruner",
        handle,
    });
    Ok(component)
}

/// The pruner's task.
#[derive(Debug)]
struct Pruner<S> {
    store: S,
    clock: Arc<dyn Clock>,
    periods: RetentionPeriods,
}

impl<S> Pruner<S>
where
    S: RetentionStore + TenantStore + RuleStateStore,
{
    /// Runs a pass now and every [`PRUNE_EVERY`] after the last one ended, until `stop`. A pass
    /// under way when `stop` fires is dropped between two batches; each batch committed whole.
    async fn run(&self, stop: StopSignal) -> Result<(), TaskError> {
        let mut sampled = None;
        loop {
            tokio::select! {
                () = stop.stopped() => return Ok(()),
                pass = self.pass(&mut sampled) => pass?,
            }
            let next = self.clock.now().saturating_add(PRUNE_EVERY);
            tokio::select! {
                () = stop.stopped() => return Ok(()),
                () = self.clock.sleep_until(next) => {}
            }
        }
    }

    /// One pass: the gauges when `sampled` is not today, then the pruning.
    async fn pass(&self, sampled: &mut Option<UtcDay>) -> Result<(), TaskError> {
        let now = self.clock.now();
        let today = UtcDay::of(now);
        if *sampled != Some(today) {
            match sample_all_gauges(&self.store, now).await {
                Ok(()) => *sampled = Some(today),
                Err(error) => logged(error, "the daily gauge sample")?,
            }
        }
        match prune_pass(&self.store, &self.periods, now, PRUNE_BATCH).await {
            Ok(0) => Ok(()),
            Ok(removed) => {
                tracing::info!(removed, "retention: pruned rows past their retention");
                Ok(())
            }
            Err(error) => logged(error, "a prune pass"),
        }
    }
}

/// Ends the task on a fatal storage error (exit 75, A §6.7); logs any other, for the next pass.
fn logged(error: StoreError, what: &str) -> Result<(), TaskError> {
    if matches!(error, StoreError::Fatal(_)) {
        return Err(TaskError::Fatal(error));
    }
    tracing::warn!(%error, "retention: {what} failed; the next pass tries again");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::entitlements::Limits;
    use polyzing_core::event::fact::{ContentHash, FactKey};
    use polyzing_core::ids::EventId;
    use polyzing_core::ids::{Seq, SourceId, TenantId};
    use polyzing_core::rules::ast::{RuleBody, RuleStatus};
    use polyzing_core::seams::stop_signal;
    use polyzing_core::severity::Severity;
    use polyzing_core::usage::UsageMetric;
    use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
    use polyzing_store::events::{EventFilter, EventOrigin, EventStore, NewEvent};
    use polyzing_store::rules::RuleStore;
    use polyzing_store::usage::UsageStore;
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
    const DAY: Duration = Duration::from_secs(86_400);

    async fn event(store: &SqliteStore, tenant: TenantId, name: &str, observed: UtcMillis) {
        let id = EventId::new(observed);
        let payload = serde_json::json!({"kind": "app.deploy", "title": name});
        let event = NewEvent {
            id,
            origin: EventOrigin::Connector {
                tenant,
                source: SourceId::new(NOW),
                dedup_key: name.parse().unwrap(),
                severity: Severity::Info,
            },
            fact_key: FactKey::event(id),
            revision: 0,
            kind: "app.deploy".to_owned(),
            occurred_at: observed,
            observed_at: observed,
            content_hash: ContentHash::of_json(&payload),
            payload,
        };
        store
            .commit_batch(Batch {
                items: vec![BatchItem::Event(event)],
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
    }

    async fn events(store: &SqliteStore, tenant: TenantId) -> usize {
        let limit = std::num::NonZeroU32::new(100).unwrap();
        let filter = EventFilter::default();
        store
            .events_after(tenant, Seq::ZERO, &filter, limit)
            .await
            .unwrap()
            .len()
    }

    /// The tenant's `active_rules_max` rows: each day and its value.
    async fn active_rules(store: &SqliteStore, tenant: TenantId) -> Vec<(UtcDay, u64)> {
        let rows = store
            .usage(
                tenant,
                NOW.saturating_sub(DAY),
                NOW.saturating_add(DAY.saturating_mul(2)),
            )
            .await
            .unwrap();
        rows.iter()
            .filter(|row| row.metric == UsageMetric::ActiveRulesMax)
            .map(|row| (row.day, row.value))
            .collect()
    }

    async fn samples(store: &SqliteStore, tenant: TenantId) -> usize {
        active_rules(store, tenant).await.len()
    }

    #[tokio::test]
    async fn passes_run_at_start_and_every_ten_minutes_until_stopped() {
        let data = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let store = SqliteStore::open(&data.path().join("polyzing.db"), clock.clone())
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(NOW).await.unwrap();
        let periods = RetentionPeriods::default();
        let events_kept = periods.tenant.events;
        // Old at start, and old once the second pass runs ten minutes later.
        event(
            &store,
            tenant,
            "old",
            NOW.saturating_sub(events_kept)
                .saturating_sub(Duration::from_millis(10)),
        )
        .await;
        let soon = NOW
            .saturating_sub(events_kept)
            .saturating_add(Duration::from_secs(300));
        event(&store, tenant, "soon", soon).await;
        let pruner = Pruner {
            store: store.clone(),
            clock: clock.clone(),
            periods,
        };
        let (trigger, stop) = stop_signal();
        let task = tokio::spawn(async move { pruner.run(stop).await });
        clock.wait_for_sleepers(1).await;
        assert_eq!(
            events(&store, tenant).await,
            1,
            "the first pass ran at start"
        );
        assert_eq!(samples(&store, tenant).await, 1, "and sampled the gauges");
        clock.advance(PRUNE_EVERY - Duration::from_millis(1));
        assert_eq!(clock.pending_sleepers(), 1, "no pass before ten minutes");
        clock.advance(Duration::from_millis(1));
        clock.wait_for_sleepers(1).await;
        assert_eq!(events(&store, tenant).await, 0, "the second pass ran");
        trigger.stop();
        assert!(task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn gauges_are_sampled_once_a_utc_day() {
        let data = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let store = SqliteStore::open(&data.path().join("polyzing.db"), clock.clone())
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(NOW).await.unwrap();
        let pruner = Pruner {
            store: store.clone(),
            clock: clock.clone(),
            periods: RetentionPeriods::default(),
        };
        let today = UtcDay::of(NOW);
        let mut sampled = None;
        pruner.pass(&mut sampled).await.unwrap();
        assert_eq!(sampled, Some(today));
        assert_eq!(active_rules(&store, tenant).await, [(today, 0)]);
        let body: RuleBody = serde_json::from_value(serde_json::json!({
            "schema": "polyzing.rule/v1", "name": "Whale trades",
            "trigger": {"kind": "trade",
                "wallets": {"ids": ["0x1111111111111111111111111111111111111111"]}},
            "routes": [],
        }))
        .unwrap();
        store
            .create_rule(tenant, &body, RuleStatus::Active, &Limits::default(), NOW)
            .await
            .unwrap();
        pruner.pass(&mut sampled).await.unwrap();
        assert_eq!(
            active_rules(&store, tenant).await,
            [(today, 0)],
            "a second pass the same day samples nothing"
        );
        clock.advance(DAY);
        pruner.pass(&mut sampled).await.unwrap();
        let tomorrow = UtcDay::of(clock.now());
        assert_eq!(sampled, Some(tomorrow));
        assert_eq!(
            active_rules(&store, tenant).await,
            [(today, 0), (tomorrow, 1)]
        );
    }

    #[tokio::test]
    async fn a_failed_pass_is_logged_and_only_a_fatal_one_ends_the_task() {
        assert!(logged(StoreError::Closed, "a pass").is_ok());
        assert!(logged(StoreError::Backend("busy".into()), "a pass").is_ok());
        assert!(matches!(
            logged(StoreError::Fatal("disk full".into()), "a pass"),
            Err(TaskError::Fatal(StoreError::Fatal(_)))
        ));
    }
}
