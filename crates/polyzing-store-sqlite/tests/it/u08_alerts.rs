//! U08: the alerts contract suite on SQLite, and alert lookups larger than one statement.

use polyzing_core::event::alert::TransitionKind;
use polyzing_core::ids::{DestinationId, RuleId};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertOrigin, AlertStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::alerts::{
    PUSH, T0, at, deliveries, fact, new_alert, nth, transition,
};
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::tenancy::TenantStore;

use crate::u06b_tenancy::SqliteBackend;

#[tokio::test]
async fn the_alerts_suite_passes() {
    let report = contract::run_alerts(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "alerts",
        cases: 10,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

/// An alert lookup larger than one statement finds every alert once, with its firing rows.
#[tokio::test]
async fn an_alert_lookup_larger_than_one_statement_finds_every_alert_once() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let (rule, destination) = (RuleId::new(T0), DestinationId::new(T0));
    let facts: Vec<_> = (0..650).map(|n| fact(at(n))).collect();
    let items = facts
        .iter()
        .map(|f| {
            let fired = transition(
                tenant,
                rule,
                f,
                nth(1),
                TransitionKind::Fired,
                T0,
                Severity::Info,
            );
            let rows = deliveries(&fired, &[(destination, PUSH)], T0);
            BatchItem::Alert(new_alert(tenant, f, fired, AlertOrigin::Rule, rows))
        })
        .collect();
    store
        .commit_batch(Batch {
            items,
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    let mut keys = facts.clone();
    keys.extend(facts.iter().take(40).cloned());
    let found = store.alerts_for_facts(&keys).await.unwrap();
    assert_eq!(found.len(), facts.len());
    assert!(found.iter().all(|alert| alert.firing.deliveries.len() == 1));
    let mut found: Vec<_> = found.into_iter().map(|alert| alert.fact_key).collect();
    found.sort_unstable();
    let mut expected = facts;
    expected.sort_unstable();
    assert_eq!(found, expected);
}
