//! U08: the events contract suite on SQLite, and dedup lookups larger than one statement.

use polyzing_core::event::connector::DedupKey;
use polyzing_core::ids::{EventId, SourceId};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::alerts::{T0, at};
use polyzing_store::contract::events::connector;
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::events::{DedupLookup, EventStore};
use polyzing_store::tenancy::TenantStore;

use crate::u06b_tenancy::SqliteBackend;

#[tokio::test]
async fn the_events_suite_passes() {
    let report = contract::run_events(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "events",
        cases: 15,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

/// A dedup lookup larger than one statement finds every retained key once, and only client keys,
/// even when one key is asked for in two chunks.
#[tokio::test]
async fn a_dedup_lookup_larger_than_one_statement_finds_every_key_once() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let source = SourceId::new(T0);
    let events: Vec<_> = (0..650)
        .map(|n| {
            connector(
                tenant,
                source,
                format!("k{n}").parse().unwrap(),
                "bulk.item",
                at(n),
            )
        })
        .collect();
    store
        .commit_batch(Batch {
            items: events.iter().cloned().map(BatchItem::Event).collect(),
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    let mut keys: Vec<DedupLookup> = (0..700)
        .map(|n| DedupLookup {
            tenant,
            source,
            key: format!("k{n}").parse().unwrap(),
        })
        .collect();
    keys.push(DedupLookup {
        tenant,
        source,
        key: DedupKey::assigned(EventId::new(T0)),
    });
    // The same key in the first and the last chunk is still one hit.
    keys.push(keys[0].clone());
    let mut found: Vec<EventId> = store
        .lookup_dedup(&keys)
        .await
        .unwrap()
        .into_iter()
        .map(|hit| hit.event)
        .collect();
    found.sort_unstable();
    let mut expected: Vec<EventId> = events.iter().map(|event| event.id).collect();
    expected.sort_unstable();
    assert_eq!(found, expected);
    assert!(store.lookup_dedup(&[]).await.unwrap().is_empty());
}
