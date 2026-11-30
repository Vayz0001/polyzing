//! U08: seen facts on SQLite: an expired row still on disk is neither returned nor in the way of
//! a first sighting, and a batched lookup larger than one statement finds every key once.

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::EventId;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError, Committed};
use polyzing_store::contract::Backend;
use polyzing_store::contract::alerts::{T0, at};
use polyzing_store::seen::{SEEN_HORIZON, SeenChange, SeenFactWrite, SeenFacts, SeenState};
use rusqlite::Connection;
use serde_json::json;

use crate::u06b_tenancy::SqliteBackend;

fn state(revision: u16) -> SeenState {
    SeenState {
        revision,
        content_hash: ContentHash::of_json(&json!({"revision": revision})),
        block: None,
    }
}

fn first(fact_key: &FactKey, at: UtcMillis, revision: u16) -> BatchItem {
    BatchItem::SeenFact(SeenFactWrite {
        fact_key: fact_key.clone(),
        at,
        change: SeenChange::First(state(revision)),
    })
}

async fn commit<S: BatchCommitter>(
    store: &S,
    items: Vec<BatchItem>,
) -> Result<Committed, CommitError> {
    store
        .commit_batch(Batch {
            items,
            lane: BatchLane::Facts,
        })
        .await
}

#[tokio::test]
async fn an_expired_row_on_disk_is_not_returned_and_a_first_sighting_replaces_it() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let key = FactKey::event(EventId::new(T0));
    commit(&store, vec![first(&key, at(0), 0)]).await.unwrap();

    let expired = UtcMillis::from_millis(at(0).saturating_add(SEEN_HORIZON).as_millis() + 1);
    assert!(
        store
            .lookup(std::slice::from_ref(&key), expired)
            .await
            .unwrap()
            .is_empty()
    );
    let on_disk = |path: &std::path::Path| -> Vec<(u16, i64)> {
        let conn = Connection::open(path).unwrap();
        let mut rows = conn
            .prepare("SELECT revision, seen_at FROM seen_facts WHERE fact_key = ?1")
            .unwrap();
        rows.query_map([key.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(on_disk(store.path()), vec![(0, at(0).as_millis())]);

    commit(&store, vec![first(&key, expired, 1)]).await.unwrap();
    assert_eq!(on_disk(store.path()), vec![(1, expired.as_millis())]);
    let found = store
        .lookup(std::slice::from_ref(&key), expired)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].state, state(1));
}

#[tokio::test]
async fn a_lookup_larger_than_one_statement_finds_every_key_once() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let keys: Vec<FactKey> = (0..700).map(|_| FactKey::event(EventId::new(T0))).collect();
    commit(
        &store,
        keys.iter().map(|key| first(key, at(0), 0)).collect(),
    )
    .await
    .unwrap();
    let mut asked = keys.clone();
    asked.extend(keys.iter().take(50).cloned());
    asked.push(FactKey::event(EventId::new(T0)));
    let mut found: Vec<FactKey> = store
        .lookup(&asked, at(1))
        .await
        .unwrap()
        .into_iter()
        .map(|fact| fact.fact_key)
        .collect();
    found.sort_unstable();
    let mut expected = keys;
    expected.sort_unstable();
    assert_eq!(found, expected);
    assert!(store.lookup(&[], at(1)).await.unwrap().is_empty());
}
