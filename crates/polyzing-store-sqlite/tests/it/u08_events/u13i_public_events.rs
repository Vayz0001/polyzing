//! U13i: `public_events` keeps one row per content of a fact revision, keyed by id (migration
//! 0016). Two contents of one revision both insert, a content under another id or an id with
//! other content is a conflict, the same row again changes nothing or restores it once pruned,
//! the engine reads a fact's rows back in one query, retention prunes each row nothing names,
//! and the migration keeps every row with its id.

use std::num::NonZeroU32;
use std::path::Path;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{EventId, RuleId};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::AlertOrigin;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use polyzing_store::contract::Backend;
use polyzing_store::contract::alerts::{T0, at, new_alert, nth, transition};
use polyzing_store::error::StoreError;
use polyzing_store::events::{EventOrigin, EventStore, NewEvent, StoredPublicEvent};
use polyzing_store::retention::{PruneBatch, PruneCursor, PruneTarget, RetentionStore};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::migrate::{self, MIGRATIONS, Migration};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::tempdir::TempDir;
use rusqlite::Connection;
use serde_json::json;

use crate::u06b_tenancy::SqliteBackend;

/// A public fact's event row at `revision` with `notional`, under a fresh id stamped `at`.
fn public_event(fact: &FactKey, revision: u16, notional: &str, at: UtcMillis) -> NewEvent {
    let payload = json!({
        "schema": "polyzing.event/v1",
        "fact_key": fact.as_str(),
        "revision": revision,
        "type": "trade_leg",
        "payload": {"notional": notional},
    });
    NewEvent {
        id: EventId::new(at),
        origin: EventOrigin::Public,
        fact_key: fact.clone(),
        revision,
        kind: "trade_leg".to_owned(),
        occurred_at: at,
        observed_at: at,
        content_hash: ContentHash::of_json(&payload["payload"]),
        payload,
    }
}

fn leg(n: u32) -> FactKey {
    format!("leg:{n}").parse().unwrap()
}

/// The stored row of `event`, as the engine reads it back.
fn stored(event: &NewEvent) -> StoredPublicEvent {
    StoredPublicEvent {
        id: event.id,
        fact_key: event.fact_key.clone(),
        revision: event.revision,
        kind: event.kind.clone(),
        occurred_at: event.occurred_at,
        observed_at: event.observed_at,
        payload: event.payload.clone(),
        content_hash: event.content_hash,
    }
}

async fn commit(store: &SqliteStore, items: Vec<BatchItem>) -> Result<(), CommitError> {
    store
        .commit_batch(Batch {
            items,
            lane: BatchLane::Facts,
        })
        .await
        .map(|_| ())
}

async fn rows_of(store: &SqliteStore, keys: &[FactKey]) -> Vec<StoredPublicEvent> {
    let mut rows = store.public_events_for_facts(keys).await.unwrap();
    rows.sort_by_key(|row| row.id);
    rows
}

fn sorted(mut rows: Vec<StoredPublicEvent>) -> Vec<StoredPublicEvent> {
    rows.sort_by_key(|row| row.id);
    rows
}

async fn count(store: &SqliteStore, sql: &'static str) -> i64 {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.query_row(sql, [], |row| row.get(0))
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn two_contents_of_one_revision_both_insert_and_are_read_back_once() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let provisional = public_event(&leg(1), 0, "60000.000000", at(1));
    let chain = public_event(&leg(1), 0, "70000.000000", at(2));
    let reorged = public_event(&leg(1), 0, "70000.000001", at(3));
    let last = public_event(&leg(1), u16::MAX, "1.000000", at(4));
    let other = public_event(&leg(2), 0, "60000.000000", at(5));
    let all = [&provisional, &chain, &reorged, &last, &other];
    commit(
        &store,
        all.iter()
            .map(|event| BatchItem::Event((*event).clone()))
            .collect(),
    )
    .await
    .unwrap();

    let ours = sorted(vec![
        stored(&provisional),
        stored(&chain),
        stored(&reorged),
        stored(&last),
    ]);
    assert_eq!(rows_of(&store, &[leg(1), leg(1), leg(9)]).await, ours);
    assert_eq!(
        rows_of(&store, &[leg(1), leg(2)]).await,
        sorted(all.iter().map(|event| stored(event)).collect())
    );
    assert!(rows_of(&store, &[]).await.is_empty());
    assert!(rows_of(&store, &[leg(9)]).await.is_empty());
}

#[tokio::test]
async fn a_stored_content_or_id_is_a_conflict() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let first = public_event(&leg(1), 0, "60000.000000", at(1));
    commit(&store, vec![BatchItem::Event(first.clone())])
        .await
        .unwrap();

    let same_content = NewEvent {
        id: EventId::new(at(2)),
        ..first.clone()
    };
    let same_id = public_event(&leg(1), 0, "70000.000000", at(3));
    let same_id = NewEvent {
        id: first.id,
        ..same_id
    };
    for duplicate in [same_content, same_id] {
        let fresh = public_event(&leg(2), 0, "1.000000", at(4));
        let result = commit(
            &store,
            vec![BatchItem::Event(fresh), BatchItem::Event(duplicate)],
        )
        .await;
        assert!(
            matches!(result, Err(CommitError::Conflict(1))),
            "{result:?}"
        );
    }
    assert_eq!(
        rows_of(&store, &[leg(1), leg(2)]).await,
        vec![stored(&first)]
    );
}

/// The engine writes a stored row it names again: that changes nothing while the row is there,
/// and restores it, with its id and payload, once the pruner removed it.
#[tokio::test]
async fn a_stored_row_written_again_is_kept_or_restored_as_it_was() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let first = public_event(&leg(1), 0, "60000.000000", at(1));
    commit(&store, vec![BatchItem::Event(first.clone())])
        .await
        .unwrap();
    let again = rows_of(&store, &[leg(1)]).await.remove(0).into_event();
    assert_eq!(again, first);
    commit(&store, vec![BatchItem::Event(again.clone())])
        .await
        .unwrap();
    assert_eq!(rows_of(&store, &[leg(1)]).await, vec![stored(&first)]);

    let batch = PruneBatch {
        target: PruneTarget::PublicEvents,
        before: at(1_000_000),
        from: PruneCursor::START,
        limit: NonZeroU32::new(100).unwrap(),
    };
    assert_eq!(store.prune(batch).await.unwrap().removed, 1);
    assert!(rows_of(&store, &[leg(1)]).await.is_empty());
    commit(&store, vec![BatchItem::Event(again)]).await.unwrap();
    assert_eq!(rows_of(&store, &[leg(1)]).await, vec![stored(&first)]);
}

#[tokio::test]
async fn a_read_larger_than_one_statement_finds_every_row_once() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let events: Vec<NewEvent> = (0..650)
        .map(|n| public_event(&leg(n), 0, "1.000000", at(i64::from(n))))
        .collect();
    commit(
        &store,
        events.iter().cloned().map(BatchItem::Event).collect(),
    )
    .await
    .unwrap();
    let mut keys: Vec<FactKey> = (0..650).map(leg).collect();
    keys.push(leg(0));
    assert_eq!(
        rows_of(&store, &keys).await,
        sorted(events.iter().map(stored).collect())
    );
}

#[tokio::test]
async fn retention_prunes_each_content_row_no_transition_names() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let fact = leg(1);
    let provisional = public_event(&fact, 0, "60000.000000", at(1));
    let chain = public_event(&fact, 0, "70000.000000", at(2));
    let fired = transition(
        tenant,
        RuleId::new(T0),
        &fact,
        nth(1),
        TransitionKind::Fired,
        at(2),
        Severity::Info,
    );
    let mut alert = new_alert(tenant, &fact, fired, AlertOrigin::Rule, Vec::new());
    alert.event = Some(chain.id);
    commit(
        &store,
        vec![
            BatchItem::Event(provisional),
            BatchItem::Event(chain.clone()),
            BatchItem::Alert(alert),
        ],
    )
    .await
    .unwrap();

    let batch = PruneBatch {
        target: PruneTarget::PublicEvents,
        before: at(1_000_000),
        from: PruneCursor::START,
        limit: NonZeroU32::new(100).unwrap(),
    };
    assert_eq!(store.prune(batch).await.unwrap().removed, 1);
    assert_eq!(rows_of(&store, &[fact]).await, vec![stored(&chain)]);
    assert_eq!(count(&store, "SELECT count(*) FROM public_events").await, 1);
}

/// Every `public_events` row as text, in id order.
fn public_rows(conn: &Connection) -> Vec<String> {
    let mut rows = conn
        .prepare(
            "SELECT hex(id), fact_key, revision, kind, occurred_at, observed_at, payload_json,
                 hex(content_hash)
             FROM public_events ORDER BY id",
        )
        .unwrap();
    rows.query_map([], |row| {
        let values: [String; 8] = [
            row.get(0)?,
            row.get(1)?,
            row.get::<_, i64>(2)?.to_string(),
            row.get(3)?,
            row.get::<_, i64>(4)?.to_string(),
            row.get::<_, i64>(5)?.to_string(),
            row.get(6)?,
            row.get(7)?,
        ];
        Ok(values.join(" "))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

/// Inserts a public event row with id byte `id`, at `revision` with content byte `content`.
fn insert(conn: &Connection, id: u8, revision: i64, content: u8) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('leg:1', ?1, ?2, 'trade_leg', 10, 11, '{}', ?3)",
        rusqlite::params![revision, [id; 16], [content; 32]],
    )
}

/// The event payload a transition's `event_id` resolves to, as the outbox joins it.
fn named_payload(conn: &Connection) -> String {
    conn.query_row(
        "SELECT pe.payload_json FROM alert_transitions t JOIN public_events pe ON pe.id = t.event_id",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn open_at(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

/// The embedded migrations up to and including `version`, so a later migration never changes
/// what an upgrade test starts from or applies.
fn through(version: u32) -> Vec<Migration> {
    MIGRATIONS
        .iter()
        .copied()
        .filter(|migration| migration.version <= version)
        .collect()
}

#[test]
fn migration_0016_keeps_every_row_and_id_and_lets_a_revision_hold_two_contents() {
    let dir = TempDir::new().unwrap();
    let mut conn = open_at(&dir.path().join("polyzing.db"));
    let upgrade = through(16);
    assert_eq!(upgrade.len(), 16);
    assert_eq!(
        upgrade.last().map(|migration| migration.name),
        Some("0016_public_events_by_content")
    );
    migrate::migrate(&mut conn, &through(15), T0).unwrap();
    conn.execute_batch(
        "INSERT INTO tenants (id, slug, status, created_at) VALUES (zeroblob(16), 'a', 'active', 1);
         INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('leg:1', 0, x'01010101010101010101010101010101', 'trade_leg', 1, 2,
                 '{\"payload\":\"first\"}', zeroblob(32)),
             ('leg:1', 1, x'02020202020202020202020202020202', 'trade_leg', 3, 4,
                 '{\"payload\":\"second\"}', zeroblob(32)),
             ('leg:2', 65535, x'03030303030303030303030303030303', 'trade_leg', 5, 6,
                 '{\"payload\":\"last\"}', zeroblob(32));
         INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
             content_hash, finality, severity, state, origin, created_at, last_n, last_seq)
         VALUES (zeroblob(16), x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', x'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 1, 'leg:1', 1, zeroblob(32), 'final', 'warn',
             'open', 'rule', 1, 1, 1);
         INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at, rule_version,
             severity, facts_json, event_id)
         VALUES (zeroblob(16), x'cccccccccccccccccccccccccccccccc', x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 'fired', 1, 1, 1, 'warn', '{}',
             x'02020202020202020202020202020202');",
    )
    .unwrap();
    let before = public_rows(&conn);
    assert_eq!(before.len(), 3);
    assert!(
        insert(&conn, 4, 0, 9).is_err(),
        "the old schema keeps one row per revision"
    );

    assert_eq!(migrate::migrate(&mut conn, &upgrade, T0).unwrap(), [16]);
    assert_eq!(public_rows(&conn), before, "every row with its id");
    assert_eq!(named_payload(&conn), "{\"payload\":\"second\"}");
    insert(&conn, 4, 0, 9).unwrap();
    insert(&conn, 5, 0, 8).unwrap();
    assert!(insert(&conn, 6, 0, 9).is_err(), "a content is stored once");
    assert!(insert(&conn, 4, 1, 7).is_err(), "an id is stored once");
    assert!(
        insert(&conn, 7, 65_536, 7).is_err(),
        "revisions stay in range"
    );
    let index: String = conn
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'index' AND name = 'public_events_observed'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        index,
        "CREATE INDEX public_events_observed ON public_events (observed_at)"
    );
    let left: i64 = conn
        .query_row("SELECT count(*) FROM public_events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 5);
}
