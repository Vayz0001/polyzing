//! U06b: migrations apply once, a modified applied file fails startup, a zero-byte file is skipped
//! and never recorded, and is applied once it has content.

use std::sync::Arc;

use polyzing_core::clock::UtcMillis;
use polyzing_store::error::StoreError;
use polyzing_store_sqlite::migrate::{self, MIGRATIONS, MigrateError, Migration};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use rusqlite::Connection;

use crate::u06a_writer::database;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

const fn migration(version: u32, name: &'static str, sql: &'static str) -> Migration {
    Migration { version, name, sql }
}

const A: Migration = migration(1, "0001_a", "CREATE TABLE a (x INTEGER) STRICT;");
const B: Migration = migration(2, "0002_b", "CREATE TABLE b (x INTEGER) STRICT;");
const B_STUB: Migration = migration(2, "0002_b", "");
const C: Migration = migration(3, "0003_c", "CREATE TABLE c (x INTEGER) STRICT;");

/// The recorded versions with their names and applied times.
fn recorded(conn: &Connection) -> rusqlite::Result<Vec<(u32, String, i64)>> {
    let mut rows =
        conn.prepare("SELECT version, name, applied_at FROM schema_migrations ORDER BY version")?;
    rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect()
}

fn has_table(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )
}

#[test]
fn migrations_apply_once_and_are_recorded_with_their_time() {
    let mut conn = Connection::open_in_memory().unwrap();
    assert_eq!(
        migrate::migrate(&mut conn, &[A, B], NOW).unwrap(),
        vec![1, 2]
    );
    let later = UtcMillis::from_millis(NOW.as_millis() + 1);
    assert_eq!(
        migrate::migrate(&mut conn, &[A, B], later).unwrap(),
        Vec::<u32>::new()
    );
    let at = NOW.as_millis();
    assert_eq!(
        recorded(&conn).unwrap(),
        vec![(1, "0001_a".to_owned(), at), (2, "0002_b".to_owned(), at)]
    );
}

#[test]
fn an_empty_list_on_an_empty_database_applies_nothing() {
    let mut conn = Connection::open_in_memory().unwrap();
    assert_eq!(
        migrate::migrate(&mut conn, &[], NOW).unwrap(),
        Vec::<u32>::new()
    );
    assert!(recorded(&conn).unwrap().is_empty());
}

#[test]
fn a_zero_byte_migration_is_skipped_until_it_has_content() {
    let mut conn = Connection::open_in_memory().unwrap();
    assert_eq!(
        migrate::migrate(&mut conn, &[A, B_STUB, C], NOW).unwrap(),
        vec![1, 3]
    );
    assert_eq!(
        recorded(&conn)
            .unwrap()
            .iter()
            .map(|r| r.0)
            .collect::<Vec<_>>(),
        vec![1, 3]
    );
    let pending = migrate::pending(&conn, &[A, B_STUB, C]).unwrap();
    assert!(pending.is_empty(), "{pending:?}");

    let pending = migrate::pending(&conn, &[A, B, C]).unwrap();
    assert_eq!(pending, vec![&B]);
    assert_eq!(
        migrate::migrate(&mut conn, &[A, B, C], NOW).unwrap(),
        vec![2]
    );
    assert!(has_table(&conn, "b").unwrap());
    assert_eq!(
        recorded(&conn)
            .unwrap()
            .iter()
            .map(|r| r.0)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[test]
fn a_modified_applied_migration_is_refused_before_anything_runs() {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate::migrate(&mut conn, &[A], NOW).unwrap();
    let changed = migration(1, "0001_a", "CREATE TABLE a (x INTEGER, y INTEGER) STRICT;");
    let error = migrate::migrate(&mut conn, &[changed, B], NOW).unwrap_err();
    assert!(
        matches!(error, MigrateError::Modified { name: "0001_a" }),
        "{error:?}"
    );
    assert!(!has_table(&conn, "b").unwrap());
    assert!(matches!(
        migrate::pending(&conn, &[changed, B]),
        Err(MigrateError::Modified { .. })
    ));
}

#[test]
fn an_applied_migration_emptied_again_counts_as_modified() {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate::migrate(&mut conn, &[A, B], NOW).unwrap();
    let error = migrate::migrate(&mut conn, &[A, B_STUB], NOW).unwrap_err();
    assert!(
        matches!(error, MigrateError::Modified { name: "0002_b" }),
        "{error:?}"
    );
}

#[test]
fn a_database_from_a_newer_build_is_refused() {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate::migrate(&mut conn, &[A, B], NOW).unwrap();
    let error = migrate::migrate(&mut conn, &[A], NOW).unwrap_err();
    assert!(
        matches!(error, MigrateError::Unknown { version: 2 }),
        "{error:?}"
    );
}

#[test]
fn a_failing_migration_rolls_back_whole_and_is_not_recorded() {
    let mut conn = Connection::open_in_memory().unwrap();
    let broken = migration(
        2,
        "0002_broken",
        "CREATE TABLE half (x INTEGER) STRICT; INSERT INTO missing VALUES (1);",
    );
    let error = migrate::migrate(&mut conn, &[A, broken, C], NOW).unwrap_err();
    assert!(
        matches!(
            error,
            MigrateError::Failed {
                name: "0002_broken",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(has_table(&conn, "a").unwrap());
    assert!(!has_table(&conn, "half").unwrap());
    assert!(!has_table(&conn, "c").unwrap());
    assert_eq!(
        recorded(&conn)
            .unwrap()
            .iter()
            .map(|r| r.0)
            .collect::<Vec<_>>(),
        vec![1]
    );
}

#[test]
fn the_embedded_migrations_record_only_files_with_content() {
    let mut conn = Connection::open_in_memory().unwrap();
    let applied = migrate::migrate(&mut conn, MIGRATIONS, NOW).unwrap();
    let written: Vec<u32> = MIGRATIONS
        .iter()
        .filter(|m| !m.is_stub())
        .map(|m| m.version)
        .collect();
    assert!(written.contains(&1));
    assert_eq!(applied, written);
    assert_eq!(
        recorded(&conn)
            .unwrap()
            .iter()
            .map(|r| r.0)
            .collect::<Vec<_>>(),
        written
    );
    assert!(has_table(&conn, "tenants").unwrap());
    assert!(has_table(&conn, "instance").unwrap());
}

#[tokio::test]
async fn a_store_migrates_on_open_and_not_again_on_reopen() {
    let (_dir, path) = database().unwrap();
    let clock = Arc::new(ManualClock::new(NOW));
    let store = SqliteStore::open(&path, clock.clone()).await.unwrap();
    store.close().await.unwrap();
    let first = recorded(&Connection::open(&path).unwrap()).unwrap();
    assert!(!first.is_empty());
    clock.advance(std::time::Duration::from_secs(60));
    let store = SqliteStore::open(&path, clock).await.unwrap();
    store.close().await.unwrap();
    assert_eq!(recorded(&Connection::open(&path).unwrap()).unwrap(), first);
}

#[tokio::test]
async fn a_store_whose_applied_migration_changed_fails_to_open() {
    let (_dir, path) = database().unwrap();
    let clock = Arc::new(ManualClock::new(NOW));
    let store = SqliteStore::open(&path, clock.clone()).await.unwrap();
    store.close().await.unwrap();
    // The recorded hash no longer matches the embedded file, as if the file had been edited.
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE schema_migrations SET sha256 = zeroblob(32) WHERE version = 1",
            [],
        )
        .unwrap();
    let error = SqliteStore::open(&path, clock).await.unwrap_err();
    let source = match error {
        StoreError::Backend(source) => source.downcast::<MigrateError>().ok(),
        _ => None,
    };
    assert!(
        matches!(
            source.as_deref(),
            Some(MigrateError::Modified {
                name: "0001_instance_tenants"
            })
        ),
        "{source:?}"
    );
}
