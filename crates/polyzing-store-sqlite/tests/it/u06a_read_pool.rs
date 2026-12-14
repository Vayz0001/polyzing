//! U06a: the read pool under its progress-handler limit and the engine reader beside a busy pool.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store_sqlite::pragmas::PragmaError;
use polyzing_store_sqlite::read_pool::{
    EngineReader, READ_CONNECTIONS, READ_TIME_LIMIT, ReadPool, reads_in_flight,
};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::{WriteLane, Writer, WriterOptions};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use rusqlite::{Connection, ErrorCode, Transaction};
use tokio::sync::oneshot;

use crate::u06a_writer::{JobResult, database, queue};

const START: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const LIMIT: Duration = Duration::from_secs(2);

/// Runs until interrupted: the recursion never ends and count(*) needs every row.
const ENDLESS: &str =
    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n";

/// A database the writer has created and switched to WAL, with an empty table `t`.
async fn database_with_table() -> Result<(TempDir, PathBuf, Writer), Box<dyn Error>> {
    let (dir, path) = database()?;
    let writer = Writer::spawn(&path, Seq::ZERO)?;
    writer
        .handle()
        .run(WriteLane::Control, |tx, _| -> JobResult<()> {
            tx.execute_batch("CREATE TABLE t (a INTEGER NOT NULL) STRICT")?;
            Ok(())
        })
        .await?;
    Ok((dir, path, writer))
}

fn pool(path: &Path, clock: &ManualClock, limit: Duration) -> StoreResult<ReadPool> {
    let clock: Arc<dyn Clock> = Arc::new(clock.clone());
    ReadPool::open(path, clock, limit)
}

fn count(tx: &Transaction<'_>) -> rusqlite::Result<i64> {
    tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))
}

async fn insert_row(writer: &Writer) -> JobResult<()> {
    writer
        .handle()
        .run(WriteLane::Facts, |tx, _| -> JobResult<()> {
            tx.execute("INSERT INTO t (a) VALUES (1)", [])?;
            Ok(())
        })
        .await
}

fn write(tx: &Transaction<'_>) -> rusqlite::Result<usize> {
    tx.execute("INSERT INTO t (a) VALUES (1)", [])
}

fn sqlite_code(error: &StoreError) -> Option<ErrorCode> {
    match error {
        StoreError::Backend(source) => source
            .downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code),
        _ => None,
    }
}

#[tokio::test]
async fn read_connections_see_wal_and_never_write() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, LIMIT).unwrap();
    let engine = EngineReader::open(&path).unwrap();

    let mode = pool
        .with(|tx| tx.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0)))
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    let refused = pool.with(write).await.unwrap_err();
    assert_eq!(
        sqlite_code(&refused),
        Some(ErrorCode::ReadOnly),
        "{refused:?}"
    );
    let refused = engine.with(write).await.unwrap_err();
    assert_eq!(
        sqlite_code(&refused),
        Some(ErrorCode::ReadOnly),
        "{refused:?}"
    );
    assert_eq!(engine.with(count).await.unwrap(), 0);
    writer.shutdown().await.unwrap();
}

#[test]
fn readers_refuse_a_database_not_in_wal() {
    let (_dir, path) = database().unwrap();
    // The default rollback journal: the writer never opened this database.
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE t (a INTEGER NOT NULL) STRICT")
        .unwrap();
    let not_wal = |error: StoreError| match error {
        StoreError::Backend(source) => {
            matches!(source.downcast_ref::<PragmaError>(), Some(PragmaError::NotWal(mode)) if mode == "delete")
        }
        _ => false,
    };
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    assert!(not_wal(ReadPool::open(&path, clock, LIMIT).unwrap_err()));
    assert!(not_wal(EngineReader::open(&path).unwrap_err()));
}

#[tokio::test]
async fn the_engine_reader_reads_while_every_pool_connection_is_busy() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, LIMIT).unwrap();
    let engine = EngineReader::open(&path).unwrap();

    let (entered, mut inside) = tokio::sync::mpsc::unbounded_channel();
    let mut releases = Vec::new();
    let mut busy = Vec::new();
    for _ in 0..READ_CONNECTIONS {
        let (release, released) = mpsc::channel::<()>();
        releases.push(release);
        let entered = entered.clone();
        let pool = pool.clone();
        busy.push(tokio::spawn(async move {
            pool.with(move |_| {
                entered.send(()).unwrap();
                // Returns once the test drops `release`.
                let _ = released.recv();
                Ok(())
            })
            .await
        }));
    }
    for _ in 0..READ_CONNECTIONS {
        inside.recv().await.unwrap();
    }
    let waiting = queue(pool.with(count));

    assert_eq!(engine.with(count).await.unwrap(), 0);

    drop(releases);
    for read in busy {
        read.await.unwrap().unwrap();
    }
    assert_eq!(
        waiting.await.unwrap(),
        0,
        "a freed connection serves the waiting read"
    );
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_engine_reader_sees_a_commit_made_just_before_its_query() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let engine = EngineReader::open(&path).unwrap();
    assert_eq!(engine.with(count).await.unwrap(), 0);
    insert_row(&writer).await.unwrap();
    assert_eq!(engine.with(count).await.unwrap(), 1);
    insert_row(&writer).await.unwrap();
    assert_eq!(engine.with(count).await.unwrap(), 2);
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_pool_read_past_its_time_limit_stops_with_timed_out() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, LIMIT).unwrap();

    let (entered, inside) = oneshot::channel();
    let endless = tokio::spawn({
        let pool = pool.clone();
        async move {
            pool.with(move |tx| {
                entered.send(()).unwrap();
                tx.query_row(ENDLESS, [], |row| row.get::<_, i64>(0))
            })
            .await
        }
    });
    inside.await.unwrap();
    clock.advance(LIMIT);
    let stopped = endless.await.unwrap();
    assert!(matches!(stopped, Err(StoreError::TimedOut)), "{stopped:?}");

    // The connection it ran on is free and has a fresh limit.
    assert_eq!(pool.with(count).await.unwrap(), 0);
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_pool_read_that_finishes_past_its_limit_is_timed_out() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, LIMIT).unwrap();

    // SELECT 1 is too short for the progress handler ever to run.
    let inside = clock.clone();
    let late = pool
        .with(move |tx| {
            inside.advance(LIMIT);
            tx.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
        })
        .await;
    assert!(matches!(late, Err(StoreError::TimedOut)), "{late:?}");

    let inside = clock.clone();
    let on_time = pool
        .with(move |tx| {
            inside.advance(LIMIT - Duration::from_millis(1));
            tx.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
        })
        .await;
    assert_eq!(on_time.unwrap(), 1, "a millisecond inside the limit");
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_zero_time_limit_stops_a_long_read_at_once() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, Duration::ZERO).unwrap();
    let stopped = pool
        .with(|tx| tx.query_row(ENDLESS, [], |row| row.get::<_, i64>(0)))
        .await;
    assert!(matches!(stopped, Err(StoreError::TimedOut)), "{stopped:?}");
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn read_round_trips_leave_manual_time_alone() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, LIMIT).unwrap();
    let engine = EngineReader::open(&path).unwrap();
    insert_row(&writer).await.unwrap();
    assert_eq!(pool.with(count).await.unwrap(), 1);
    assert_eq!(engine.with(count).await.unwrap(), 1);
    writer.shutdown().await.unwrap();
    assert_eq!(clock.now(), START);
    assert_eq!(clock.pending_sleepers(), 0);
}

/// A read of `SELECT 1` during which `clock` moves on `by`: too short for the progress handler
/// ever to run, so only the check after the read sees the time.
fn read_moving(
    clock: &ManualClock,
    by: Duration,
) -> impl FnOnce(&Transaction<'_>) -> rusqlite::Result<i64> + Send + 'static {
    let clock = clock.clone();
    move |tx| {
        clock.advance(by);
        tx.query_row("SELECT 1", [], |row| row.get(0))
    }
}

#[tokio::test]
async fn a_store_opened_with_a_read_limit_times_its_reads_by_that_limit() {
    let dir = TempDir::new().unwrap();
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let patient = Duration::from_secs(60);
    let store = SqliteStore::open_with_read_limit(
        &dir.path().join("patient.db"),
        Arc::clone(&shared),
        WriterOptions::default(),
        patient,
    )
    .await
    .unwrap();
    let read = store
        .reads()
        .with(read_moving(&clock, READ_TIME_LIMIT))
        .await;
    assert_eq!(read.unwrap(), 1, "past the default limit, inside its own");
    let late = store.reads().with(read_moving(&clock, patient)).await;
    assert!(matches!(late, Err(StoreError::TimedOut)), "{late:?}");
    store.close().await.unwrap();

    let store = SqliteStore::open(&dir.path().join("default.db"), shared)
        .await
        .unwrap();
    let late = store
        .reads()
        .with(read_moving(&clock, READ_TIME_LIMIT))
        .await;
    assert!(matches!(late, Err(StoreError::TimedOut)), "{late:?}");
    let on_time = store
        .reads()
        .with(read_moving(
            &clock,
            READ_TIME_LIMIT - Duration::from_millis(1),
        ))
        .await;
    assert_eq!(on_time.unwrap(), 1, "open keeps the production limit");
    store.close().await.unwrap();
}

#[tokio::test]
async fn reads_in_flight_counts_running_reads_and_reads_waiting_for_a_connection() {
    let (_dir, path, writer) = database_with_table().await.unwrap();
    let clock = ManualClock::new(START);
    let pool = pool(&path, &clock, LIMIT).unwrap();

    let (entered, mut inside) = tokio::sync::mpsc::unbounded_channel();
    let mut releases = Vec::new();
    let mut busy = Vec::new();
    for _ in 0..READ_CONNECTIONS {
        let (release, released) = mpsc::channel::<()>();
        releases.push(release);
        let entered = entered.clone();
        let pool = pool.clone();
        busy.push(tokio::spawn(async move {
            pool.with(move |_| {
                entered.send(reads_in_flight()).unwrap();
                // Returns once the test drops `release`.
                let _ = released.recv();
                Ok(())
            })
            .await
        }));
    }
    for _ in 0..READ_CONNECTIONS {
        // The read itself is in flight while it runs.
        assert!(inside.recv().await.unwrap() >= 1);
    }
    let waiting = queue(pool.with(count));
    // Other tests in this binary read too: they can only add to the count.
    let in_flight = reads_in_flight();
    assert!(
        in_flight > READ_CONNECTIONS,
        "{in_flight}: every running read and the one waiting for a connection"
    );

    drop(releases);
    for read in busy {
        read.await.unwrap().unwrap();
    }
    assert_eq!(waiting.await.unwrap(), 0);
    writer.shutdown().await.unwrap();
}
