//! U06a: pragmas, seq order across lanes, group commit and its fsync count, savepoint rollback,
//! control first, a full lane, SQLITE_BUSY retry, fatal classification, ManualClock unchanged by a
//! round trip.

use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::mpsc;
use std::task::{Context, Waker};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_store::error::StoreError;
use polyzing_store_sqlite::pragmas;
use polyzing_store_sqlite::writer::{
    ErrorClass, SeqAlloc, WriteLane, Writer, WriterHandle, WriterOptions, classify,
};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use rusqlite::{Connection, ErrorCode, Transaction, ffi};
use tokio::sync::oneshot;
use tokio::sync::oneshot::error::RecvError;
use tokio::task::JoinHandle;

/// What a test job fails with: the writer's own error, SQLite's, or one the job chose.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JobError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("the job refused: {0}")]
    Refused(&'static str),
}

pub(crate) type JobResult<T> = Result<T, JobError>;

/// A fresh directory and the database path inside it; the directory goes with the `TempDir`.
pub(crate) fn database() -> io::Result<(TempDir, PathBuf)> {
    let dir = TempDir::new()?;
    let path = dir.path().join("polyzing.db");
    Ok((dir, path))
}

/// Groups of at most `max_group` jobs and room for `capacity` jobs in each lane; `None` for a
/// zero.
fn options(max_group: usize, capacity: usize) -> Option<WriterOptions> {
    Some(WriterOptions {
        max_group: NonZeroUsize::new(max_group)?,
        control_capacity: NonZeroUsize::new(capacity)?,
        facts_capacity: NonZeroUsize::new(capacity)?,
        ..WriterOptions::default()
    })
}

/// Creates the table the jobs write: `n` is insertion order, so commit order; `seq` is the
/// writer's.
async fn create_log(writer: &WriterHandle) -> JobResult<()> {
    writer
        .run(WriteLane::Control, |tx, _| -> JobResult<()> {
            tx.execute_batch(
                "CREATE TABLE log (n INTEGER PRIMARY KEY, seq INTEGER NOT NULL, label TEXT NOT NULL) STRICT",
            )?;
            Ok(())
        })
        .await
}

/// A job that takes the next `seq` and logs it under `label`.
fn insert(
    label: &'static str,
) -> impl FnOnce(&Transaction<'_>, &mut SeqAlloc) -> JobResult<Seq> + Send + 'static {
    move |tx, seqs| {
        let seq = seqs.next_seq()?;
        tx.execute(
            "INSERT INTO log (seq, label) VALUES (?1, ?2)",
            (seq.get(), label),
        )?;
        Ok(seq)
    }
}

/// The committed log in commit order, read on a connection of the test's own.
fn committed(path: &Path) -> rusqlite::Result<Vec<(i64, String)>> {
    let conn = Connection::open(path)?;
    let mut rows = conn.prepare("SELECT seq, label FROM log ORDER BY n")?;
    rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

fn labels(rows: &[(i64, String)]) -> Vec<&str> {
    rows.iter().map(|(_, label)| label.as_str()).collect()
}

/// Holds the writer thread inside a job until `release` is sent to or dropped, so the jobs a test
/// queues meanwhile wait together and make up the next group.
async fn hold(
    writer: &WriterHandle,
) -> Result<(mpsc::Sender<()>, JoinHandle<JobResult<()>>), RecvError> {
    let (entered, inside) = oneshot::channel();
    let (release, released) = mpsc::channel::<()>();
    let writer = writer.clone();
    let held = tokio::spawn(async move {
        writer
            .run(WriteLane::Control, move |_, _| -> JobResult<()> {
                // Either fails only once the test has stopped waiting, which ends the hold too.
                let _ = entered.send(());
                let _ = released.recv();
                Ok(())
            })
            .await
    });
    inside.await?;
    Ok((release, held))
}

/// Polls `job` once, which puts it in its queue, and hands it back to be awaited later.
pub(crate) fn queue<'a, T>(
    job: impl Future<Output = T> + 'a,
) -> Pin<Box<dyn Future<Output = T> + 'a>> {
    let mut job: Pin<Box<dyn Future<Output = T> + 'a>> = Box::pin(job);
    let polled = job.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(
        polled.is_pending(),
        "it finished at once instead of waiting"
    );
    job
}

/// How many times the busy test checks for a retry before it gives up: far more than a passing
/// run needs.
const SPINS: u32 = 10_000_000;

#[tokio::test]
async fn the_write_connection_runs_wal_full_with_foreign_keys() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let settings = writer
        .handle()
        .run(WriteLane::Control, |tx, _| -> JobResult<_> {
            let mode: String = tx.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
            let synchronous: i64 = tx.pragma_query_value(None, "synchronous", |row| row.get(0))?;
            let foreign_keys: i64 =
                tx.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
            let busy_timeout: i64 =
                tx.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
            let journal_limit: i64 =
                tx.pragma_query_value(None, "journal_size_limit", |row| row.get(0))?;
            Ok((mode, synchronous, foreign_keys, busy_timeout, journal_limit))
        })
        .await
        .unwrap();
    // synchronous 2 is FULL.
    assert_eq!(settings, ("wal".to_owned(), 2, 1, 5_000, 64 * 1024 * 1024));
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn non_strict_tables_names_every_table_created_without_strict() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let conn = Connection::open(&path).unwrap();
    assert!(pragmas::non_strict_tables(&conn).unwrap().is_empty());

    writer
        .handle()
        .run(WriteLane::Control, |tx, _| -> JobResult<()> {
            // AUTOINCREMENT adds SQLite's own sqlite_sequence, which is never STRICT.
            tx.execute_batch(
                "CREATE TABLE strict_counter (id INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;
                 CREATE TABLE loose_b (a);
                 CREATE TABLE loose_a (a INTEGER);
                 CREATE VIEW loose_view AS SELECT a FROM loose_a;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        pragmas::non_strict_tables(&conn).unwrap(),
        ["loose_a", "loose_b"]
    );
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn seq_rises_in_commit_order_across_lanes_and_groups() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn_with(&path, Seq::new(41).unwrap(), options(3, 16).unwrap()).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    let mut high_water = handle.high_water();
    assert_eq!(*high_water.borrow(), Seq::new(41).unwrap());

    let (release, held) = hold(&handle).await.unwrap();
    // Queued out of lane order on purpose.
    let queued = ["f1", "c1", "f2", "c2", "f3", "c3", "f4"];
    let jobs: Vec<_> = queued
        .iter()
        .map(|&label| {
            let lane = if label.starts_with('c') {
                WriteLane::Control
            } else {
                WriteLane::Facts
            };
            queue(handle.run(lane, insert(label)))
        })
        .collect();
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    let mut seqs = Vec::new();
    for job in jobs {
        seqs.push(job.await.unwrap().get());
    }

    // Groups of three, control first: c1 c2 c3 | f1 f2 f3 | f4.
    assert_eq!(seqs, [45, 42, 46, 43, 47, 44, 48]);
    let rows = committed(&path).unwrap();
    assert_eq!(labels(&rows), ["c1", "c2", "c3", "f1", "f2", "f3", "f4"]);
    let in_commit_order: Vec<i64> = rows.iter().map(|&(seq, _)| seq).collect();
    assert_eq!(in_commit_order, (42..=48).collect::<Vec<_>>());
    assert!(high_water.has_changed().unwrap());
    assert_eq!(*high_water.borrow_and_update(), Seq::new(48).unwrap());
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn seq_starts_one_above_zero() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    assert!(
        !handle.high_water().has_changed().unwrap(),
        "a job that takes no seq leaves the high water alone"
    );
    assert_eq!(
        handle.run(WriteLane::Facts, insert("first")).await.unwrap(),
        Seq::new(1).unwrap()
    );
    assert_eq!(*handle.high_water().borrow(), Seq::new(1).unwrap());
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn seq_past_the_maximum_fails_the_job_not_the_writer() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::new(i64::MAX - 1).unwrap()).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    assert_eq!(
        handle.run(WriteLane::Facts, insert("last")).await.unwrap(),
        Seq::new(i64::MAX).unwrap()
    );
    let past = handle.run(WriteLane::Facts, insert("past")).await;
    assert!(
        matches!(&past, Err(JobError::Sqlite(error)) if error.sqlite_error_code() == Some(ErrorCode::DiskFull)),
        "{past:?}"
    );
    assert_eq!(*handle.high_water().borrow(), Seq::new(i64::MAX).unwrap());
    let deleted = handle
        .run(WriteLane::Facts, |tx, _| -> JobResult<usize> {
            Ok(tx.execute("DELETE FROM log", [])?)
        })
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn jobs_queued_together_share_one_commit_per_group() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn_with(&path, Seq::ZERO, options(4, 16).unwrap()).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();

    let before = handle.stats().commits;
    handle.run(WriteLane::Facts, insert("alone")).await.unwrap();
    assert_eq!(handle.stats().commits - before, 1, "one job, one commit");

    for jobs in [10_u64, 4, 3] {
        let (release, held) = hold(&handle).await.unwrap();
        let before = handle.stats().commits;
        let queued: Vec<_> = (0..jobs)
            .map(|_| queue(handle.run(WriteLane::Facts, insert("grouped"))))
            .collect();
        release.send(()).unwrap();
        held.await.unwrap().unwrap();
        for job in queued {
            job.await.unwrap();
        }
        // The held job's own group, then ceil(jobs / 4).
        assert_eq!(
            handle.stats().commits - before,
            1 + jobs.div_ceil(4),
            "{jobs} jobs"
        );
    }
    assert_eq!(committed(&path).unwrap().len(), 1 + 10 + 4 + 3);
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_failing_job_rolls_back_alone_while_its_group_commits() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();

    let (release, held) = hold(&handle).await.unwrap();
    let before = handle.stats().commits;
    let first = queue(handle.run(WriteLane::Facts, insert("first")));
    let refused = queue(handle.run(WriteLane::Facts, |tx, seqs| -> JobResult<Seq> {
        insert("refused")(tx, seqs)?;
        Err(JobError::Refused("changed its mind"))
    }));
    let second = queue(handle.run(WriteLane::Facts, insert("second")));
    let panicked = queue(handle.run(WriteLane::Facts, |tx, seqs| -> JobResult<Seq> {
        insert("panicked")(tx, seqs)?;
        // resume_unwind skips the panic hook, so the test output stays quiet.
        std::panic::resume_unwind(Box::new("a bug in the job"))
    }));
    let third = queue(handle.run(WriteLane::Facts, insert("third")));
    release.send(()).unwrap();
    held.await.unwrap().unwrap();

    assert_eq!(first.await.unwrap(), Seq::new(1).unwrap());
    let refused = refused.await;
    assert!(
        matches!(refused, Err(JobError::Refused("changed its mind"))),
        "the job's own error comes back unchanged: {refused:?}"
    );
    assert_eq!(
        second.await.unwrap(),
        Seq::new(2).unwrap(),
        "a rolled-back seq is handed out again"
    );
    let panicked = panicked.await;
    assert!(
        matches!(panicked, Err(JobError::Store(StoreError::Backend(_)))),
        "{panicked:?}"
    );
    assert_eq!(third.await.unwrap(), Seq::new(3).unwrap());
    assert_eq!(
        labels(&committed(&path).unwrap()),
        ["first", "second", "third"]
    );
    assert_eq!(
        handle.stats().commits - before,
        2,
        "the held job's group and one more"
    );
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn control_jobs_run_before_facts_jobs_queued_earlier() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();

    let (release, held) = hold(&handle).await.unwrap();
    let before = handle.stats().commits;
    let jobs = [
        queue(handle.run(WriteLane::Facts, insert("f1"))),
        queue(handle.run(WriteLane::Facts, insert("f2"))),
        queue(handle.run(WriteLane::Control, insert("c1"))),
        queue(handle.run(WriteLane::Control, insert("c2"))),
    ];
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    for job in jobs {
        job.await.unwrap();
    }
    assert_eq!(labels(&committed(&path).unwrap()), ["c1", "c2", "f1", "f2"]);
    assert_eq!(handle.stats().commits - before, 2, "all four in one group");
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_full_lane_answers_saturated_at_once() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn_with(&path, Seq::ZERO, options(64, 2).unwrap()).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();

    let (release, held) = hold(&handle).await.unwrap();
    let control = [
        queue(handle.run(WriteLane::Control, insert("c1"))),
        queue(handle.run(WriteLane::Control, insert("c2"))),
    ];
    let full = handle.run(WriteLane::Control, insert("c3")).await;
    assert!(
        matches!(full, Err(JobError::Store(StoreError::Saturated))),
        "{full:?}"
    );
    let facts = queue(handle.run(WriteLane::Facts, insert("f1")));
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    for job in control {
        job.await.unwrap();
    }
    facts.await.unwrap();

    handle
        .run(WriteLane::Control, insert("c4"))
        .await
        .expect("a drained lane has room again");
    assert_eq!(labels(&committed(&path).unwrap()), ["c1", "c2", "f1", "c4"]);
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_finishes_queued_jobs_and_then_refuses_new_ones() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();

    let (release, held) = hold(&handle).await.unwrap();
    let queued = [
        queue(handle.run(WriteLane::Facts, insert("j1"))),
        queue(handle.run(WriteLane::Control, insert("j2"))),
    ];
    let stopping = queue(writer.shutdown());
    let late = handle.run(WriteLane::Facts, insert("late")).await;
    assert!(
        matches!(late, Err(JobError::Store(StoreError::Closed))),
        "{late:?}"
    );
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    for job in queued {
        job.await.unwrap();
    }
    stopping.await.unwrap();
    assert_eq!(labels(&committed(&path).unwrap()), ["j2", "j1"]);
    let after = handle.run(WriteLane::Control, insert("after")).await;
    assert!(matches!(after, Err(JobError::Store(StoreError::Closed))));
}

#[tokio::test]
async fn the_thread_stops_once_the_writer_and_every_handle_are_gone() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    let mut high_water = handle.high_water();
    drop(handle);
    drop(writer);
    assert!(
        high_water.changed().await.is_err(),
        "the writer thread let go of the high water"
    );
}

#[tokio::test]
async fn a_failed_commit_fails_its_group_and_the_writer_goes_on() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    handle
        .run(WriteLane::Control, |tx, _| -> JobResult<()> {
            // Deferred, so the orphan below passes its savepoint and fails only at COMMIT.
            tx.execute_batch(
                "CREATE TABLE parent (id INTEGER PRIMARY KEY) STRICT;
                 CREATE TABLE child (id INTEGER PRIMARY KEY,
                     parent INTEGER NOT NULL REFERENCES parent DEFERRABLE INITIALLY DEFERRED) STRICT;",
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let (release, held) = hold(&handle).await.unwrap();
    let logged = queue(handle.run(WriteLane::Facts, insert("lost")));
    let orphan = queue(handle.run(WriteLane::Facts, |tx, _| -> JobResult<()> {
        tx.execute("INSERT INTO child (parent) VALUES (7)", [])?;
        Ok(())
    }));
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    let logged = logged.await;
    assert!(
        matches!(logged, Err(JobError::Store(StoreError::Backend(_)))),
        "{logged:?}"
    );
    let orphan = orphan.await;
    assert!(
        matches!(orphan, Err(JobError::Store(StoreError::Backend(_)))),
        "{orphan:?}"
    );
    assert_eq!(*handle.high_water().borrow(), Seq::ZERO);

    assert_eq!(
        handle.run(WriteLane::Facts, insert("kept")).await.unwrap(),
        Seq::new(1).unwrap(),
        "the failed group's seq is handed out again"
    );
    assert_eq!(labels(&committed(&path).unwrap()), ["kept"]);
    writer.shutdown().await.unwrap();
}

#[tokio::test]
async fn busy_from_a_second_connection_is_retried_not_fatal() {
    let (_dir, path) = database().unwrap();
    let options = WriterOptions {
        busy_timeout: Duration::from_millis(1),
        ..WriterOptions::default()
    };
    let writer = Writer::spawn_with(&path, Seq::ZERO, options).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();

    let other = Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut blocked = queue(handle.run(WriteLane::Facts, insert("blocked")));
    let mut spins = 0_u32;
    while handle.stats().busy_retries == 0 {
        let early = blocked
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(
            early.is_pending(),
            "the job ended under the lock: {early:?}"
        );
        spins += 1;
        assert!(spins < SPINS, "the writer never retried");
        std::thread::yield_now();
    }
    other.execute_batch("COMMIT").unwrap();

    assert_eq!(blocked.await.unwrap(), Seq::new(1).unwrap());
    assert_eq!(
        handle.run(WriteLane::Facts, insert("next")).await.unwrap(),
        Seq::new(2).unwrap()
    );
    assert_eq!(labels(&committed(&path).unwrap()), ["blocked", "next"]);
    writer.shutdown().await.unwrap();
}

fn failure(code: i32) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(ffi::Error::new(code), None)
}

#[test]
fn only_io_full_disk_and_corruption_errors_are_fatal() {
    let fatal = [
        ffi::SQLITE_IOERR,
        ffi::SQLITE_IOERR_WRITE,
        ffi::SQLITE_IOERR_FSYNC,
        ffi::SQLITE_FULL,
        ffi::SQLITE_CORRUPT,
    ];
    for code in fatal {
        assert_eq!(classify(&failure(code)), ErrorClass::Fatal, "code {code}");
    }
    for code in [ffi::SQLITE_BUSY, ffi::SQLITE_BUSY_SNAPSHOT] {
        assert_eq!(classify(&failure(code)), ErrorClass::Busy, "code {code}");
    }
    let other = [
        ffi::SQLITE_ERROR,
        ffi::SQLITE_CONSTRAINT,
        ffi::SQLITE_CONSTRAINT_FOREIGNKEY,
        ffi::SQLITE_LOCKED,
        ffi::SQLITE_READONLY,
        ffi::SQLITE_INTERRUPT,
        ffi::SQLITE_NOMEM,
        ffi::SQLITE_NOTADB,
        ffi::SQLITE_CANTOPEN,
    ];
    for code in other {
        assert_eq!(classify(&failure(code)), ErrorClass::Other, "code {code}");
    }
    assert_eq!(
        classify(&rusqlite::Error::QueryReturnedNoRows),
        ErrorClass::Other
    );
}

#[tokio::test]
async fn a_writer_round_trip_leaves_manual_time_alone() {
    let start = UtcMillis::from_millis(1_764_000_000_000);
    let clock = ManualClock::new(start);
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    handle
        .run(WriteLane::Control, insert("round trip"))
        .await
        .unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(clock.now(), start);
    assert_eq!(clock.pending_sleepers(), 0);
}
