//! U61: a clean stop runs `PRAGMA wal_checkpoint(TRUNCATE)` on the writer after its last commit,
//! so the WAL does not stay behind at its full size; a busy or cut-short checkpoint never fails
//! the stop or loses a committed row.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, Sleep, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_store_sqlite::store::{CHECKPOINT_CUT_MARGIN, SqliteStore};
use polyzing_store_sqlite::writer::{WriteLane, Writer, WriterHandle, WriterOptions};
use polyzing_testkit::clock::ManualClock;
use rusqlite::{Connection, ErrorCode};
use tokio::sync::oneshot;

use crate::u06a_writer::{JobResult, database, queue};

/// Rows per filling job and their size: about 4 MiB a job, well past one WAL page.
const ROWS_PER_JOB: u32 = 1_000;
const ROW_BYTES: u32 = 4_096;
const JOBS: u32 = 4;

/// A bound on a stop that must not hang.
const STOP_GUARD: Duration = Duration::from_secs(30);

/// How often a real-time wait checks its condition.
const REAL_TIME_STEP: Duration = Duration::from_millis(10);

/// Waits in real time until `done` holds or `limit` has passed. Paced by a receive nothing ever
/// answers, as `std::thread::sleep` is banned; blocks the calling thread.
fn wait_real_time(limit: Duration, mut done: impl FnMut() -> bool) {
    let (_never, nothing) = mpsc::channel::<()>();
    let mut waited = Duration::ZERO;
    while waited < limit && !done() {
        let _timed_out = nothing.recv_timeout(REAL_TIME_STEP);
        waited += REAL_TIME_STEP;
    }
}

/// A clock whose reads and waits are moved apart: `now` follows `reads`, every wait follows
/// `waits`, so a test can move time past a cutoff without waking the wait for it.
#[derive(Clone, Debug)]
struct SplitClock {
    reads: ManualClock,
    waits: ManualClock,
}

impl Default for SplitClock {
    fn default() -> Self {
        Self {
            reads: ManualClock::new(UtcMillis::UNIX_EPOCH),
            waits: ManualClock::new(UtcMillis::UNIX_EPOCH),
        }
    }
}

impl Clock for SplitClock {
    fn now(&self) -> UtcMillis {
        self.reads.now()
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        self.waits.sleep_until(deadline)
    }

    fn interval(&self, period: Duration) -> Interval {
        self.waits.interval(period)
    }
}

async fn create_log(writer: &WriterHandle) -> JobResult<()> {
    writer
        .run(WriteLane::Control, |tx, _| -> JobResult<()> {
            tx.execute_batch(
                "CREATE TABLE log (n INTEGER PRIMARY KEY, body BLOB NOT NULL) STRICT",
            )?;
            Ok(())
        })
        .await
}

/// Commits [`JOBS`] jobs of [`ROWS_PER_JOB`] rows of [`ROW_BYTES`] random bytes.
async fn fill(writer: &WriterHandle) -> JobResult<()> {
    for _ in 0..JOBS {
        writer
            .run(WriteLane::Facts, |tx, _| -> JobResult<()> {
                tx.execute(
                    "WITH RECURSIVE i(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM i WHERE k < ?1)
                     INSERT INTO log (body) SELECT randomblob(?2) FROM i",
                    (ROWS_PER_JOB, ROW_BYTES),
                )?;
                Ok(())
            })
            .await?;
    }
    Ok(())
}

fn wal(path: &Path) -> PathBuf {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    PathBuf::from(wal)
}

/// The WAL's size in bytes; a missing WAL is empty.
fn wal_bytes(path: &Path) -> u64 {
    fs::metadata(wal(path)).map_or(0, |meta| meta.len())
}

fn rows(path: &Path) -> rusqlite::Result<i64> {
    let conn = Connection::open(path)?;
    conn.query_row("SELECT count(*) FROM log", [], |row| row.get(0))
}

const EVERY_ROW: i64 = (ROWS_PER_JOB * JOBS) as i64;

#[tokio::test(flavor = "multi_thread")]
async fn a_clean_stop_truncates_the_wal_while_readers_stay_open() {
    let (_dir, path) = database().unwrap();
    let clock = Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH));
    let store = SqliteStore::open(&path, clock).await.unwrap();
    create_log(store.writer()).await.unwrap();
    fill(store.writer()).await.unwrap();
    let before = wal_bytes(&path);
    assert!(
        before > u64::from(ROWS_PER_JOB * ROW_BYTES),
        "the WAL holds {before} bytes"
    );

    // The store's read connections stay open after close, as in the app, so closing the write
    // connection is not the last close that would checkpoint on its own.
    tokio::time::timeout(STOP_GUARD, store.close())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        wal_bytes(&path),
        0,
        "the WAL was {before} bytes before the stop"
    );
    assert_eq!(rows(&path).unwrap(), EVERY_ROW);
    drop(store);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_checkpoint_a_reader_blocks_does_not_fail_the_stop_or_lose_a_row() {
    let (_dir, path) = database().unwrap();
    let options = WriterOptions {
        busy_timeout: Duration::from_millis(1),
        stop_checkpoint_busy_timeout: Duration::from_millis(1),
        ..WriterOptions::default()
    };
    let writer = Writer::spawn_with(&path, Seq::ZERO, options).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    fill(&handle).await.unwrap();

    // A read transaction that started after the writes keeps the WAL in use: the checkpoint can
    // copy every frame but not restart or truncate the WAL, and reports busy.
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let seen: i64 = reader
        .query_row("SELECT count(*) FROM log", [], |row| row.get(0))
        .unwrap();
    assert_eq!(seen, EVERY_ROW);

    let stopped = tokio::time::timeout(STOP_GUARD, writer.shutdown()).await;
    assert!(matches!(stopped, Ok(Ok(()))), "{stopped:?}");
    assert!(
        wal_bytes(&path) > 0,
        "a busy checkpoint cannot truncate the WAL"
    );
    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(rows(&path).unwrap(), EVERY_ROW);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_checkpoint_cut_before_the_stop_leaves_the_wal_and_every_row_for_the_next_start() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    fill(&handle).await.unwrap();
    // Idle after one read, like the store's read pool: it keeps the write connection's close from
    // being the last, which would checkpoint on its own.
    let idle = Connection::open(&path).unwrap();
    let seen: i64 = idle
        .query_row("SELECT count(*) FROM log", [], |row| row.get(0))
        .unwrap();
    assert_eq!(seen, EVERY_ROW);
    let before = wal_bytes(&path);

    writer.checkpoint_cut().cut();
    let stopped = tokio::time::timeout(STOP_GUARD, writer.shutdown()).await;
    assert!(matches!(stopped, Ok(Ok(()))), "{stopped:?}");
    assert_eq!(wal_bytes(&path), before);

    // What a next start finds after the stop: the database file and its outstanding WAL, copied
    // while the idle reader still keeps the WAL from being checkpointed on close.
    let (_copy_dir, copy) = database().unwrap();
    fs::copy(&path, &copy).unwrap();
    fs::copy(wal(&path), wal(&copy)).unwrap();
    // The database file alone, to show the rows are only in the WAL.
    let (_bare_dir, bare) = database().unwrap();
    fs::copy(&path, &bare).unwrap();
    drop(idle);

    assert!(
        !rows(&bare).is_ok_and(|rows| rows == EVERY_ROW),
        "the rows were already in the database file"
    );
    assert_eq!(rows(&copy).unwrap(), EVERY_ROW);
    assert_eq!(rows(&path).unwrap(), EVERY_ROW);
}

#[tokio::test(flavor = "multi_thread")]
async fn close_by_cuts_the_checkpoint_near_the_deadline_but_commits_every_queued_job() {
    let (_dir, path) = database().unwrap();
    let manual = ManualClock::new(UtcMillis::UNIX_EPOCH);
    let store = SqliteStore::open(&path, Arc::new(manual.clone()))
        .await
        .unwrap();
    create_log(store.writer()).await.unwrap();
    fill(store.writer()).await.unwrap();

    // A job holds the writer, so the cut lands while the queue is still being committed.
    let (release, held) = mpsc::channel::<()>();
    let (started_tx, started) = oneshot::channel();
    let writer = store.writer().clone();
    let last = tokio::spawn(async move {
        writer
            .run(WriteLane::Control, move |tx, _| -> JobResult<()> {
                let _told = started_tx.send(());
                let _released = held.recv();
                tx.execute("INSERT INTO log (body) VALUES (x'00')", [])?;
                Ok(())
            })
            .await
    });
    tokio::time::timeout(STOP_GUARD, started)
        .await
        .unwrap()
        .unwrap();
    let before = wal_bytes(&path);

    let cut_in = Duration::from_secs(1);
    let deadline = UtcMillis::UNIX_EPOCH.saturating_add(CHECKPOINT_CUT_MARGIN + cut_in);
    let closing = store.clone();
    let closed = tokio::spawn(async move { closing.close_by(deadline).await });
    tokio::time::timeout(STOP_GUARD, manual.wait_for_sleepers(1))
        .await
        .unwrap();
    manual.advance(cut_in);
    // The cut re-arms its wait once it has cut.
    tokio::time::timeout(STOP_GUARD, manual.wait_for_sleepers(1))
        .await
        .unwrap();
    release.send(()).unwrap();

    tokio::time::timeout(STOP_GUARD, last)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(STOP_GUARD, closed)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        wal_bytes(&path) >= before,
        "the checkpoint ran after the cut"
    );
    assert_eq!(rows(&path).unwrap(), EVERY_ROW + 1);
    drop(store);
}

#[tokio::test(flavor = "multi_thread")]
async fn close_by_a_distant_deadline_truncates_the_wal() {
    let (_dir, path) = database().unwrap();
    let clock = Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH));
    let store = SqliteStore::open(&path, clock).await.unwrap();
    create_log(store.writer()).await.unwrap();
    fill(store.writer()).await.unwrap();

    let deadline = UtcMillis::UNIX_EPOCH.saturating_add(Duration::from_secs(10));
    tokio::time::timeout(STOP_GUARD, store.close_by(deadline))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wal_bytes(&path), 0);
    assert_eq!(rows(&path).unwrap(), EVERY_ROW);
    drop(store);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_high_water_mark_closes_before_the_checkpoint_on_stop_ends() {
    let (_dir, path) = database().unwrap();
    // Long enough that only the reader's commit below can end the checkpoint's wait.
    let options = WriterOptions {
        stop_checkpoint_busy_timeout: Duration::from_secs(3_600),
        ..WriterOptions::default()
    };
    let writer = Writer::spawn_with(&path, Seq::ZERO, options).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    fill(&handle).await.unwrap();
    let mut commits = handle.high_water();
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let seen: i64 = reader
        .query_row("SELECT count(*) FROM log", [], |row| row.get(0))
        .unwrap();
    assert_eq!(seen, EVERY_ROW);

    // A job holds the writer, so the numbered job and the shutdown are both queued behind it:
    // the numbered job is the last commit, whose seq must reach the receiver before the mark
    // closes.
    let (release, held) = mpsc::channel::<()>();
    let (started_tx, started) = oneshot::channel();
    let holding = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .run(WriteLane::Control, move |_, _| -> JobResult<()> {
                    let _told = started_tx.send(());
                    let _released = held.recv();
                    Ok(())
                })
                .await
        }
    });
    tokio::time::timeout(STOP_GUARD, started)
        .await
        .unwrap()
        .unwrap();
    let numbered = queue(handle.run(WriteLane::Facts, |_, seqs| -> JobResult<Seq> {
        Ok(seqs.next_seq()?)
    }));
    let stopping = tokio::spawn(writer.shutdown());
    release.send(()).unwrap();
    // The web waits for this close before its own close grace starts, so it must not wait for
    // the checkpoint too.
    // The numbered job's group is the only one that moves the mark: one change, then the close.
    tokio::time::timeout(STOP_GUARD, commits.changed())
        .await
        .unwrap()
        .unwrap();
    let last = *commits.borrow_and_update();
    let closed = tokio::time::timeout(STOP_GUARD, commits.changed())
        .await
        .unwrap();
    assert!(closed.is_err(), "the mark changed again instead of closing");
    assert!(
        !stopping.is_finished(),
        "the checkpoint still waits for the reader"
    );
    let numbered = tokio::time::timeout(STOP_GUARD, numbered)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(last, numbered);
    tokio::time::timeout(STOP_GUARD, holding)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    reader.execute_batch("COMMIT").unwrap();
    let stopped = tokio::time::timeout(STOP_GUARD, stopping).await.unwrap();
    assert!(matches!(stopped, Ok(Ok(()))), "{stopped:?}");
    assert_eq!(wal_bytes(&path), 0);
    assert_eq!(rows(&path).unwrap(), EVERY_ROW);
}

#[tokio::test(flavor = "multi_thread")]
async fn close_by_a_deadline_already_past_never_starts_the_checkpoint() {
    for _ in 0..20 {
        let (_dir, path) = database().unwrap();
        let clock = Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH));
        let store = SqliteStore::open(&path, clock).await.unwrap();
        create_log(store.writer()).await.unwrap();
        fill(store.writer()).await.unwrap();
        let before = wal_bytes(&path);

        tokio::time::timeout(STOP_GUARD, store.close_by(UtcMillis::UNIX_EPOCH))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wal_bytes(&path), before);
        assert_eq!(rows(&path).unwrap(), EVERY_ROW);
        drop(store);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_drain_that_crosses_the_cutoff_never_starts_the_checkpoint() {
    let (_dir, path) = database().unwrap();
    let clock = SplitClock::default();
    let store = SqliteStore::open(&path, Arc::new(clock.clone()))
        .await
        .unwrap();
    create_log(store.writer()).await.unwrap();
    fill(store.writer()).await.unwrap();

    let (release, held) = mpsc::channel::<()>();
    let (started_tx, started) = oneshot::channel();
    let writer = store.writer().clone();
    let last = tokio::spawn(async move {
        writer
            .run(WriteLane::Control, move |tx, _| -> JobResult<()> {
                let _told = started_tx.send(());
                let _released = held.recv();
                tx.execute("INSERT INTO log (body) VALUES (x'00')", [])?;
                Ok(())
            })
            .await
    });
    tokio::time::timeout(STOP_GUARD, started)
        .await
        .unwrap()
        .unwrap();
    let before = wal_bytes(&path);

    let cut_in = Duration::from_secs(1);
    let deadline = UtcMillis::UNIX_EPOCH.saturating_add(CHECKPOINT_CUT_MARGIN + cut_in);
    let closing = store.clone();
    let closed = tokio::spawn(async move { closing.close_by(deadline).await });
    // close_by has set the cutoff and waits for it.
    tokio::time::timeout(STOP_GUARD, clock.waits.wait_for_sleepers(1))
        .await
        .unwrap();
    // The cutoff passes for every reader of the clock, while close_by's wait for it never ends:
    // only the cutoff the writer checks itself can stop the checkpoint from starting.
    clock.reads.advance(cut_in);
    release.send(()).unwrap();

    tokio::time::timeout(STOP_GUARD, last)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(STOP_GUARD, closed)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        wal_bytes(&path) >= before,
        "the checkpoint ran after the cutoff"
    );
    assert_eq!(rows(&path).unwrap(), EVERY_ROW + 1);
    drop(store);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_longest_stop_checkpoint_busy_timeout_does_not_fail_the_stop() {
    for cut in [true, false] {
        let (_dir, path) = database().unwrap();
        // Past SQLite's largest busy_timeout (i32::MAX ms): saturated, never a panic.
        let options = WriterOptions {
            stop_checkpoint_busy_timeout: Duration::MAX,
            ..WriterOptions::default()
        };
        let writer = Writer::spawn_with(&path, Seq::ZERO, options).unwrap();
        let handle = writer.handle();
        create_log(&handle).await.unwrap();
        fill(&handle).await.unwrap();
        if cut {
            writer.checkpoint_cut().cut();
        }
        let stopped = tokio::time::timeout(STOP_GUARD, writer.shutdown()).await;
        assert!(matches!(stopped, Ok(Ok(()))), "cut {cut}: {stopped:?}");
        assert_eq!(rows(&path).unwrap(), EVERY_ROW);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_while_a_job_is_mid_statement_leaves_the_job_and_its_row_committed() {
    let (_dir, path) = database().unwrap();
    let writer = Writer::spawn(&path, Seq::ZERO).unwrap();
    let handle = writer.handle();
    create_log(&handle).await.unwrap();
    fill(&handle).await.unwrap();

    let (release, held) = mpsc::channel::<()>();
    let (started_tx, started) = oneshot::channel();
    let job = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .run(WriteLane::Control, move |tx, _| -> JobResult<i64> {
                    let mut statement = tx.prepare("SELECT n FROM log ORDER BY n")?;
                    let mut read = statement.query([])?;
                    let mut seen = 0_i64;
                    if read.next()?.is_some() {
                        seen += 1;
                    }
                    // The statement is mid-step while the test cuts: an interrupt sent now would
                    // stay set and fail its next step.
                    let _told = started_tx.send(());
                    let _released = held.recv();
                    while read.next()?.is_some() {
                        seen += 1;
                    }
                    drop(read);
                    drop(statement);
                    tx.execute("INSERT INTO log (body) VALUES (x'01')", [])?;
                    Ok(seen)
                })
                .await
        }
    });
    tokio::time::timeout(STOP_GUARD, started)
        .await
        .unwrap()
        .unwrap();
    writer.checkpoint_cut().cut();
    release.send(()).unwrap();

    let seen = tokio::time::timeout(STOP_GUARD, job)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(seen, EVERY_ROW);
    let stopped = tokio::time::timeout(STOP_GUARD, writer.shutdown()).await;
    assert!(matches!(stopped, Ok(Ok(()))), "{stopped:?}");
    assert_eq!(rows(&path).unwrap(), EVERY_ROW + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn close_by_interrupts_a_checkpoint_already_running_at_the_cutoff() {
    let (_dir, path) = database().unwrap();
    let manual = ManualClock::new(UtcMillis::UNIX_EPOCH);
    // Long enough that only the reader's commit below ends the checkpoint's wait.
    let options = WriterOptions {
        stop_checkpoint_busy_timeout: Duration::from_secs(3_600),
        ..WriterOptions::default()
    };
    let store = SqliteStore::open_with(&path, Arc::new(manual.clone()), options)
        .await
        .unwrap();
    create_log(store.writer()).await.unwrap();
    fill(store.writer()).await.unwrap();
    // A reader whose snapshot ends before the next writes: the checkpoint waits for it before it
    // may copy anything past that snapshot, and copies the frames before it once it may go on.
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let seen: i64 = reader
        .query_row("SELECT count(*) FROM log", [], |row| row.get(0))
        .unwrap();
    assert_eq!(seen, EVERY_ROW);
    fill(store.writer()).await.unwrap();
    let database_bytes = fs::metadata(&path).unwrap().len();

    let cut_in = Duration::from_secs(1);
    let deadline = UtcMillis::UNIX_EPOCH.saturating_add(CHECKPOINT_CUT_MARGIN + cut_in);
    let closing = store.clone();
    let closed = tokio::spawn(async move { closing.close_by(deadline).await });
    // A TRUNCATE checkpoint holds the WAL write lock from its start, so a write that cannot
    // begin shows the checkpoint statement is running; the reader keeps it there.
    let probe = Connection::open(&path).unwrap();
    probe.busy_timeout(Duration::ZERO).unwrap();
    let mut running = false;
    wait_real_time(STOP_GUARD, || {
        match probe.execute_batch("BEGIN IMMEDIATE") {
            Ok(()) => probe.execute_batch("ROLLBACK").unwrap(),
            Err(error) => {
                assert_eq!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
                running = true;
            }
        }
        running
    });
    assert!(running, "the checkpoint never started");

    tokio::time::timeout(STOP_GUARD, manual.wait_for_sleepers(1))
        .await
        .unwrap();
    manual.advance(cut_in);
    // close_by waits again only once it has cut.
    tokio::time::timeout(STOP_GUARD, manual.wait_for_sleepers(1))
        .await
        .unwrap();
    reader.execute_batch("COMMIT").unwrap();

    tokio::time::timeout(STOP_GUARD, closed)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().len(),
        database_bytes,
        "the checkpoint copied pages after the cut"
    );
    drop(probe);
    assert_eq!(rows(&path).unwrap(), 2 * EVERY_ROW);
    drop(store);
}
