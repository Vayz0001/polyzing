//! U39: the 1 GB backup with a bounded commit gap. #[ignore] heavy test.
//!
//! U06b's `a_backup_of_a_large_database_runs_while_the_writer_keeps_committing` runs in ./check on
//! 32-64 MB with no wall-clock bound; this is its 1 GB variant. A writer loop commits one small row
//! per job throughout the backup, and the writer's longest time without a commit, on the host
//! clock, must stay under [`COMMIT_GAP`]: `VACUUM INTO` runs in a read transaction on the
//! maintenance connection, so it never holds the writer up for long. The bound covers the whole
//! backup: the first gap is counted from the last commit before it started, and a stall still
//! open when it returns counts up to that moment.
//!
//! The helpers that make and fill the `log` table repeat U06b's private ones, whose file this
//! unit does not own. Run with `cargo test --release -p polyzing-store-sqlite --test it
//! u39_bench_backup -- --ignored --nocapture`; it needs about 3 GB free in the temp dir.

#![cfg(test)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, SystemClock};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::{WriteLane, WriterHandle};
use polyzing_testkit::tempdir::TempDir;
use rusqlite::{Connection, OpenFlags};

use crate::u06a_writer::{JobError, JobResult};

/// The database the backup copies: at least 1 GiB.
const TARGET_BYTES: u64 = 1 << 30;
/// Rows of [`ROW_BYTES`] per filling job: about 40 MiB, so no single WAL grows past that.
const ROWS_PER_JOB: u32 = 10_000;
const ROW_BYTES: u32 = 4_096;
/// The longest the writer loop may go without a commit while the backup runs. The architecture
/// sets no number; this bound is U39's, recorded in docs/perf.md for the owner.
const COMMIT_GAP: Duration = Duration::from_secs(2);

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

/// Commits `rows` rows of `bytes` random bytes each in one job.
async fn fill(writer: &WriterHandle, rows: u32, bytes: u32) -> JobResult<()> {
    writer
        .run(WriteLane::Facts, move |tx, _| -> JobResult<()> {
            tx.execute(
                "WITH RECURSIVE i(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM i WHERE k < ?1)
                 INSERT INTO log (body) SELECT randomblob(?2) FROM i",
                (rows, bytes),
            )?;
            Ok(())
        })
        .await
}

/// One whole-number answer of `sql` on a read-only connection to `path`.
fn scalar(path: &Path, sql: &str) -> u64 {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let value: i64 = conn.query_row(sql, [], |r| r.get(0)).unwrap();
    u64::try_from(value).unwrap()
}

fn database_bytes(path: &Path) -> u64 {
    scalar(path, "PRAGMA page_count") * scalar(path, "PRAGMA page_size")
}

fn rows_in(path: &Path) -> u64 {
    scalar(path, "SELECT count(*) FROM log")
}

/// The writer loop's commit times, in milliseconds since the test's origin: the last commit and
/// the longest gap between two. One lock holds both, so the loop's update and the final reading
/// each see them from the same moment: a stall that just ended is either still open at the
/// reading or already in `longest`, never in neither.
#[derive(Clone, Copy, Debug)]
struct Gaps {
    last: u64,
    longest: u64,
}

fn integrity(path: &Path) -> String {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "heavy: writes about 3 GB; run in release with --ignored --nocapture"]
async fn a_1_gb_backup_keeps_the_commit_gap_bounded() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("polyzing.db");
    let store = SqliteStore::open(&path, Arc::new(SystemClock))
        .await
        .unwrap();
    create_log(store.writer()).await.unwrap();
    let filling = SystemClock.now();
    while database_bytes(&path) < TARGET_BYTES {
        fill(store.writer(), ROWS_PER_JOB, ROW_BYTES).await.unwrap();
        store.maintenance().checkpoint().await.unwrap();
    }
    let size = database_bytes(&path);
    let bulk = rows_in(&path);
    println!(
        "backup_1gb: filled {size} bytes ({bulk} rows) in {:?}",
        SystemClock.now().saturating_duration_since(filling)
    );

    // Commit times are milliseconds since `origin`.
    let origin = SystemClock.now();
    let since_origin = move || {
        u64::try_from(
            SystemClock
                .now()
                .saturating_duration_since(origin)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    };
    let committed = Arc::new(AtomicU64::new(0));
    let gaps = Arc::new(Mutex::new(Gaps {
        last: since_origin(),
        longest: 0,
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let writer = store.writer().clone();
    let looping = {
        let (committed, gaps, stop) =
            (Arc::clone(&committed), Arc::clone(&gaps), Arc::clone(&stop));
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                fill(&writer, 1, 100).await?;
                {
                    let mut gaps = gaps.lock().unwrap_or_else(PoisonError::into_inner);
                    let now = since_origin();
                    gaps.longest = gaps.longest.max(now.saturating_sub(gaps.last));
                    gaps.last = now;
                }
                committed.fetch_add(1, Ordering::Relaxed);
            }
            Ok::<(), JobError>(())
        })
    };
    while committed.load(Ordering::Relaxed) < 5 {
        tokio::task::yield_now().await;
    }
    // Only the gaps while the backup runs count; the first is measured from the last commit
    // before it, so it may start a little early.
    gaps.lock().unwrap_or_else(PoisonError::into_inner).longest = 0;

    let target = dir.path().join("backup.db");
    let before = committed.load(Ordering::Relaxed);
    let begun = SystemClock.now();
    let backup = store.maintenance().backup(&target).await.unwrap();
    let took = SystemClock.now().saturating_duration_since(begun);
    let during = committed.load(Ordering::Relaxed) - before;
    // A stall still open when the backup returns counts up to now.
    let (longest, trailing) = {
        let gaps = gaps.lock().unwrap_or_else(PoisonError::into_inner);
        (gaps.longest, since_origin().saturating_sub(gaps.last))
    };
    let gap = Duration::from_millis(longest.max(trailing));
    stop.store(true, Ordering::Relaxed);
    looping.await.unwrap().unwrap();

    println!(
        "backup_1gb: {} bytes copied in {took:?}; {during} commits meanwhile, longest gap {gap:?} including {trailing} ms open at the end (bound {COMMIT_GAP:?})",
        backup.bytes
    );
    assert!(backup.bytes >= TARGET_BYTES, "{} bytes", backup.bytes);
    assert_eq!(integrity(&target), "ok");
    assert!(rows_in(&target) >= bulk + before);
    assert!(during > 0, "no commit while the backup ran");
    assert!(gap < COMMIT_GAP, "the writer went {gap:?} without a commit");
}
