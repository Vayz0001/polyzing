//! U06b: checkpoints, and a backup that refuses when space is short and runs while the writer keeps
//! committing.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_store::error::StoreError;
use polyzing_store_sqlite::maintenance::{
    BackupError, Checkpoint, DfFreeSpace, FreeSpace, Maintenance, backup_space_needed,
};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::{WriteLane, WriterHandle};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use rusqlite::{Connection, OpenFlags};

use crate::u06a_writer::{JobError, JobResult};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// Free space the test sets, or a failing check. It can also create a file while it checks,
/// as another process could between a backup's own checks.
#[derive(Debug)]
struct Space {
    available: AtomicU64,
    fails: AtomicBool,
    creates: Mutex<Option<PathBuf>>,
}

impl Space {
    fn new(available: u64) -> Arc<Self> {
        Arc::new(Self {
            available: AtomicU64::new(available),
            fails: AtomicBool::new(false),
            creates: Mutex::new(None),
        })
    }
}

impl FreeSpace for Space {
    fn available_bytes(&self, _dir: &Path) -> io::Result<u64> {
        if let Some(path) = self
            .creates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            std::fs::write(path, b"someone else's")?;
        }
        if self.fails.load(Ordering::Relaxed) {
            return Err(io::Error::other("injected failure"));
        }
        Ok(self.available.load(Ordering::Relaxed))
    }
}

/// Writes an executable shell script standing in for `df`.
fn fake_df(dir: &Path, body: &str) -> io::Result<PathBuf> {
    let path = dir.join("fake-df");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

/// Whether process `pid` has stopped running: gone, or a zombie waiting to be reaped.
fn stopped(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        stat.rsplit(')')
            .next()
            .is_some_and(|rest| rest.trim_start().starts_with('Z'))
    })
}

/// Records its pid, then hangs with its output open.
const HANG: &str = "echo $$ > \"$(dirname \"$0\")/pid\"; exec sleep 300";

/// Prints a valid answer and closes its output, then records its pid and hangs.
const LINGER: &str = "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'
echo 'fake 100 90 10 90% /'
exec >&- 2>&-
echo $$ > \"$(dirname \"$0\")/pid\"
exec sleep 300";

/// How long a killed fake df may take to stop. SIGKILL lands asynchronously after the call that
/// sent it returned, and on a loaded machine the dying process may wait a while to be scheduled.
const STOP_WAIT: Duration = Duration::from_secs(10);

/// How often a killed fake df is checked for having stopped.
const STOP_POLL: Duration = Duration::from_millis(10);

/// Whether the fake df whose pid is in `dir` stops within `STOP_WAIT` of real time.
fn fake_df_stops(dir: &Path) -> Result<bool, BoxError> {
    let pid: u32 = std::fs::read_to_string(dir.join("pid"))?.trim().parse()?;
    let pid = pid.to_string();
    // Paces the polls on real time: a receive nothing ever answers, as std::thread::sleep is
    // banned. Each receive waits at least STOP_POLL, so the polls span at least STOP_WAIT.
    let (_never, tick) = mpsc::channel::<()>();
    let mut waited = Duration::ZERO;
    while !stopped(&pid) {
        if waited >= STOP_WAIT {
            return Ok(false);
        }
        let _ = tick.recv_timeout(STOP_POLL);
        waited = waited.saturating_add(STOP_POLL);
    }
    Ok(true)
}
const SHORT: Duration = Duration::from_millis(300);

struct Fixture {
    dir: TempDir,
    store: SqliteStore,
    maintenance: Maintenance,
    space: Arc<Space>,
}

impl Fixture {
    /// A store with an empty `log` table, and a second maintenance thread on it whose free
    /// space the test sets.
    async fn new() -> Result<Self, BoxError> {
        let dir = TempDir::new()?;
        let path = dir.path().join("polyzing.db");
        let store = SqliteStore::open(&path, Arc::new(ManualClock::new(NOW))).await?;
        let space = Space::new(u64::MAX);
        let maintenance = Maintenance::spawn(&path, space.clone())?;
        create_log(store.writer()).await?;
        Ok(Self {
            dir,
            store,
            maintenance,
            space,
        })
    }

    fn target(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The database's size, which the free-space check is measured against.
    fn database_bytes(&self) -> Result<u64, BoxError> {
        let conn = Connection::open(self.store.path())?;
        let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        Ok(u64::try_from(pages * size)?)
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

fn rows_in(path: &Path) -> Result<u64, BoxError> {
    count(&Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

fn count(conn: &Connection) -> Result<u64, BoxError> {
    let rows: i64 = conn.query_row("SELECT count(*) FROM log", [], |r| r.get(0))?;
    Ok(u64::try_from(rows)?)
}

fn integrity(path: &Path) -> rusqlite::Result<String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))
}

/// The WAL's frames and those checkpointed, or `None` when the checkpoint found another running.
const fn frames(checkpoint: Checkpoint) -> Option<(u64, u64)> {
    match checkpoint {
        Checkpoint::Ran {
            wal_frames,
            checkpointed,
        } => Some((wal_frames, checkpointed)),
        Checkpoint::Busy => None,
    }
}

#[tokio::test]
async fn a_checkpoint_copies_every_frame_when_nobody_reads() {
    let fx = Fixture::new().await.unwrap();
    fill(fx.store.writer(), 100, 1_000).await.unwrap();
    let (wal_frames, checkpointed) =
        frames(fx.store.maintenance().checkpoint().await.unwrap()).unwrap();
    assert!(wal_frames > 0);
    assert_eq!(checkpointed, wal_frames);
}

#[tokio::test]
async fn a_checkpoint_does_not_wait_for_a_reader() {
    let fx = Fixture::new().await.unwrap();
    fill(fx.store.writer(), 10, 1_000).await.unwrap();
    fx.maintenance.checkpoint().await.unwrap();
    let reader = Connection::open(fx.store.path()).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let seen = count(&reader).unwrap();
    fill(fx.store.writer(), 100, 1_000).await.unwrap();

    let (wal_frames, checkpointed) = frames(fx.maintenance.checkpoint().await.unwrap()).unwrap();
    assert!(checkpointed < wal_frames, "{checkpointed} of {wal_frames}");
    // The writer kept committing meanwhile; the reader still sees its snapshot.
    assert_eq!(count(&reader).unwrap(), seen);

    reader.execute_batch("COMMIT").unwrap();
    let (wal_frames, checkpointed) = frames(fx.maintenance.checkpoint().await.unwrap()).unwrap();
    assert_eq!(checkpointed, wal_frames);
}

#[tokio::test]
async fn a_backup_is_refused_when_space_is_short_and_runs_at_exactly_enough() {
    let fx = Fixture::new().await.unwrap();
    fill(fx.store.writer(), 50, 4_000).await.unwrap();
    let needed = backup_space_needed(fx.database_bytes().unwrap());
    fx.space.available.store(needed - 1, Ordering::Relaxed);
    let target = fx.target("short.db");
    let error = fx.maintenance.backup(&target).await.unwrap_err();
    assert!(
        matches!(error, BackupError::InsufficientSpace { needed: n, available: a } if n == needed && a == needed - 1),
        "{error:?}"
    );
    assert!(!target.exists());
    assert!(!fx.target("short.db.partial").exists());

    fx.space.available.store(needed, Ordering::Relaxed);
    let backup = fx.maintenance.backup(&target).await.unwrap();
    assert_eq!(backup.path, target);
    assert_eq!(backup.bytes, std::fs::metadata(&target).unwrap().len());
    assert_eq!(integrity(&target).unwrap(), "ok");
    assert_eq!(rows_in(&target).unwrap(), 50);
    assert!(!fx.target("short.db.partial").exists());
}

#[tokio::test]
async fn a_failed_space_check_refuses_the_backup() {
    let fx = Fixture::new().await.unwrap();
    fx.space.fails.store(true, Ordering::Relaxed);
    let target = fx.target("unchecked.db");
    let error = fx.maintenance.backup(&target).await.unwrap_err();
    assert!(matches!(error, BackupError::SpaceCheck(_)), "{error:?}");
    assert!(!target.exists());
}

#[tokio::test]
async fn a_backup_never_overwrites_its_target() {
    let fx = Fixture::new().await.unwrap();
    let target = fx.target("taken.db");
    std::fs::write(&target, b"keep me").unwrap();
    let error = fx.maintenance.backup(&target).await.unwrap_err();
    assert!(
        matches!(error, BackupError::TargetExists(ref p) if *p == target),
        "{error:?}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"keep me");
}

#[tokio::test]
async fn a_stale_partial_copy_is_replaced() {
    let fx = Fixture::new().await.unwrap();
    fill(fx.store.writer(), 3, 100).await.unwrap();
    std::fs::write(fx.target("daily.db.partial"), b"left by a crash").unwrap();
    let target = fx.target("daily.db");
    fx.maintenance.backup(&target).await.unwrap();
    assert_eq!(integrity(&target).unwrap(), "ok");
    assert_eq!(rows_in(&target).unwrap(), 3);
    assert!(!fx.target("daily.db.partial").exists());
}

#[tokio::test]
async fn a_closed_maintenance_thread_refuses_jobs() {
    let fx = Fixture::new().await.unwrap();
    let clone = fx.maintenance.clone();
    fx.maintenance.close().await;
    assert!(matches!(clone.checkpoint().await, Err(StoreError::Closed)));
    assert!(matches!(
        clone.backup(&fx.target("late.db")).await,
        Err(BackupError::Store(StoreError::Closed))
    ));
}

#[test]
fn df_reports_free_space_of_a_real_directory() {
    let dir = TempDir::new().unwrap();
    let available = DfFreeSpace::default().available_bytes(dir.path());
    assert!(available.unwrap() > 0);
}

#[test]
fn the_configured_df_is_the_one_run() {
    let dir = TempDir::new().unwrap();
    let df = fake_df(
        dir.path(),
        "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'; echo 'fake 100 90 10 90% /'",
    )
    .unwrap();
    let available = DfFreeSpace::new(df, SHORT).available_bytes(dir.path());
    assert_eq!(available.unwrap(), 10 * 1024);
}

#[test]
fn a_hanging_df_is_killed_and_the_check_times_out() {
    let dir = TempDir::new().unwrap();
    let df = fake_df(dir.path(), HANG).unwrap();
    let error = DfFreeSpace::new(df, SHORT)
        .available_bytes(dir.path())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert!(fake_df_stops(dir.path()).unwrap(), "df still runs");
}

#[test]
fn a_df_that_closes_its_output_and_lingers_is_killed() {
    let dir = TempDir::new().unwrap();
    let df = fake_df(dir.path(), LINGER).unwrap();
    let error = DfFreeSpace::new(df, SHORT)
        .available_bytes(dir.path())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert!(fake_df_stops(dir.path()).unwrap(), "df still runs");
}

#[test]
fn a_missing_df_fails_the_check() {
    let dir = TempDir::new().unwrap();
    let error = DfFreeSpace::new(dir.path().join("no-such-df"), SHORT)
        .available_bytes(dir.path())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
}

#[test]
fn a_failing_df_fails_the_check_with_its_message() {
    let dir = TempDir::new().unwrap();
    let df = fake_df(dir.path(), "echo boom >&2; exit 1").unwrap();
    let error = DfFreeSpace::new(df, SHORT)
        .available_bytes(dir.path())
        .unwrap_err();
    assert!(error.to_string().contains("boom"), "{error}");
}

#[tokio::test]
async fn a_hanging_df_refuses_the_backup_and_maintenance_goes_on() {
    let fx = Fixture::new().await.unwrap();
    let df = fake_df(fx.dir.path(), HANG).unwrap();
    let maintenance =
        Maintenance::spawn(fx.store.path(), Arc::new(DfFreeSpace::new(df, SHORT))).unwrap();
    let target = fx.target("stuck.db");
    let error = maintenance.backup(&target).await.unwrap_err();
    assert!(
        matches!(&error, BackupError::SpaceCheck(e) if e.kind() == io::ErrorKind::TimedOut),
        "{error:?}"
    );
    assert!(!target.exists());
    assert!(fake_df_stops(fx.dir.path()).unwrap(), "df still runs");
    assert!(frames(maintenance.checkpoint().await.unwrap()).is_some());
    maintenance.close().await;
}

#[tokio::test]
async fn a_target_created_during_the_backup_is_never_overwritten() {
    let fx = Fixture::new().await.unwrap();
    fill(fx.store.writer(), 3, 100).await.unwrap();
    let target = fx.target("raced.db");
    *fx.space.creates.lock().unwrap() = Some(target.clone());
    let error = fx.maintenance.backup(&target).await.unwrap_err();
    assert!(
        matches!(error, BackupError::TargetExists(ref p) if *p == target),
        "{error:?}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"someone else's");
    assert!(!fx.target("raced.db.partial").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_of_a_large_database_runs_while_the_writer_keeps_committing() {
    let fx = Fixture::new().await.unwrap();
    // 10,000 rows of 4 KiB: about 41 MB.
    fill(fx.store.writer(), 10_000, 4_096).await.unwrap();
    fx.maintenance.checkpoint().await.unwrap();
    let size = fx.database_bytes().unwrap();
    assert!((32 << 20..=64 << 20).contains(&size), "{size} bytes");

    let committed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let writer = fx.store.writer().clone();
    let looping = {
        let (committed, stop) = (Arc::clone(&committed), Arc::clone(&stop));
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                fill(&writer, 1, 100).await?;
                committed.fetch_add(1, Ordering::Relaxed);
            }
            Ok::<(), JobError>(())
        })
    };
    // Let the loop get going, so the backup starts with commits in flight.
    while committed.load(Ordering::Relaxed) < 5 {
        tokio::task::yield_now().await;
    }

    let target = fx.target("large.db");
    let before = committed.load(Ordering::Relaxed);
    let backup = fx.maintenance.backup(&target).await.unwrap();
    let during = committed.load(Ordering::Relaxed) - before;
    stop.store(true, Ordering::Relaxed);
    looping.await.unwrap().unwrap();

    assert!(during > 0, "no commit while the backup ran");
    assert_eq!(integrity(&target).unwrap(), "ok");
    // A consistent snapshot: the bulk rows and some of the loop's, never a torn one.
    let rows = rows_in(&target).unwrap();
    let looped = committed.load(Ordering::Relaxed);
    assert!(
        (10_000 + before..=10_000 + looped).contains(&rows),
        "{rows} rows"
    );
    assert!(backup.bytes >= 32 << 20);
}
