//! The maintenance thread on its own connection: `PASSIVE` checkpoints with `busy_timeout=0` and
//! `VACUUM INTO` backups after a free-space check (A §10.1, §10.5).
//!
//! The writer never checkpoints while it runs (`wal_autocheckpoint=0`), so no commit pays for one;
//! this connection does, every [`CHECKPOINT_PERIOD`] when its owner calls
//! [`Maintenance::checkpoint`]. The writer runs one more, on a clean stop after its last commit.
//! A `PASSIVE` checkpoint with `busy_timeout=0` never waits on a reader or the writer: it copies
//! what it can and returns. A backup is a read transaction, so the writer keeps committing while it
//! runs; checkpoints wait behind it on this thread.
//!
//! Jobs reach the thread through a bounded queue, like the writer's, and get their answer back on a
//! oneshot. Timing is the caller's, through its `Clock`.

use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::Connection;
use tokio::sync::oneshot;

use crate::pragmas::{self, PragmaError};

/// How often the owner runs a checkpoint (A §10.1).
pub const CHECKPOINT_PERIOD: Duration = Duration::from_secs(30);

/// Jobs the queue holds before a request answers [`StoreError::Saturated`].
const QUEUE_CAPACITY: usize = 256;

/// Reports the free space of a directory's file system. Injected so tests can make it short.
pub trait FreeSpace: Send + Sync + fmt::Debug {
    /// Bytes available to this process in the file system holding `dir`.
    ///
    /// # Errors
    ///
    /// Any error finding out; the backup is then refused.
    fn available_bytes(&self, dir: &Path) -> io::Result<u64>;
}

/// [`FreeSpace`] from POSIX `df -P -k`. Without a `statvfs` binding (no `libc` dependency and
/// no unsafe code), the `df` of the host or image answers; where it is missing, backups are
/// refused with the error.
#[derive(Clone, Debug)]
pub struct DfFreeSpace {
    program: PathBuf,
    timeout: Duration,
}

impl Default for DfFreeSpace {
    fn default() -> Self {
        Self::new("df", DF_TIMEOUT)
    }
}

impl DfFreeSpace {
    /// Runs `program` as `df`, killing it after `timeout`.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            timeout,
        }
    }
}

/// How long `df` may run before it is killed and the backup refused.
pub const DF_TIMEOUT: Duration = Duration::from_secs(10);

impl FreeSpace for DfFreeSpace {
    /// # Errors
    ///
    /// `TimedOut` once `df` has run for the timeout (it is killed), `NotFound` when it is
    /// missing, and any failure or unexpected output.
    fn available_bytes(&self, dir: &Path) -> io::Result<u64> {
        let mut command = Command::new(&self.program);
        command.arg("-P").arg("-k").arg(dir);
        let output = run_with_deadline(command, self.timeout)?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "df failed with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_df_available(&stdout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected df output: {stdout:?}"),
            )
        })
    }
}

/// Runs `command` with no stdin and returns its output, or kills it once `timeout` has passed
/// without its output ending, so a hung `df` (a stuck network mount) never stalls the
/// maintenance thread.
///
/// A reader thread collects stdout, then stderr (`df` writes a few hundred bytes, far below a
/// pipe's buffer). Both ending means the process is exiting; its exit is then awaited for another
/// `timeout`, so a process that closes its output and lives on is killed too. A killed process is
/// reaped by a waiter thread whenever it ends: one in uninterruptible sleep may take that long.
fn run_with_deadline(mut command: Command, timeout: Duration) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let (sent, output) = mpsc::channel();
    let reader = thread::Builder::new()
        .name("polyzing-df-output".to_owned())
        .spawn(move || {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let read = read_to_end(stdout, &mut out).and_then(|()| read_to_end(stderr, &mut err));
            // The caller may have given up.
            let _ = sent.send(read.map(|()| (out, err)));
        });
    if let Err(error) = reader {
        abandon(child);
        return Err(error);
    }
    let (stdout, stderr) = match output.recv_timeout(timeout) {
        Ok(read) => read?,
        Err(_) => {
            abandon(child);
            return Err(timed_out(timeout));
        }
    };
    let status = match wait_for_exit(&mut child, timeout) {
        Ok(Some(status)) => status,
        Ok(None) => {
            abandon(child);
            return Err(timed_out(timeout));
        }
        Err(error) => {
            abandon(child);
            return Err(error);
        }
    };
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_to_end(pipe: Option<impl Read>, into: &mut Vec<u8>) -> io::Result<()> {
    match pipe {
        Some(mut pipe) => pipe.read_to_end(into).map(drop),
        None => Ok(()),
    }
}

fn timed_out(timeout: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("df did not finish within {timeout:?}; it was killed"),
    )
}

/// How often a process whose output has ended is checked for its exit.
const EXIT_POLL: Duration = Duration::from_millis(10);

/// `child`'s exit status once it has exited, or `None` when it still runs after `timeout`.
fn wait_for_exit(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
    // Paces the polls: a receive nothing ever answers. This deadline is on another process's
    // real time, which no `Clock` drives (std::thread::sleep is banned so that this crate's own
    // waits go through one), and std offers no wait with a timeout on a child.
    let (_never, tick) = mpsc::channel::<()>();
    let mut waited = Duration::ZERO;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if waited >= timeout {
            return Ok(None);
        }
        let _ = tick.recv_timeout(EXIT_POLL);
        waited = waited.saturating_add(EXIT_POLL);
    }
}

/// Kills `child` and leaves it to a waiter thread to reap.
fn abandon(mut child: Child) {
    if let Err(error) = child.kill() {
        tracing::warn!(%error, "killing df");
    }
    let reaper = thread::Builder::new()
        .name("polyzing-df-wait".to_owned())
        .spawn(move || {
            if let Err(error) = child.wait() {
                tracing::warn!(%error, "reaping df");
            }
        });
    if let Err(error) = reaper {
        tracing::warn!(%error, "starting a thread to reap df");
    }
}

/// The available bytes in `df -P -k` output: a header, then one line whose fields end with
/// available 1024-blocks, capacity (`NN%`) and the mount point. Fields are located from the
/// capacity, since file system names and mount points may contain spaces.
fn parse_df_available(output: &str) -> Option<u64> {
    let line = output.lines().nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    let capacity = fields.iter().position(|field| {
        field
            .strip_suffix('%')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    })?;
    let kib: u64 = fields.get(capacity.checked_sub(1)?)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// The outcome of a `PASSIVE` checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checkpoint {
    /// It ran: `checkpointed` of the WAL's `wal_frames` frames are in the database file. Fewer
    /// means a reader or the writer was using the rest; the next checkpoint copies them.
    Ran {
        /// Frames in the WAL.
        wal_frames: u64,
        /// Frames copied to the database file, now or before.
        checkpointed: u64,
    },
    /// Another connection was checkpointing, so this one did nothing.
    Busy,
}

/// A finished backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    /// Where it is.
    pub path: PathBuf,
    /// Its size in bytes.
    pub bytes: u64,
}

/// Why a backup was not taken.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The target's file system has less than 1.2 times the database's size free.
    #[error("{available} bytes free, a backup needs {needed}")]
    InsufficientSpace {
        /// Bytes a backup needs: 1.2 times the database's size, rounded up.
        needed: u64,
        /// Bytes free.
        available: u64,
    },
    /// Something already exists at the target, which a backup never overwrites.
    #[error("{} already exists", .0.display())]
    TargetExists(PathBuf),
    /// The free space could not be found out.
    #[error("checking free space: {0}")]
    SpaceCheck(#[source] io::Error),
    /// Writing, syncing or renaming the copy failed.
    #[error("writing the backup: {0}")]
    Io(#[from] io::Error),
    /// SQLite failed, `VACUUM INTO` included.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    /// The maintenance thread did not take the job.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Bytes a backup of a `size`-byte database needs free: 1.2 times `size`, rounded up.
#[must_use]
pub const fn backup_space_needed(size: u64) -> u64 {
    size.saturating_add(size.div_ceil(5))
}

enum Job {
    Checkpoint(oneshot::Sender<StoreResult<Checkpoint>>),
    Backup(PathBuf, oneshot::Sender<Result<Backup, BackupError>>),
}

/// The maintenance thread's handle. Cheap to clone; the thread stops when [`Maintenance::close`]
/// runs or the last clone goes, after the jobs already queued.
#[derive(Clone, Debug)]
pub struct Maintenance {
    shared: Arc<Shared>,
}

struct Shared {
    /// `None` once closed.
    jobs: Mutex<Option<SyncSender<Job>>>,
    /// Answered once the thread has closed its connection.
    stopped: Mutex<Option<oneshot::Receiver<()>>>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Maintenance {
    /// Starts the maintenance thread, which opens its own read-write connection to the WAL
    /// database at `path` with `busy_timeout=0` and `journal_size_limit`. Backups check free space
    /// through `space`. Blocks until the connection is ready.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when the database cannot be opened, is not in WAL
    /// ([`PragmaError::NotWal`]), or the thread cannot start.
    pub fn spawn(path: &Path, space: Arc<dyn FreeSpace>) -> StoreResult<Self> {
        let (jobs, queue) = mpsc::sync_channel(QUEUE_CAPACITY);
        let (opened, open_outcome) = mpsc::sync_channel(1);
        let (report_stopped, stopped) = oneshot::channel();
        let path = path.to_owned();
        thread::Builder::new()
            .name("polyzing-maintenance".to_owned())
            .spawn(move || {
                let conn = match open(&path) {
                    Ok(conn) => conn,
                    Err(error) => {
                        // spawn waits for this answer, so the send cannot fail.
                        let _ = opened.send(Err(error));
                        return;
                    }
                };
                let _ = opened.send(Ok(()));
                for job in queue {
                    run_job(&conn, space.as_ref(), job);
                }
                if let Err((_, error)) = conn.close() {
                    tracing::error!(%error, "closing the maintenance connection failed");
                }
                // Nobody may be waiting.
                let _ = report_stopped.send(());
            })
            .map_err(|error| StoreError::Backend(error.into()))?;
        match open_outcome.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(StoreError::Backend(error.into())),
            Err(_) => {
                return Err(StoreError::Backend(
                    "the maintenance thread ended before opening the database".into(),
                ));
            }
        }
        Ok(Self {
            shared: Arc::new(Shared {
                jobs: Mutex::new(Some(jobs)),
                stopped: Mutex::new(Some(stopped)),
            }),
        })
    }

    /// Runs a `PASSIVE` checkpoint, which never waits on another connection.
    ///
    /// # Errors
    ///
    /// [`StoreError::Saturated`] when the queue is full, [`StoreError::Closed`] once closed, and
    /// [`StoreError::Backend`] when SQLite fails.
    pub async fn checkpoint(&self) -> StoreResult<Checkpoint> {
        let (reply, answer) = oneshot::channel();
        self.send(Job::Checkpoint(reply))?;
        answer.await.unwrap_or(Err(StoreError::Closed))
    }

    /// Writes a consistent copy of the database to `target` with `VACUUM INTO`, after checking
    /// that `target`'s file system has [`backup_space_needed`] bytes free. The copy is written
    /// next to `target` into a staging file of its own (`<target>.<pid>-<n>.partial`, created
    /// exclusively, mode 0600), synced, then hard-linked as `target`, which never replaces a file
    /// there, so `target` only ever holds a complete backup. Every backup holds the exclusive
    /// lock on [`BACKUP_LOCK_FILE`] in `target`'s directory throughout, waiting for one that
    /// holds it, and deletes the staging files a crash left there first. The writer keeps
    /// committing meanwhile.
    ///
    /// # Errors
    ///
    /// [`BackupError::InsufficientSpace`] or [`BackupError::SpaceCheck`] before anything is
    /// written, [`BackupError::TargetExists`] when `target` exists, and any failure on the way.
    pub async fn backup(&self, target: &Path) -> Result<Backup, BackupError> {
        let (reply, answer) = oneshot::channel();
        self.send(Job::Backup(target.to_owned(), reply))?;
        answer
            .await
            .unwrap_or(Err(BackupError::Store(StoreError::Closed)))
    }

    /// Takes no more jobs, lets the thread finish the queued ones, and waits until it has closed
    /// its connection. Every clone answers [`StoreError::Closed`] from then on.
    pub async fn close(&self) {
        drop(lock(&self.shared.jobs).take());
        let stopped = lock(&self.shared.stopped).take();
        if let Some(stopped) = stopped {
            // An error means the thread is gone already, which is what this waits for.
            let _ = stopped.await;
        }
    }

    fn send(&self, job: Job) -> StoreResult<()> {
        let jobs = lock(&self.shared.jobs);
        let jobs = jobs.as_ref().ok_or(StoreError::Closed)?;
        jobs.try_send(job).map_err(|error| match error {
            TrySendError::Full(_) => StoreError::Saturated,
            TrySendError::Disconnected(_) => StoreError::Closed,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Each update under these locks is a single take, so a poisoned value is still valid.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn open(path: &Path) -> Result<Connection, PragmaError> {
    let conn = Connection::open(path)?;
    // busy_timeout=0: a checkpoint never waits for a lock, it copies what it can.
    pragmas::configure_reader(&conn, Duration::ZERO)?;
    conn.pragma_update(
        None,
        "journal_size_limit",
        pragmas::JOURNAL_SIZE_LIMIT_BYTES,
    )?;
    Ok(conn)
}

fn run_job(conn: &Connection, space: &dyn FreeSpace, job: Job) {
    // The caller may have stopped waiting; the work is done either way.
    match job {
        Job::Checkpoint(reply) => {
            let _ = reply.send(checkpoint(conn).map_err(|error| StoreError::Backend(error.into())));
        }
        Job::Backup(target, reply) => {
            let _ = reply.send(backup(conn, space, &target));
        }
    }
}

fn checkpoint(conn: &Connection) -> rusqlite::Result<Checkpoint> {
    let (busy, wal_frames, checkpointed): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    if busy != 0 {
        return Ok(Checkpoint::Busy);
    }
    let frames =
        |n: i64| u64::try_from(n).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, n));
    Ok(Checkpoint::Ran {
        wal_frames: frames(wal_frames)?,
        checkpointed: frames(checkpointed)?,
    })
}

fn backup(conn: &Connection, space: &dyn FreeSpace, target: &Path) -> Result<Backup, BackupError> {
    let dir = match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    // Held until this returns: no other backup to `dir` runs meanwhile, so every staging file
    // there was left by a crash, and the publication below cannot race.
    let _lock = lock_backup_dir(dir)?;
    remove_staging(dir, target)?;
    if exists(target)? {
        return Err(BackupError::TargetExists(target.to_owned()));
    }
    let needed = backup_space_needed(database_bytes(conn)?);
    let available = space
        .available_bytes(dir)
        .map_err(BackupError::SpaceCheck)?;
    if available < needed {
        return Err(BackupError::InsufficientSpace { needed, available });
    }
    let partial = create_staging(target)?;
    // Other backups' read transactions contend briefly for the WAL's read marks; a backup waits
    // for them rather than failing as a checkpoint would.
    conn.busy_timeout(pragmas::BUSY_TIMEOUT)?;
    let written = write_copy(conn, &partial, target, dir);
    let restored = conn.busy_timeout(Duration::ZERO);
    if written.is_err()
        && let Err(error) = fs::remove_file(&partial)
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(%error, path = %partial.display(), "removing a failed backup");
    }
    written?;
    restored?;
    Ok(Backup {
        path: target.to_owned(),
        bytes: fs::metadata(target)?.len(),
    })
}

/// `VACUUM INTO` does not sync its output, so the copy is synced before it becomes the backup, and
/// the directory after.
fn write_copy(
    conn: &Connection,
    partial: &Path,
    target: &Path,
    dir: &Path,
) -> Result<(), BackupError> {
    let into = partial.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the backup path is not UTF-8")
    })?;
    conn.execute("VACUUM INTO ?1", [into])?;
    let copy = File::open(partial)?;
    copy.set_permissions(Permissions::from_mode(0o600))?;
    copy.sync_all()?;
    publish(partial, target)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Makes `partial` the backup at `target` without ever replacing what is there: a hard link
/// fails atomically when `target` exists, unlike a rename. On a file system without hard links
/// it checks again and renames; the backup lock keeps every other backup out meanwhile.
fn publish(partial: &Path, target: &Path) -> Result<(), BackupError> {
    match fs::hard_link(partial, target) {
        Ok(()) => {
            // The backup is published; a staging file left behind is only clutter, which the
            // next backup to this directory deletes.
            if let Err(error) = fs::remove_file(partial) {
                tracing::warn!(%error, path = %partial.display(), "removing a published backup's partial copy");
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            Err(BackupError::TargetExists(target.to_owned()))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
            ) =>
        {
            if exists(target)? {
                return Err(BackupError::TargetExists(target.to_owned()));
            }
            Ok(fs::rename(partial, target)?)
        }
        Err(error) => Err(error.into()),
    }
}

/// The lock file in a backup directory: every backup to the directory holds an exclusive lock
/// on it from start to publish.
pub const BACKUP_LOCK_FILE: &str = ".lock";

/// The suffix of every staging file.
const STAGING_SUFFIX: &str = ".partial";

/// Numbers this process's staging files.
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// How many staging names a backup tries before giving up.
const STAGING_TRIES: usize = 16;

/// Takes the exclusive lock on `dir`'s [`BACKUP_LOCK_FILE`], waiting for a backup that holds
/// it; dropping the file releases it. The file is created mode 0600 and never deleted.
fn lock_backup_dir(dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(BACKUP_LOCK_FILE))?;
    file.lock()?;
    Ok(file)
}

/// Creates an empty staging file for a backup to `target`, mode 0600 and exclusive:
/// `<target>.<pid>-<n>.partial`, `n` counting this process's staging files. A name already
/// taken is passed over for the next `n`. VACUUM INTO fills an empty file it finds.
fn create_staging(target: &Path) -> io::Result<PathBuf> {
    let mut taken = None;
    for _ in 0..STAGING_TRIES {
        let n = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut path = target.as_os_str().to_owned();
        path.push(format!(".{}-{n}{STAGING_SUFFIX}", std::process::id()));
        let path = PathBuf::from(path);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => taken = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(taken.unwrap_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists)))
}

/// Every PolyZing backup's file name starts with this, then its UTC time.
pub const BACKUP_PREFIX: &str = "polyzing-";

/// Every PolyZing backup's file name ends with this.
pub const BACKUP_SUFFIX: &str = ".db";

/// Whether `name` is a PolyZing backup's file name, `polyzing-YYYYMMDDTHHMMSS.mmmZ.db`, as the
/// backups component names them.
#[must_use]
pub fn is_backup_name(name: &str) -> bool {
    let Some(stamp) = name
        .strip_prefix(BACKUP_PREFIX)
        .and_then(|rest| rest.strip_suffix(BACKUP_SUFFIX))
    else {
        return false;
    };
    // YYYYMMDD T HHMMSS . mmm Z
    stamp.len() == 20
        && stamp.char_indices().all(|(i, c)| match i {
            8 => c == 'T',
            15 => c == '.',
            19 => c == 'Z',
            _ => c.is_ascii_digit(),
        })
}

/// Whether `name` is the staging file of a PolyZing backup: `<backup>.<pid>-<n>.partial` with
/// `<backup>` an [`is_backup_name`].
fn is_staging_name(name: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    name.strip_suffix(STAGING_SUFFIX)
        .and_then(|rest| rest.rsplit_once('.'))
        .and_then(|(backup, tag)| Some((backup, tag.split_once('-')?)))
        .is_some_and(|(backup, (pid, n))| is_backup_name(backup) && digits(pid) && digits(n))
}

/// Deletes the staging files of PolyZing backups in `dir` ([`is_staging_name`]), and
/// `<target>.partial`, the staging name earlier builds of this unit used. No other `*.partial`
/// file is touched. The caller holds `dir`'s backup lock, and every backup takes it, so none of
/// them is being written: each was left by a crash. No released build stages any other way, so
/// no process of an older build can be writing one without the lock.
fn remove_staging(dir: &Path, target: &Path) -> io::Result<()> {
    let legacy = target
        .file_name()
        .map(|name| format!("{}{STAGING_SUFFIX}", name.to_string_lossy()));
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if (is_staging_name(&name) || legacy.as_deref() == Some(&*name))
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
            tracing::info!(path = %entry.path().display(), "backups: deleted a staging file a crash left");
        }
    }
    Ok(())
}

/// The database's size as this connection sees it, WAL frames included.
fn database_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    let pages: i64 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let page_size: i64 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
    let bytes = pages.saturating_mul(page_size);
    u64::try_from(bytes).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, bytes))
}

/// Whether anything, a dangling symlink included, is at `path`.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn df_output_gives_available_bytes() {
        let plain = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                     /dev/sda1 202051056 38495940 163538732 20% /\n";
        assert_eq!(parse_df_available(plain), Some(163_538_732 * 1024));
        let spaces = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                      my disk 100 90 10 90% /mnt/my data\n";
        assert_eq!(parse_df_available(spaces), Some(10 * 1024));
        let full = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                    tmpfs 100 100 0 100% /tmp\n";
        assert_eq!(parse_df_available(full), Some(0));
    }

    #[test]
    fn unexpected_df_output_is_refused() {
        for output in [
            "",
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n",
            "header\n/dev/sda1 1 2 lots 20% /\n",
            "header\n/dev/sda1 1 2 3 % /\n",
            "header\n20% /\n",
            "header\n/dev/sda1 1 2 -3 20% /\n",
        ] {
            assert_eq!(parse_df_available(output), None, "{output:?}");
        }
    }

    /// Space enough for any backup.
    #[derive(Debug)]
    struct Plenty;

    impl FreeSpace for Plenty {
        fn available_bytes(&self, _dir: &Path) -> io::Result<u64> {
            Ok(u64::MAX)
        }
    }

    fn staging_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.ends_with(".partial"))
            .collect()
    }

    #[tokio::test]
    async fn concurrent_backups_stage_apart_and_publish_only_private_complete_copies() {
        use std::os::unix::fs::PermissionsExt as _;

        use polyzing_core::clock::UtcMillis;
        use polyzing_testkit::clock::ManualClock;
        use polyzing_testkit::tempdir::TempDir;

        use crate::store::SqliteStore;

        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(UtcMillis::from_millis(1_764_000_000_000)));
        let store = SqliteStore::open(&dir.path().join("db.sqlite"), clock)
            .await
            .unwrap();
        let first = Maintenance::spawn(store.path(), Arc::new(Plenty)).unwrap();
        let second = Maintenance::spawn(store.path(), Arc::new(Plenty)).unwrap();
        for round in 0..20 {
            let target = dir.path().join(format!("same-{round}.db"));
            let (a, b) = tokio::join!(first.backup(&target), second.backup(&target));
            let (won, lost) = match (a, b) {
                (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
                (a, b) => {
                    assert!(
                        a.is_ok() != b.is_ok(),
                        "round {round}: exactly one wins: {a:?} {b:?}"
                    );
                    continue;
                }
            };
            assert!(
                matches!(lost, BackupError::TargetExists(ref path) if *path == target),
                "{lost:?}"
            );
            let published = fs::metadata(&won.path).unwrap();
            assert_eq!(published.len(), won.bytes);
            assert_eq!(published.permissions().mode() & 0o777, 0o600);
            let mut header = [0_u8; 16];
            File::open(&won.path)
                .unwrap()
                .read_exact(&mut header)
                .unwrap();
            assert_eq!(&header, b"SQLite format 3\0");
            assert_eq!(staging_files(dir.path()), Vec::<String>::new());
        }
        first.close().await;
        second.close().await;
        store.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn backups_to_one_directory_wait_for_its_lock_and_clean_leftover_stages_under_it() {
        use polyzing_core::clock::UtcMillis;
        use polyzing_testkit::clock::ManualClock;
        use polyzing_testkit::tempdir::TempDir;

        use crate::store::SqliteStore;

        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(UtcMillis::from_millis(1_764_000_000_000)));
        let store = SqliteStore::open(&dir.path().join("db.sqlite"), clock)
            .await
            .unwrap();
        let backups = dir.path().join("backups");
        fs::create_dir(&backups).unwrap();
        // Left by a crash of another backup, of another target.
        let leftover = backups.join("polyzing-20261130T033000.000Z.db.4242-7.partial");
        fs::write(&leftover, b"half a copy").unwrap();
        // Shaped like staging files, but not PolyZing backups': never touched.
        for name in [
            "older.db.4242-7.partial",
            "notes.partial",
            "other.db.partial",
        ] {
            fs::write(backups.join(name), b"someone else's").unwrap();
        }
        let held = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(backups.join(BACKUP_LOCK_FILE))
            .unwrap();
        held.lock().unwrap();
        let first = Maintenance::spawn(store.path(), Arc::new(Plenty)).unwrap();
        let second = Maintenance::spawn(store.path(), Arc::new(Plenty)).unwrap();
        let (a, b) = (backups.join("a.db"), backups.join("b.db"));
        let both = async { tokio::join!(first.backup(&a), second.backup(&b)) };
        tokio::pin!(both);
        let early = tokio::time::timeout(Duration::from_millis(300), &mut both).await;
        assert!(early.is_err(), "a backup ran while another held the lock");
        assert!(leftover.exists(), "cleanup ran without the lock");
        held.unlock().unwrap();
        let (a_done, b_done) = both.await;
        for done in [a_done.unwrap(), b_done.unwrap()] {
            assert_eq!(fs::metadata(&done.path).unwrap().len(), done.bytes);
        }
        assert!(
            !leftover.exists(),
            "the leftover stage is cleaned under the lock"
        );
        let mut kept = staging_files(&backups);
        kept.sort();
        assert_eq!(
            kept,
            [
                "notes.partial",
                "older.db.4242-7.partial",
                "other.db.partial"
            ]
        );
        first.close().await;
        second.close().await;
        store.close().await.unwrap();
    }

    #[test]
    fn a_staging_name_already_taken_is_passed_over() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let backup = "polyzing-20261201T033000.000Z.db";
        let target = dir.path().join(backup);
        let next = STAGING_SEQ.load(Ordering::Relaxed);
        let taken: Vec<PathBuf> = (next..next + 4)
            .map(|n| {
                dir.path()
                    .join(format!("{backup}.{}-{n}.partial", std::process::id()))
            })
            .collect();
        for path in &taken {
            fs::write(path, b"someone's").unwrap();
        }
        let staged = create_staging(&target).unwrap();
        assert!(!taken.contains(&staged), "{staged:?}");
        assert_eq!(fs::metadata(&staged).unwrap().len(), 0);
        for path in &taken {
            assert_eq!(fs::read(path).unwrap(), b"someone's");
        }
        let name = staged.file_name().unwrap().to_str().unwrap();
        assert!(is_staging_name(name), "{name}");
        for other in [
            "polyzing-20261201T033000.000Z.db",
            "polyzing-20261201T033000.000Z.db.partial",
            "polyzing-20261201T033000.000Z.db.12.partial",
            "polyzing-20261201T033000.000Z.db.-1.partial",
            "polyzing-20261201T033000.000Z.db.12-.partial",
            "polyzing-20261201T033000.000Z.db.a-1.partial",
            "polyzing-2026120xT033000.000Z.db.12-1.partial",
            "x.db.12-1.partial",
            ".12-1.partial",
        ] {
            assert!(!is_staging_name(other), "{other}");
        }
    }

    #[test]
    fn a_backup_needs_one_point_two_times_the_size_rounded_up() {
        assert_eq!(backup_space_needed(0), 0);
        assert_eq!(backup_space_needed(1), 2);
        assert_eq!(backup_space_needed(5), 6);
        assert_eq!(backup_space_needed(1_000), 1_200);
        assert_eq!(backup_space_needed(u64::MAX), u64::MAX);
    }
}
