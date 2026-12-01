//! The backups component: `VACUUM INTO` daily at `POLYZING_BACKUP_AT`, keeping
//! `POLYZING_BACKUP_KEEP` (A §10.5); and the backup steps `polyzing backup` and
//! `polyzing migrate` share with it.
//!
//! Every backup goes to `data_dir/backups/polyzing-<UTC time>.db` (directory mode 0700, file mode
//! 0600), so the names sort by time, through a maintenance connection: a read transaction, so the
//! writer keeps committing, after the free-space check (the host's `df`). `serve` also writes
//! one before it applies pending migrations ([`before_migrating`]). After each daily backup the
//! oldest backups past `POLYZING_BACKUP_KEEP` are deleted, whichever command wrote them, except
//! any dated after the clock; partial copies a crash left are deleted at a later backup; nothing
//! else in the directory is touched. A failed backup is logged and the next day's runs as usual:
//! it never stops the app.
//!
//! A backup holds no master key. Destination secrets and API keys in it open only with
//! `data_dir/keys/master.key`, which must be backed up apart from it. To restore, stop PolyZing,
//! copy the backup to `data_dir/polyzing.db` (removing any `polyzing.db-wal` and
//! `polyzing.db-shm`), and put the master key back at `data_dir/keys/master.key`, mode 0600.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::fs::{DirBuilder, Permissions};
use std::io;
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_core::seams::StopSignal;
use polyzing_core::time::{TimeError, format_rfc3339};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store_sqlite::maintenance::{Backup, BackupError, DfFreeSpace, Maintenance};
use polyzing_store_sqlite::migrate::{self, MIGRATIONS, Migration};
use polyzing_store_sqlite::pragmas::PragmaError;
use polyzing_store_sqlite::read_pool::EngineReader;
use polyzing_store_sqlite::writer::{WriteLane, Writer};

use super::{Component, ComponentName, StartCtx, StartError, Task};
use crate::config::backup::{BackupConfig, TimeOfDay};

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// The backups directory in the data directory.
pub const BACKUPS_DIR: &str = "backups";

/// Every backup's file name starts with this, then its UTC time.
const FILE_PREFIX: &str = "polyzing-";

/// Every backup's file name ends with this.
const FILE_SUFFIX: &str = ".db";

/// A day in milliseconds.
const DAY_MILLIS: i64 = 86_400_000;

/// The backups directory: `data_dir/backups`.
#[must_use]
pub fn backups_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(BACKUPS_DIR)
}

/// The file name of a backup taken at `at`: `polyzing-YYYYMMDDTHHMMSS.mmmZ.db`.
///
/// # Errors
///
/// [`TimeError::OutOfRange`] for a time outside the years 0000 to 9999.
pub fn file_name(at: UtcMillis) -> Result<String, TimeError> {
    let stamp: String = format_rfc3339(at)?
        .chars()
        .filter(|c| !matches!(c, '-' | ':'))
        .collect();
    Ok(format!("{FILE_PREFIX}{stamp}{FILE_SUFFIX}"))
}

/// Whether `name` is one [`file_name`] makes.
fn is_backup_name(name: &str) -> bool {
    let Some(stamp) = name
        .strip_prefix(FILE_PREFIX)
        .and_then(|rest| rest.strip_suffix(FILE_SUFFIX))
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

/// Writes a backup of the database `maintenance` serves to `dir`, named for `at`.
///
/// `dir` is created if needed and kept at mode 0700, and the backup is made mode 0600 once
/// written: SQLite writes the copy with the process's default mode. Partial copies left in `dir`
/// by a crash, dated more than [`STALE_PARTIAL_AGE`] before `at`, are deleted first; a newer one
/// may belong to a backup still under way.
///
/// # Errors
///
/// [`BackupError`]: the directory cannot be made, too little space, a backup of that name
/// exists already, or the copy failed.
pub async fn take(
    maintenance: &Maintenance,
    dir: &Path,
    at: UtcMillis,
) -> Result<Backup, BackupError> {
    let name = file_name(at).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let stale_before = file_name(at.saturating_sub(STALE_PARTIAL_AGE))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let prepared = dir.to_owned();
    blocking(move || {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&prepared)?;
        std::fs::set_permissions(&prepared, Permissions::from_mode(0o700))?;
        remove_stale_partials(&prepared, &stale_before)
    })
    .await?;
    let backup = maintenance.backup(&dir.join(name)).await?;
    let written = backup.path.clone();
    blocking(move || std::fs::set_permissions(written, Permissions::from_mode(0o600))).await?;
    Ok(backup)
}

/// How old a partial copy must be before a later backup deletes it: no backup takes this long.
pub const STALE_PARTIAL_AGE: Duration = Duration::from_secs(3_600);

/// The suffix of a copy still being written, as the maintenance thread names it.
const PARTIAL_SUFFIX: &str = ".partial";

/// Deletes the partial copies in `dir` of backups named before `before`. Blocking.
fn remove_stale_partials(dir: &Path, before: &str) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(backup) = name.strip_suffix(PARTIAL_SUFFIX) else {
            continue;
        };
        if is_backup_name(backup) && backup < before && entry.file_type()?.is_file() {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {
                    tracing::info!(path = %entry.path().display(), "backups: deleted a partial copy a crash left")
                }
                // Another backup's cleanup got to it first.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Deletes the oldest backups in `dir` past the newest `keep` and returns their paths.
/// Backups dated after `now` (written before the host clock stepped back) are neither counted
/// nor deleted, so the backup just written is never the one pruned. Other files, partial copies
/// included, are left alone.
///
/// # Errors
///
/// Any error listing the directory or deleting a file; deletions already made stay made.
pub async fn prune(dir: &Path, keep: NonZeroU32, now: UtcMillis) -> io::Result<Vec<PathBuf>> {
    let latest =
        file_name(now).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let dir = dir.to_owned();
    blocking(move || {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().into_string()
                && is_backup_name(&name)
                && name <= latest
                && entry.file_type()?.is_file()
            {
                names.push(name);
            }
        }
        stale(names, keep)
            .into_iter()
            .map(|name| {
                let path = dir.join(name);
                std::fs::remove_file(&path).map(|()| path)
            })
            .collect()
    })
    .await
}

/// Writes one backup of the database at `database`, which must exist, to `data_dir/backups`,
/// named for `at`, through a maintenance connection of its own: `polyzing backup`,
/// `polyzing migrate` and `serve` before migrating. A read transaction, so it runs beside a
/// writer.
///
/// # Errors
///
/// [`BackupError`]: the database cannot be opened, too little space, or the copy failed.
pub async fn write(data_dir: &Path, database: &Path, at: UtcMillis) -> Result<Backup, BackupError> {
    let opened = database.to_owned();
    let maintenance = tokio::task::spawn_blocking(move || {
        Maintenance::spawn(&opened, Arc::new(DfFreeSpace::default()))
    })
    .await
    .map_err(io::Error::other)??;
    let written = take(&maintenance, &backups_dir(data_dir), at).await;
    maintenance.close().await;
    written
}

/// When the database at `database` exists and has pending migrations, writes a backup of it
/// (as [`write`]) and returns it; `None` when there is nothing to migrate (A §10.3).
///
/// # Errors
///
/// [`BackupError`] when the pending migrations cannot be read or the backup fails.
pub async fn before_migrating(
    data_dir: &Path,
    database: &Path,
    at: UtcMillis,
) -> Result<Option<Backup>, BackupError> {
    if !exists(database).await? || pending(database).await?.is_empty() {
        return Ok(None);
    }
    write(data_dir, database, at).await.map(Some)
}

/// The written migrations the database at `database` has not applied, in order; every written
/// one when there is no database yet. Zero-byte stubs are never pending.
///
/// Reads only, on a read connection, except for a database not in WAL: a restored backup, which
/// `VACUUM INTO` writes in rollback mode. That one is switched to WAL first, as `serve` would
/// on start, through a write connection that changes no row; no `serve` can be running on it,
/// since `serve` switches every database it opens.
///
/// # Errors
///
/// [`StoreError::Backend`] when the database cannot be read or its history does not match this
/// build.
pub async fn pending(database: &Path) -> StoreResult<Vec<&'static Migration>> {
    if !exists(database)
        .await
        .map_err(|error| StoreError::Backend(error.into()))?
    {
        return Ok(MIGRATIONS
            .iter()
            .filter(|migration| !migration.is_stub())
            .collect());
    }
    let opened = database.to_owned();
    let reader = match tokio::task::spawn_blocking(move || EngineReader::open(&opened))
        .await
        .map_err(|error| StoreError::Backend(error.into()))?
    {
        Ok(reader) => reader,
        Err(StoreError::Backend(error))
            if matches!(error.downcast_ref(), Some(PragmaError::NotWal(_))) =>
        {
            return pending_after_switching_to_wal(database).await;
        }
        Err(error) => return Err(error),
    };
    reader
        .with(|tx| Ok(migrate::pending(tx, MIGRATIONS)))
        .await?
        .map_err(|error| StoreError::Backend(error.into()))
}

/// [`pending`] through a writer, whose connection switches the database to WAL.
async fn pending_after_switching_to_wal(database: &Path) -> StoreResult<Vec<&'static Migration>> {
    let opened = database.to_owned();
    let writer = tokio::task::spawn_blocking(move || Writer::spawn(&opened, Seq::ZERO))
        .await
        .map_err(|error| StoreError::Backend(error.into()))??;
    let read = writer
        .handle()
        .run(WriteLane::Control, |tx, _| {
            Ok::<_, StoreError>(migrate::pending(tx, MIGRATIONS))
        })
        .await;
    let stopped = writer.shutdown().await;
    let pending = read?.map_err(|error| StoreError::Backend(error.into()))?;
    stopped?;
    Ok(pending)
}

/// Whether anything is at `path`, found out on a blocking thread.
///
/// # Errors
///
/// Any error but `NotFound` finding out.
pub async fn exists(path: &Path) -> io::Result<bool> {
    let path = path.to_owned();
    blocking(move || path.try_exists()).await
}

/// Runs blocking file I/O on a blocking thread.
async fn blocking<T, F>(job: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(job)
        .await
        .map_err(io::Error::other)?
}

/// The names past the newest `keep`, oldest first. Backup names sort by time.
fn stale(mut names: Vec<String>, keep: NonZeroU32) -> Vec<String> {
    names.sort_unstable();
    let keep = usize::try_from(keep.get()).unwrap_or(usize::MAX);
    names.truncate(names.len().saturating_sub(keep));
    names
}

/// The first time strictly after `now` that is `at` in UTC.
#[must_use]
pub fn next_run(now: UtcMillis, at: TimeOfDay) -> UtcMillis {
    let at = i64::try_from(at.since_midnight().as_millis()).unwrap_or(0);
    let now = now.as_millis();
    let today = now
        .div_euclid(DAY_MILLIS)
        .saturating_mul(DAY_MILLIS)
        .saturating_add(at);
    UtcMillis::from_millis(if today > now {
        today
    } else {
        today.saturating_add(DAY_MILLIS)
    })
}

/// Starts this component: one task that backs up daily.
///
/// # Errors
///
/// Never: a failed backup is logged and retried the next day. The signature leaves room for a
/// start step that can fail.
pub async fn start(ctx: &StartCtx, cfg: &BackupConfig) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Backups);
    let data_dir = ctx.store.path().parent().unwrap_or(Path::new("."));
    let daily = Daily {
        maintenance: ctx.store.maintenance().clone(),
        clock: Arc::clone(&ctx.clock),
        cfg: *cfg,
        dir: backups_dir(data_dir),
    };
    tracing::info!(at = %cfg.at, keep = cfg.keep.get(), dir = %daily.dir.display(), "backups: daily, UTC");
    let handle = tokio::spawn(async move {
        daily.run(stop).await;
        Ok(())
    });
    component.tasks.push(Task {
        name: "daily backup",
        handle,
    });
    Ok(component)
}

/// The daily backup.
#[derive(Debug)]
struct Daily {
    maintenance: Maintenance,
    clock: Arc<dyn Clock>,
    cfg: BackupConfig,
    dir: PathBuf,
}

impl Daily {
    /// Backs up at every `cfg.at` until `stop`. A backup under way when `stop` fires is
    /// abandoned here; the maintenance thread finishes it before the store closes.
    async fn run(&self, stop: StopSignal) {
        loop {
            let next = next_run(self.clock.now(), self.cfg.at);
            let due = async {
                self.clock.sleep_until(next).await;
                self.once().await;
            };
            tokio::select! {
                () = stop.stopped() => return,
                () = due => {}
            }
        }
    }

    /// One backup, then the pruning after it. Failures are logged.
    async fn once(&self) {
        let at = self.clock.now();
        match take(&self.maintenance, &self.dir, at).await {
            Ok(backup) => tracing::info!(
                path = %backup.path.display(),
                bytes = backup.bytes,
                "backups: written; the master key is not in it, back it up separately"
            ),
            Err(error) => {
                tracing::error!(%error, dir = %self.dir.display(), "backups: the daily backup failed");
                return;
            }
        }
        match prune(&self.dir, self.cfg.keep, at).await {
            Ok(removed) => {
                for path in removed {
                    tracing::info!(path = %path.display(), "backups: deleted an old backup");
                }
            }
            Err(error) => {
                tracing::warn!(%error, dir = %self.dir.display(), "backups: old backups could not be deleted");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use polyzing_core::clock::SystemClock;
    use polyzing_core::seams::stop_signal;
    use polyzing_core::time::parse_rfc3339;
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    fn at(text: &str) -> UtcMillis {
        parse_rfc3339(text).unwrap()
    }

    fn time(hour: u8, minute: u8) -> TimeOfDay {
        TimeOfDay::new(hour, minute).unwrap()
    }

    #[test]
    fn names_sort_by_time_and_are_recognised() {
        let early = file_name(at("2026-12-01T03:30:00Z")).unwrap();
        let late = file_name(at("2026-12-01T03:30:00.001Z")).unwrap();
        assert_eq!(early, "polyzing-20261201T033000.000Z.db");
        assert!(early < late);
        assert!(is_backup_name(&early) && is_backup_name(&late));
        for other in [
            "polyzing-20261201T033000.000Z.db.partial",
            "polyzing-20261201T033000Z.db",
            "polyzing-2026120xT033000.000Z.db",
            "polyzing.db",
            "notes.txt",
            "",
        ] {
            assert!(!is_backup_name(other), "{other}");
        }
        assert!(file_name(at("9999-12-31T23:59:59.999Z")).is_ok());
        assert!(file_name(UtcMillis::from_millis(i64::MAX)).is_err());
    }

    #[test]
    fn the_next_run_is_strictly_later_and_at_the_time_of_day() {
        let cases = [
            ("2026-12-01T00:00:00Z", (3, 30), "2026-12-01T03:30:00Z"),
            ("2026-12-01T03:29:59.999Z", (3, 30), "2026-12-01T03:30:00Z"),
            ("2026-12-01T03:30:00Z", (3, 30), "2026-12-02T03:30:00Z"),
            ("2026-12-01T03:30:00.001Z", (3, 30), "2026-12-02T03:30:00Z"),
            ("2026-12-31T23:59:00Z", (0, 0), "2027-01-01T00:00:00Z"),
            ("2026-12-31T23:58:00Z", (23, 59), "2026-12-31T23:59:00Z"),
            ("1969-12-31T12:00:00Z", (3, 30), "1970-01-01T03:30:00Z"),
        ];
        for (now, (hour, minute), next) in cases {
            assert_eq!(next_run(at(now), time(hour, minute)), at(next), "{now}");
        }
        let last = UtcMillis::from_millis(i64::MAX);
        assert_eq!(next_run(last, time(0, 0)), last);
    }

    #[test]
    fn only_the_backups_past_the_newest_keep_are_stale() {
        let names = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        let keep = |n| NonZeroU32::new(n).unwrap();
        let all = names(&["c", "a", "b", "d"]);
        assert_eq!(stale(all.clone(), keep(2)), names(&["a", "b"]));
        assert_eq!(stale(all.clone(), keep(4)), names(&[]));
        assert_eq!(stale(all.clone(), keep(u32::MAX)), names(&[]));
        assert_eq!(stale(all, keep(1)), names(&["a", "b", "c"]));
        assert_eq!(stale(Vec::new(), keep(1)), names(&[]));
    }

    /// The backups in `dir`, oldest first.
    fn list(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                    .filter(|name| is_backup_name(name))
                    .collect()
            })
            .unwrap_or_default();
        names.sort_unstable();
        names
    }

    /// Waits on the host clock, which the maintenance thread runs on, until `dir` holds exactly
    /// the backups `wanted`, at most 30 s, and returns what it holds then.
    async fn wait_for(dir: &Path, wanted: &[&str]) -> Vec<String> {
        let deadline = SystemClock.now().saturating_add(Duration::from_secs(30));
        loop {
            let names = list(dir);
            if names == wanted || SystemClock.now() >= deadline {
                return names;
            }
            SystemClock
                .sleep_until(SystemClock.now().saturating_add(Duration::from_millis(20)))
                .await;
        }
    }

    #[tokio::test]
    async fn the_daily_run_backs_up_at_its_time_and_keeps_the_newest() {
        let data = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(at("2026-12-01T03:29:00Z")));
        let store = SqliteStore::open(&data.path().join("polyzing.db"), clock.clone())
            .await
            .unwrap();
        let dir = backups_dir(data.path());
        std::fs::create_dir(&dir).unwrap();
        for old in [
            "polyzing-20261129T033000.000Z.db",
            "polyzing-20261130T033000.000Z.db",
        ] {
            std::fs::write(dir.join(old), b"old").unwrap();
        }
        std::fs::write(dir.join("notes.txt"), b"keep me").unwrap();
        let daily = Daily {
            maintenance: store.maintenance().clone(),
            clock: clock.clone(),
            cfg: BackupConfig {
                at: time(3, 30),
                keep: NonZeroU32::new(2).unwrap(),
            },
            dir: dir.clone(),
        };
        let (trigger, stop) = stop_signal();
        let task = tokio::spawn(async move { daily.run(stop).await });
        clock.wait_for_sleepers(1).await;
        assert_eq!(list(&dir).len(), 2, "nothing before 03:30");
        clock.advance(Duration::from_secs(60));
        let first = "polyzing-20261201T033000.000Z.db";
        let wanted = ["polyzing-20261130T033000.000Z.db", first];
        assert_eq!(wait_for(&dir, &wanted).await, wanted);
        assert!(std::fs::metadata(dir.join(first)).unwrap().len() > 0);
        assert!(dir.join("notes.txt").exists());
        clock.wait_for_sleepers(1).await;
        clock.advance(Duration::from_secs(86_400));
        let next = [first, "polyzing-20261202T033000.000Z.db"];
        assert_eq!(wait_for(&dir, &next).await, next);
        trigger.stop();
        task.await.unwrap();
        store.close().await.unwrap();
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn backups_are_private_old_partials_go_and_future_dated_ones_are_ignored() {
        use std::os::unix::fs::PermissionsExt as _;

        let data = TempDir::new().unwrap();
        let now = at("2026-12-01T03:30:00Z");
        let clock = Arc::new(ManualClock::new(now));
        let store = SqliteStore::open(&data.path().join("polyzing.db"), clock)
            .await
            .unwrap();
        let dir = backups_dir(data.path());
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A crash left the first partial copy a day ago; the second may be another backup's,
        // still being written.
        let stale_partial = "polyzing-20261130T033000.000Z.db.partial";
        let fresh_partial = "polyzing-20261201T032900.000Z.db.partial";
        // Written before the host clock stepped back a year.
        let future = "polyzing-20271201T033000.000Z.db";
        let oldest = "polyzing-20261129T033000.000Z.db";
        let older = "polyzing-20261130T033000.000Z.db";
        for name in [stale_partial, fresh_partial, future, oldest, older] {
            std::fs::write(dir.join(name), b"old").unwrap();
        }
        let backup = take(store.maintenance(), &dir, now).await.unwrap();
        assert_eq!(backup.path, dir.join("polyzing-20261201T033000.000Z.db"));
        assert_eq!(mode(&backup.path), 0o600, "a backup is private");
        assert_eq!(mode(&dir), 0o700, "the backups directory is private");
        assert!(
            !dir.join(stale_partial).exists(),
            "an old partial copy is cleaned up"
        );
        assert!(
            dir.join(fresh_partial).exists(),
            "a recent partial copy is left alone"
        );
        let keep = NonZeroU32::new(2).unwrap();
        let removed = prune(&dir, keep, now).await.unwrap();
        assert_eq!(removed, [dir.join(oldest)]);
        assert!(backup.path.exists(), "the fresh backup is kept");
        assert!(dir.join(older).exists());
        assert!(
            dir.join(future).exists(),
            "a future-dated backup is not counted or deleted"
        );
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_backup_is_logged_and_the_next_day_runs() {
        let data = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(at("2026-12-01T03:29:00Z")));
        let store = SqliteStore::open(&data.path().join("polyzing.db"), clock.clone())
            .await
            .unwrap();
        // A file where the directory should be makes the first backup fail.
        let dir = backups_dir(data.path());
        std::fs::write(&dir, b"in the way").unwrap();
        let daily = Daily {
            maintenance: store.maintenance().clone(),
            clock: clock.clone(),
            cfg: BackupConfig::default(),
            dir: dir.clone(),
        };
        let (trigger, stop) = stop_signal();
        let task = tokio::spawn(async move { daily.run(stop).await });
        clock.wait_for_sleepers(1).await;
        clock.advance(Duration::from_secs(60));
        clock.wait_for_sleepers(1).await;
        assert!(!task.is_finished());
        std::fs::remove_file(&dir).unwrap();
        clock.advance(Duration::from_secs(86_400));
        let wanted = ["polyzing-20261202T033000.000Z.db"];
        assert_eq!(wait_for(&dir, &wanted).await, wanted);
        trigger.stop();
        task.await.unwrap();
        store.close().await.unwrap();
    }
}
