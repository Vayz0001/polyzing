//! The backups component: `VACUUM INTO` daily at `POLYZING_BACKUP_AT`, keeping
//! `POLYZING_BACKUP_KEEP` (A §10.5); and the backup steps `polyzing backup` and
//! `polyzing migrate` share with it.
//!
//! Every backup goes to `data_dir/backups/polyzing-<UTC time>.db` (directory mode 0700), so the
//! names sort by time, through the store's maintenance thread: a read transaction, so the writer
//! keeps committing, after the free-space check (the host's `df`). After each daily backup the
//! oldest backups past `POLYZING_BACKUP_KEEP` are deleted, whichever command wrote them; nothing
//! else in the directory is touched. A failed backup is logged and the next day's runs as usual:
//! it never stops the app.
//!
//! A backup holds no master key. Destination secrets and API keys in it open only with
//! `data_dir/keys/master.key`, which must be backed up apart from it. To restore, stop PolyZing,
//! copy the backup to `data_dir/polyzing.db` (removing any `polyzing.db-wal` and
//! `polyzing.db-shm`), and put the master key back at `data_dir/keys/master.key`, mode 0600.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::fs::DirBuilder;
use std::io;
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::seams::StopSignal;
use polyzing_core::time::{TimeError, format_rfc3339};
use polyzing_store_sqlite::maintenance::{Backup, BackupError, Maintenance};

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

/// Writes a backup of the database `maintenance` serves to `dir` (created, mode 0700), named
/// for `at`.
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
    let made = dir.to_owned();
    blocking(move || DirBuilder::new().recursive(true).mode(0o700).create(made)).await?;
    let name = file_name(at).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    maintenance.backup(&dir.join(name)).await
}

/// Deletes the oldest backups in `dir` past the newest `keep` and returns their paths. Other
/// files, partial copies included, are left alone.
///
/// # Errors
///
/// Any error listing the directory or deleting a file; deletions already made stay made.
pub async fn prune(dir: &Path, keep: NonZeroU32) -> io::Result<Vec<PathBuf>> {
    let dir = dir.to_owned();
    blocking(move || {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().into_string()
                && is_backup_name(&name)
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
        match take(&self.maintenance, &self.dir, self.clock.now()).await {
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
        match prune(&self.dir, self.cfg.keep).await {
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
