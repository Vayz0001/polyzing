//! `polyzing backup`: one `VACUUM INTO` now (A §10.5).
//!
//! The backup goes where the daily ones go, `data_dir/backups` (`polyzing_app::start::backups`),
//! through a maintenance connection of its own: a read transaction, so it runs beside `serve`
//! without holding the instance lock, after the free-space check (the host's `df`). It prints
//! where the backup is and that the master key is not in it. `polyzing migrate` takes one the
//! same way before it applies anything.
//!
//! Frozen by U00b3: the signatures below.

use std::io;
use std::path::Path;
use std::sync::Arc;

use polyzing_app::config::Env;
use polyzing_app::config::core::CoreConfig;
use polyzing_app::keys::master_key_path;
use polyzing_app::start::backups::{backups_dir, take};
use polyzing_core::clock::{Clock as _, SystemClock};
use polyzing_store_sqlite::maintenance::{Backup, BackupError, DfFreeSpace, Maintenance};

use super::config::{load, report, say};
use crate::cli::Exit;

/// Writes a backup.
pub async fn run(env: Env) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    let database = cfg.core.database_path();
    match exists(&database).await {
        Ok(true) => {}
        Ok(false) => {
            report(&format_args!(
                "there is no database at {} yet, so there is nothing to back up",
                database.display()
            ));
            return Exit::Failure;
        }
        Err(error) => {
            report(&format_args!("{}: {error}", database.display()));
            return Exit::Failure;
        }
    }
    match write(&cfg.core).await {
        Ok(backup) => announce(&cfg.core, &backup),
        Err(error) => {
            report(&format_args!("no backup was written: {error}"));
            Exit::Failure
        }
    }
}

/// Writes one backup of `core`'s database, which the caller found exists, to
/// `data_dir/backups`.
///
/// # Errors
///
/// [`BackupError`]: the database cannot be opened, too little space, or the copy failed.
pub(crate) async fn write(core: &CoreConfig) -> Result<Backup, BackupError> {
    let database = core.database_path();
    let maintenance = tokio::task::spawn_blocking(move || {
        Maintenance::spawn(&database, Arc::new(DfFreeSpace::default()))
    })
    .await
    .map_err(io::Error::other)??;
    let written = take(
        &maintenance,
        &backups_dir(&core.data_dir),
        SystemClock.now(),
    )
    .await;
    maintenance.close().await;
    written
}

/// Prints where `backup` is, and that the master key must be kept apart from it.
pub(crate) fn announce(core: &CoreConfig, backup: &Backup) -> Exit {
    say(&format!(
        "Backup written: {} ({} bytes).\n\
         It does not hold the master key. Keep a copy of {} apart from it: without that key, \
         the destination secrets and API keys in the backup cannot be opened.",
        backup.path.display(),
        backup.bytes,
        master_key_path(&core.data_dir).display(),
    ))
}

/// Whether anything is at `path`, found out on a blocking thread.
pub(crate) async fn exists(path: &Path) -> io::Result<bool> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || path.try_exists())
        .await
        .map_err(io::Error::other)?
}
