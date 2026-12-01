//! `polyzing backup`: one `VACUUM INTO` now (A §10.5).
//!
//! The backup goes where the daily ones go, `data_dir/backups` (`polyzing_app::start::backups`),
//! through a maintenance connection of its own: a read transaction, so it runs beside `serve`
//! without holding the instance lock, after the free-space check (the host's `df`). It prints
//! where the backup is and that the master key is not in it. `polyzing migrate` takes one the
//! same way before it applies anything.
//!
//! Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;
use polyzing_app::config::core::CoreConfig;
use polyzing_app::keys::master_key_path;
use polyzing_app::start::backups::{exists, write};
use polyzing_core::clock::{Clock as _, SystemClock};
use polyzing_store_sqlite::maintenance::Backup;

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
    match write(&cfg.core.data_dir, &database, SystemClock.now()).await {
        Ok(backup) => announce(&cfg.core, &backup),
        Err(error) => {
            report(&format_args!("no backup was written: {error}"));
            Exit::Failure
        }
    }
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
