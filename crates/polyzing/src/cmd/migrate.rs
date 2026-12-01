//! `polyzing migrate [--check]`: a backup, then pending migrations; `--check` lists them and
//! ignores zero-byte stubs (A §10.3).
//!
//! `--check` reads only: it lists what the next `migrate` or `serve` would apply, every written
//! migration when there is no database yet, and never takes the instance lock. `migrate` takes
//! the lock, so it refuses while `serve` runs; with nothing pending, or no database yet (`serve`
//! creates it together with its master key), it changes nothing. Otherwise it writes a backup and
//! applies the pending migrations only once the backup is written.
//!
//! Frozen by U00b3: the signatures below.

use std::path::Path;
use std::sync::Arc;

use polyzing_app::config::{Config, Env};
use polyzing_app::lock::{InstanceLock, LockError};
use polyzing_core::clock::SystemClock;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store_sqlite::migrate::{self, MIGRATIONS, Migration};
use polyzing_store_sqlite::read_pool::EngineReader;
use polyzing_store_sqlite::store::SqliteStore;

use super::backup::{announce, exists, write};
use super::config::{load, report, say};
use crate::cli::{Exit, MigrateMode};

/// Applies or lists pending migrations.
pub async fn run(env: Env, mode: MigrateMode) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    match mode {
        MigrateMode::Check => check(&cfg).await,
        MigrateMode::Apply => apply(&cfg).await,
    }
}

async fn check(cfg: &Config) -> Exit {
    match pending(&cfg.core.database_path()).await {
        Ok(pending) => say(&listed(&pending)),
        Err(error) => {
            report(&format_args!("cannot read the applied migrations: {error}"));
            Exit::Failure
        }
    }
}

async fn apply(cfg: &Config) -> Exit {
    let _lock = match lock(&cfg.core.data_dir).await {
        Ok(lock) => lock,
        Err(error) => {
            report(&held(&error));
            return Exit::Failure;
        }
    };
    let database = cfg.core.database_path();
    match exists(&database).await {
        Ok(true) => {}
        Ok(false) => {
            return say(&format!(
                "There is no database at {} yet: polyzing serve creates and migrates it.",
                database.display()
            ));
        }
        Err(error) => {
            report(&format_args!("{}: {error}", database.display()));
            return Exit::Failure;
        }
    }
    let pending = match pending(&database).await {
        Ok(pending) if pending.is_empty() => return say(&listed(&pending)),
        Ok(pending) => pending,
        Err(error) => {
            report(&format_args!("cannot read the applied migrations: {error}"));
            return Exit::Failure;
        }
    };
    match write(&cfg.core).await {
        Ok(backup) => {
            if announce(&cfg.core, &backup) != Exit::Success {
                return Exit::Failure;
            }
        }
        Err(error) => {
            report(&format_args!(
                "nothing was migrated: the backup before migrating failed: {error}"
            ));
            return Exit::Failure;
        }
    }
    let migrated = match SqliteStore::open(&database, Arc::new(SystemClock)).await {
        Ok(store) => store.close().await,
        Err(error) => Err(error),
    };
    match migrated {
        Ok(()) => {
            let names: Vec<&str> = pending.iter().map(|migration| migration.name).collect();
            say(&format!("Applied: {}", names.join(", ")))
        }
        Err(error) => {
            report(&format_args!("migrating failed: {error}"));
            Exit::Failure
        }
    }
}

/// The pending migrations, one a line, or that there are none.
fn listed(pending: &[&Migration]) -> String {
    if pending.is_empty() {
        return "no pending migrations".to_owned();
    }
    let mut text = String::from("pending migrations:");
    for migration in pending {
        text.push_str("\n  ");
        text.push_str(migration.name);
    }
    text
}

/// The written migrations the database at `database` has not applied, in order; every written
/// one when there is no database yet. Zero-byte stubs are never pending. Reads only.
///
/// # Errors
///
/// [`StoreError::Backend`] when the database cannot be read, its history does not match this
/// build, or it is not in WAL.
pub(crate) async fn pending(database: &Path) -> StoreResult<Vec<&'static Migration>> {
    if !exists(database)
        .await
        .map_err(|error| StoreError::Backend(error.into()))?
    {
        return Ok(MIGRATIONS
            .iter()
            .filter(|migration| !migration.is_stub())
            .collect());
    }
    let database = database.to_owned();
    let reader = tokio::task::spawn_blocking(move || EngineReader::open(&database))
        .await
        .map_err(|error| StoreError::Backend(error.into()))??;
    reader
        .with(|tx| Ok(migrate::pending(tx, MIGRATIONS)))
        .await?
        .map_err(|error| StoreError::Backend(error.into()))
}

/// Takes the instance lock of `data_dir` without waiting.
///
/// # Errors
///
/// [`LockError::Held`] while `serve` or another write command holds it.
pub(crate) async fn lock(data_dir: &Path) -> Result<InstanceLock, LockError> {
    let dir = data_dir.to_owned();
    tokio::task::spawn_blocking(move || InstanceLock::acquire(&dir))
        .await
        .map_err(|error| LockError::Io {
            path: data_dir.to_owned(),
            source: std::io::Error::other(error),
        })?
}

/// What a refused lock is reported as.
pub(crate) fn held(error: &LockError) -> String {
    match error {
        LockError::Held { .. } => format!("{error}; stop polyzing serve first"),
        LockError::Io { .. } => error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_migrations_are_listed_one_a_line() {
        assert_eq!(listed(&[]), "no pending migrations");
        let written: Vec<&Migration> = MIGRATIONS.iter().take(2).collect();
        assert_eq!(
            listed(&written),
            format!(
                "pending migrations:\n  {}\n  {}",
                MIGRATIONS[0].name, MIGRATIONS[1].name
            )
        );
    }
}
