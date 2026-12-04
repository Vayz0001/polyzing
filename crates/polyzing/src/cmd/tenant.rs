//! `polyzing tenant export|delete`: an allowlisted export, secrets masked, and deletion with the
//! pruner's last-reference rule (A §10.7, milestone 3).
//!
//! `tenant export <slug>` writes the tenant's export (`polyzing_store::export`) to stdout as one
//! JSON document; nothing else goes to stdout. `tenant delete <slug> --yes` deletes every row of
//! the tenant in one writer transaction, then prunes the public facts no alert references any
//! more; without `--yes` it is refused. Both take the instance lock, so they refuse while `serve`
//! runs, and refuse while migrations are pending, since opening the store would apply them. The
//! default tenant, which self-host serves, cannot be deleted. Deleted rows stay readable in the
//! database's free pages until SQLite reuses them, and in backups written before the deletion
//! until those are rotated out; the command says so.
//!
//! Frozen by U00b3: the signatures below and `BUILT`.

use std::sync::Arc;

use polyzing_app::config::Env;
use polyzing_app::config::core::CoreConfig;
use polyzing_app::lock::InstanceLock;
use polyzing_app::start::backups::{exists, pending_locked};
use polyzing_core::clock::SystemClock;
use polyzing_core::ids::TenantId;
use polyzing_store::error::StoreError;
use polyzing_store::export::{EraseError, TenantDataStore as _, erase_tenant};
use polyzing_store::retention::PRUNE_BATCH;
use polyzing_store::tenancy::{TenantSlug, TenantStore as _};
use polyzing_store_sqlite::store::SqliteStore;

use super::config::{load, report, say};
use super::migrate::{held, lock};
use crate::cli::{Exit, UsageError};

/// Whether `tenant` is built: until then the command line refuses it as not built rather than
/// running a stub. U24b sets it when it fills this module.
pub const BUILT: bool = true;

/// A `tenant` subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantCommand {
    /// `tenant export`.
    Export(TenantExport),
    /// `tenant delete`.
    Delete(TenantDelete),
}

/// The options of `tenant export`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantExport {
    /// The tenant to export.
    pub slug: TenantSlug,
}

/// The options of `tenant delete`: only a command line that confirmed with `--yes` makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantDelete {
    /// The tenant to delete.
    pub slug: TenantSlug,
}

/// The flag that confirms a deletion.
const CONFIRM: &str = "--yes";

/// Where a deleted tenant's rows can still be read.
const REMNANTS: &str = "Deleted rows stay in the database's free pages until SQLite reuses them, \
     and in backups written before now until they are rotated out.";

/// What `tenant delete` without its confirmation is told.
const CONFIRM_HELP: &str = "--yes, to confirm deleting every row of the tenant (deleted rows stay \
     in the database's free pages until reused, and in earlier backups until rotated out)";

/// Parses the arguments after `tenant`: `export <slug>` or `delete <slug> --yes`.
///
/// # Errors
///
/// [`UsageError`] for anything else.
pub fn parse(args: &[String]) -> Result<TenantCommand, UsageError> {
    let Some((command, rest)) = args.split_first() else {
        return Err(UsageError::Missing("a tenant command: export or delete"));
    };
    let Some((slug, flags)) = rest.split_first() else {
        return Err(UsageError::Missing("the tenant's slug"));
    };
    let slug = TenantSlug::new(slug).map_err(|_| UsageError::Unexpected(slug.clone()))?;
    match (command.as_str(), flags) {
        ("export", []) => Ok(TenantCommand::Export(TenantExport { slug })),
        ("delete", []) => Err(UsageError::Missing(CONFIRM_HELP)),
        ("delete", [flag]) if flag == CONFIRM => Ok(TenantCommand::Delete(TenantDelete { slug })),
        ("export" | "delete", [extra, ..]) => Err(UsageError::Unexpected(extra.clone())),
        (other, _) => Err(UsageError::Unknown(format!("tenant {other}"))),
    }
}

/// Runs `command`.
pub async fn run(env: Env, command: TenantCommand) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    let lock = match lock(&cfg.core.data_dir).await {
        Ok(lock) => lock,
        Err(error) => {
            report(&held(&error));
            return Exit::Failure;
        }
    };
    let outcome = match open(&cfg.core, &lock).await {
        Ok(store) => {
            let done = match &command {
                TenantCommand::Export(options) => export(&store, &options.slug).await,
                TenantCommand::Delete(options) => delete(&store, &options.slug).await,
            };
            let closed = store
                .close()
                .await
                .map_err(|error| format!("closing the database: {error}"));
            done.and_then(|text| closed.map(|()| text))
        }
        Err(reason) => Err(reason),
    };
    drop(lock);
    match outcome {
        Ok(text) => say(&text),
        Err(reason) => {
            report(&reason);
            Exit::Failure
        }
    }
}

/// Opens the store, which must exist and have no pending migration. The caller holds the
/// instance lock.
async fn open(core: &CoreConfig, lock: &InstanceLock) -> Result<SqliteStore, String> {
    let database = core.database_path();
    let found = exists(&database)
        .await
        .map_err(|error| format!("{}: {error}", database.display()))?;
    if !found {
        return Err(format!(
            "there is no database at {} yet, so there is no tenant",
            database.display()
        ));
    }
    let pending = pending_locked(&database, lock)
        .await
        .map_err(|error| format!("cannot read the applied migrations: {error}"))?;
    if !pending.is_empty() {
        return Err("migrations are pending; run polyzing migrate first".to_owned());
    }
    SqliteStore::open(&database, Arc::new(SystemClock))
        .await
        .map_err(|error| format!("opening the database: {error}"))
}

/// The id of the tenant `slug` names.
async fn find(store: &SqliteStore, slug: &TenantSlug) -> Result<TenantId, String> {
    store
        .tenants()
        .await
        .map_err(|error| format!("reading the tenants: {error}"))?
        .into_iter()
        .find(|tenant| tenant.slug == *slug)
        .map(|tenant| tenant.id)
        .ok_or_else(|| format!("there is no tenant {slug}"))
}

/// The tenant's export as pretty-printed JSON.
async fn export(store: &SqliteStore, slug: &TenantSlug) -> Result<String, String> {
    let tenant = find(store, slug).await?;
    let exported = store
        .export_tenant(tenant)
        .await
        .map_err(|error| format!("exporting tenant {slug}: {error}"))?
        .ok_or_else(|| format!("there is no tenant {slug}"))?;
    serde_json::to_string_pretty(&exported.to_json())
        .map_err(|error| format!("writing the export of tenant {slug}: {error}"))
}

/// Deletes the tenant and prunes the public facts no alert references any more; what was done.
async fn delete(store: &SqliteStore, slug: &TenantSlug) -> Result<String, String> {
    let tenant = find(store, slug).await?;
    match erase_tenant(store, tenant, PRUNE_BATCH).await {
        Ok(pruned) => Ok(format!(
            "Deleted tenant {slug} and every row it owned; {pruned} public fact(s) no alert \
             references any more were pruned. {REMNANTS}"
        )),
        Err(EraseError::NotDeleted(StoreError::Conflict)) => Err(format!(
            "tenant {slug} is the default tenant, which this instance serves; it cannot be deleted"
        )),
        Err(EraseError::NotDeleted(StoreError::NotFound)) => {
            Err(format!("there is no tenant {slug}"))
        }
        Err(EraseError::NotDeleted(error)) => {
            Err(format!("tenant {slug} was not deleted: {error}"))
        }
        // The deletion committed: say so, so nobody takes the tenant for still present.
        Err(EraseError::Cleanup(error)) => Err(format!(
            "tenant {slug} was deleted, every row it owned with it; cleanup of public facts \
             failed: {error}. The regular pruner removes them once they pass the public-facts \
             retention period."
        )),
    }
}
