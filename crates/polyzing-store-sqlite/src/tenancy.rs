//! Tenants on SQLite: migration 0001 and `TenantStore` on `SqliteStore`.
//!
//! A tenant id is stored as its UUID's 16 bytes. Writes go through the writer's control lane;
//! reads through the read pool.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, TenantId};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStatus, TenantStore, UnknownTenantStatus};
use rusqlite::types::Type;
use rusqlite::{OptionalExtension, Row, Transaction, ffi};
use uuid::Uuid;

use crate::batch::TxError;
use crate::store::{SqliteStore, store_error};
use crate::writer::WriteLane;

pub(crate) const TENANT_COLUMNS: &str = "id, slug, status, config_revision, created_at";

/// Bumps the tenant's config revision inside `tx` and returns the new value. Every save of
/// rules, lists, destinations, mutes, schedules or tenant settings calls it in its own
/// transaction (A §6.3 step 1).
///
/// # Errors
///
/// [`TxError::Sqlite`]: `QueryReturnedNoRows` for an unknown tenant, or any SQLite error.
pub fn bump_config_revision(
    tx: &Transaction<'_>,
    tenant: TenantId,
) -> Result<ConfigRevision, TxError> {
    let revision = tx.query_row(
        "UPDATE tenants SET config_revision = config_revision + 1 WHERE id = ?1
         RETURNING config_revision",
        [tenant_key(tenant)],
        |row| revision_at(row, 0),
    )?;
    Ok(revision)
}

/// The stored form of a tenant id.
pub(crate) const fn tenant_key(tenant: TenantId) -> [u8; 16] {
    *tenant.as_uuid().as_bytes()
}

fn revision_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<ConfigRevision> {
    let stored: i64 = row.get(idx)?;
    u64::try_from(stored)
        .map(ConfigRevision::new)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(idx, stored))
}

/// A row of `TENANT_COLUMNS`.
pub(crate) fn tenant_row(row: &Row<'_>) -> rusqlite::Result<Tenant> {
    let invalid = |idx, error: Box<dyn std::error::Error + Send + Sync>| {
        rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, error)
    };
    let slug: String = row.get(1)?;
    let status: String = row.get(2)?;
    Ok(Tenant {
        id: TenantId::from_uuid(Uuid::from_bytes(row.get(0)?)),
        slug: TenantSlug::new(&slug).map_err(|error| invalid(1, error.into()))?,
        status: status
            .parse()
            .map_err(|error: UnknownTenantStatus| invalid(2, error.into()))?,
        config_revision: revision_at(row, 3)?,
        created_at: UtcMillis::from_millis(row.get(4)?),
    })
}

/// Inserts an active tenant at revision 0; `StoreError::Conflict` when the slug is taken.
fn insert_tenant(tx: &Transaction<'_>, slug: &str, now: UtcMillis) -> StoreResult<TenantId> {
    let id = TenantId::new(now);
    let inserted = tx.execute(
        "INSERT INTO tenants (id, slug, status, config_revision, created_at)
         VALUES (?1, ?2, ?3, 0, ?4)",
        (
            tenant_key(id),
            slug,
            TenantStatus::Active.as_str(),
            now.as_millis(),
        ),
    );
    match inserted {
        Ok(_) => Ok(id),
        Err(error)
            if error.sqlite_error().map(|e| e.extended_code)
                == Some(ffi::SQLITE_CONSTRAINT_UNIQUE) =>
        {
            Err(StoreError::Conflict)
        }
        Err(error) => Err(store_error(error)),
    }
}

fn ensure_default(tx: &Transaction<'_>, now: UtcMillis) -> StoreResult<TenantId> {
    let existing: Option<[u8; 16]> = tx
        .query_row(
            "SELECT default_tenant_id FROM instance WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(store_error)?;
    if let Some(id) = existing {
        return Ok(TenantId::from_uuid(Uuid::from_bytes(id)));
    }
    let id = insert_tenant(tx, TenantSlug::DEFAULT, now)?;
    tx.execute(
        "INSERT INTO instance (id, default_tenant_id, created_at) VALUES (1, ?1, ?2)",
        (tenant_key(id), now.as_millis()),
    )
    .map_err(store_error)?;
    Ok(id)
}

impl TenantStore for SqliteStore {
    async fn ensure_default_tenant(&self, now: UtcMillis) -> StoreResult<TenantId> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| ensure_default(tx, now))
            .await
    }

    async fn create_tenant(&self, slug: &TenantSlug, now: UtcMillis) -> StoreResult<TenantId> {
        let slug = slug.as_str().to_owned();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                insert_tenant(tx, &slug, now)
            })
            .await
    }

    async fn tenant(&self, tenant: TenantId) -> StoreResult<Option<Tenant>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    &format!("SELECT {TENANT_COLUMNS} FROM tenants WHERE id = ?1"),
                    [tenant_key(tenant)],
                    tenant_row,
                )
                .optional()
            })
            .await
    }

    async fn tenants(&self) -> StoreResult<Vec<Tenant>> {
        self.reads()
            .with(|tx| {
                let mut rows = tx.prepare(&format!(
                    "SELECT {TENANT_COLUMNS} FROM tenants ORDER BY created_at, id"
                ))?;
                rows.query_map([], tenant_row)?.collect()
            })
            .await
    }

    async fn config_revision(&self, tenant: TenantId) -> StoreResult<ConfigRevision> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT config_revision FROM tenants WHERE id = ?1",
                    [tenant_key(tenant)],
                    |row| revision_at(row, 0),
                )
                .optional()
            })
            .await?
            .ok_or(StoreError::NotFound)
    }
}
