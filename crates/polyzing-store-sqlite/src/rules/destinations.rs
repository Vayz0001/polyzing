//! Destinations on SQLite (A §7, §10.2). The sealed config is stored as the caller sealed it and
//! the target only as its SHA-256, so the row holds no URL or secret; `config_generation` is
//! bumped when the target changes and only then (A §7.1).

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::{Action, Limits, check};
use polyzing_core::ids::{ConfigRevision, DestinationId, ScheduleId, TenantId};
use polyzing_store::auth::{AuditAction, AuditActor, AuditTarget};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::{
    ActiveDestination, DestinationPatch, DestinationStatusChange, DestinationStore, NewDestination,
    StoredDestination,
};
use polyzing_store::tenancy::TenantStatus;
use rusqlite::{Row, Transaction, ffi, params};

use super::{
    Fail, bump, control, count, found, invalid, json_at, millis_at, on_foreign_key, opt_json_at,
    opt_parsed_at, opt_uuid_at, parsed_at, to_json, u64_at, uuid_at, uuid_key,
};
use crate::auth::{audited, insert_audit};
use crate::outbox::finalize_deleted_destination;
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;

/// The stored name of a destination kind (its serde name).
const fn kind_name(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Webhook => "webhook",
        DestinationKind::DiscordWebhook => "discord_webhook",
        DestinationKind::DiscordBotChannel => "discord_bot_channel",
    }
}

/// The stored name of a destination class (its serde name).
const fn class_name(class: DestinationClass) -> &'static str {
    match class {
        DestinationClass::Human => "human",
        DestinationClass::Machine => "machine",
    }
}

/// The stored name of a destination status (its serde name).
const fn status_name(status: DestinationStatus) -> &'static str {
    match status {
        DestinationStatus::Active => "active",
        DestinationStatus::Disabled => "disabled",
        DestinationStatus::Suspended => "suspended",
    }
}

/// The value of column `idx` among `all`, by the name `name` gives each.
fn named_at<T: Copy>(
    row: &Row<'_>,
    idx: usize,
    all: &[T],
    name: fn(T) -> &'static str,
) -> rusqlite::Result<T> {
    let text: String = row.get(idx)?;
    all.iter()
        .copied()
        .find(|value| name(*value) == text)
        .ok_or_else(|| invalid(idx, format!("unknown name {text:?}")))
}

fn kind_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<DestinationKind> {
    named_at(
        row,
        idx,
        &[
            DestinationKind::Webhook,
            DestinationKind::DiscordWebhook,
            DestinationKind::DiscordBotChannel,
        ],
        kind_name,
    )
}

/// The destination class in column `idx`.
pub(super) fn class_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<DestinationClass> {
    named_at(
        row,
        idx,
        &[DestinationClass::Human, DestinationClass::Machine],
        class_name,
    )
}

fn status_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<DestinationStatus> {
    named_at(
        row,
        idx,
        &[
            DestinationStatus::Active,
            DestinationStatus::Disabled,
            DestinationStatus::Suspended,
        ],
        status_name,
    )
}

/// SHA-256 of what a destination sends to.
fn target_hash(target: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, target.as_bytes())
        .as_ref()
        .to_vec()
}

/// A digest cadence in stored milliseconds.
fn cadence_millis(every: Option<Duration>) -> rusqlite::Result<Option<i64>> {
    every
        .map(|every| {
            i64::try_from(every.as_millis())
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
        })
        .transpose()
}

/// The columns [`destination_row`] reads, and then the target's hash.
const DESTINATION_COLUMNS: &str = "id, kind, class, name, auto_route, config_enc,
    config_generation, status, status_reason, mentions_json, digest_every_ms, digest_max_items,
    default_format_json, quiet_schedule_id, created_at, target_hash";

/// A row of [`DESTINATION_COLUMNS`].
fn destination_row(row: &Row<'_>) -> rusqlite::Result<StoredDestination> {
    let digest_every = row
        .get::<_, Option<i64>>(10)?
        .map(|millis| {
            u64::try_from(millis)
                .map(Duration::from_millis)
                .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(10, millis))
        })
        .transpose()?;
    let digest_max_items = row
        .get::<_, Option<u32>>(11)?
        .map(|items| {
            NonZeroU32::new(items).ok_or(rusqlite::Error::IntegralValueOutOfRange(
                11,
                i64::from(items),
            ))
        })
        .transpose()?;
    Ok(StoredDestination {
        id: DestinationId::from_uuid(uuid_at(row, 0)?),
        kind: kind_at(row, 1)?,
        class: class_at(row, 2)?,
        name: parsed_at(row, 3)?,
        auto_route: row.get(4)?,
        config_enc: row.get(5)?,
        config_generation: u64_at(row, 6)?,
        status: status_at(row, 7)?,
        status_reason: opt_parsed_at(row, 8)?,
        mentions: json_at(row, 9)?,
        digest_every,
        digest_max_items,
        default_format: opt_json_at(row, 12)?,
        quiet_schedule: opt_uuid_at(row, 13)?.map(ScheduleId::from_uuid),
        created_at: millis_at(row, 14)?,
    })
}

/// The tenant's destinations, oldest first, or only `id`.
pub(super) fn read_destinations(
    tx: &Transaction<'_>,
    tenant: TenantId,
    id: Option<DestinationId>,
) -> rusqlite::Result<Vec<StoredDestination>> {
    let mut rows = tx.prepare(&format!(
        "SELECT {DESTINATION_COLUMNS} FROM destinations
         WHERE tenant_id = ?1 AND (?2 IS NULL OR id = ?2) ORDER BY created_at, id"
    ))?;
    rows.query_map(
        (tenant_key(tenant), id.map(|id| uuid_key(id.as_uuid()))),
        destination_row,
    )?
    .collect()
}

/// A failed destination insert: an id another destination (of any tenant) already has is
/// `Conflict`, a quiet schedule that is not the tenant's is `NotFound`. The job's savepoint rolls
/// back with it, the revision bump included.
fn insert_error(error: rusqlite::Error) -> Fail {
    match error.sqlite_error().map(|error| error.extended_code) {
        Some(ffi::SQLITE_CONSTRAINT_PRIMARYKEY | ffi::SQLITE_CONSTRAINT_UNIQUE) => {
            Fail::Store(StoreError::Conflict)
        }
        Some(ffi::SQLITE_CONSTRAINT_FOREIGNKEY) => Fail::Store(StoreError::NotFound),
        _ => Fail::Sqlite(error),
    }
}

/// What [`write_patch`] did: the destination as the write left it, and whether its target
/// changed.
struct Patched {
    written: StoredDestination,
    retargeted: bool,
}

/// Writes `patch` to the tenant's destination `id` in `tx`, bumping `config_generation` when the
/// target changes: `NotFound` when the tenant has no such destination, or the patch names a quiet
/// schedule that is not the tenant's.
fn write_patch(
    tx: &Transaction<'_>,
    tenant: TenantId,
    id: DestinationId,
    patch: DestinationPatch,
    now: UtcMillis,
) -> Result<Patched, Fail> {
    let (current, stored_hash) = tx
        .query_row(
            &format!(
                "SELECT {DESTINATION_COLUMNS} FROM destinations
                 WHERE tenant_id = ?1 AND id = ?2"
            ),
            (tenant_key(tenant), uuid_key(id.as_uuid())),
            |row| Ok((destination_row(row)?, row.get::<_, Vec<u8>>(15)?)),
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Fail::Store(StoreError::NotFound),
            error => Fail::Sqlite(error),
        })?;
    let (config_enc, hash) = match patch.config {
        Some(config) => (config.sealed, target_hash(&config.target)),
        None => (current.config_enc, stored_hash.clone()),
    };
    let retargeted = hash != stored_hash;
    let generation = if retargeted {
        current
            .config_generation
            .checked_add(1)
            .ok_or(Fail::Store(StoreError::Conflict))?
    } else {
        current.config_generation
    };
    let default_format = patch.default_format.unwrap_or(current.default_format);
    let updated = tx.execute(
        "UPDATE destinations SET name = ?3, class = ?4, auto_route = ?5, config_enc = ?6,
             target_hash = ?7, config_generation = ?8, mentions_json = ?9,
             digest_every_ms = ?10, digest_max_items = ?11, default_format_json = ?12,
             quiet_schedule_id = ?13, updated_at = ?14
         WHERE tenant_id = ?1 AND id = ?2",
        params![
            tenant_key(tenant),
            uuid_key(id.as_uuid()),
            patch.name.unwrap_or(current.name).as_str(),
            class_name(patch.class.unwrap_or(current.class)),
            patch.auto_route.unwrap_or(current.auto_route),
            config_enc,
            hash,
            i64::try_from(generation).map_err(|_| Fail::Store(StoreError::Conflict))?,
            to_json(&patch.mentions.unwrap_or(current.mentions))?,
            cadence_millis(patch.digest_every.unwrap_or(current.digest_every))?,
            patch
                .digest_max_items
                .unwrap_or(current.digest_max_items)
                .map(NonZeroU32::get),
            default_format.as_ref().map(to_json).transpose()?,
            patch
                .quiet_schedule
                .unwrap_or(current.quiet_schedule)
                .map(|schedule| uuid_key(schedule.as_uuid())),
            now.as_millis(),
        ],
    );
    found(on_foreign_key(updated, StoreError::NotFound)?)?;
    let written = read_destinations(tx, tenant, Some(id))?
        .pop()
        .ok_or(Fail::Store(StoreError::NotFound))?;
    Ok(Patched {
        written,
        retargeted,
    })
}

/// Appends `actor`'s `action` on the tenant's destination `id` to the audit log in `tx`: ids and
/// the action only.
fn audit(
    tx: &Transaction<'_>,
    tenant: TenantId,
    actor: AuditActor,
    action: AuditAction,
    id: DestinationId,
    now: UtcMillis,
) -> Result<(), Fail> {
    let entry = audited(actor, action, AuditTarget::Destination(id), now);
    insert_audit(tx, tenant, &entry)?;
    Ok(())
}

impl DestinationStore for SqliteStore {
    async fn create_destination(
        &self,
        tenant: TenantId,
        destination: &NewDestination,
        limits: &Limits,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(DestinationId, ConfigRevision)> {
        let new = destination.clone();
        let limits = limits.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            // A reused id is the caller's mistake whatever the plan allows, so it is refused
            // before the limits are checked.
            let taken = count(
                tx,
                "SELECT count(*) FROM destinations WHERE id = ?1",
                [uuid_key(new.id.as_uuid())],
            )?;
            if taken > 0 {
                return Err(Fail::Store(StoreError::Conflict));
            }
            let existing = count(
                tx,
                "SELECT count(*) FROM destinations WHERE tenant_id = ?1",
                [tenant_key(tenant)],
            )?;
            check(
                &limits,
                Action::AddDestination {
                    kind: new.kind,
                    existing,
                },
            )?;
            let id = new.id;
            let inserted = tx.execute(
                "INSERT INTO destinations (tenant_id, id, kind, class, name, auto_route, config_enc,
                     target_hash, config_generation, status, mentions_json, digest_every_ms,
                     digest_max_items, default_format_json, quiet_schedule_id, created_at,
                     updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
                params![
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    kind_name(new.kind),
                    class_name(new.class),
                    new.name.as_str(),
                    new.auto_route,
                    new.config.sealed,
                    target_hash(&new.config.target),
                    status_name(DestinationStatus::Active),
                    to_json(&new.mentions)?,
                    cadence_millis(new.digest_every)?,
                    new.digest_max_items.map(NonZeroU32::get),
                    new.default_format.as_ref().map(to_json).transpose()?,
                    new.quiet_schedule.map(|schedule| uuid_key(schedule.as_uuid())),
                    now.as_millis(),
                ],
            );
            inserted.map_err(insert_error)?;
            audit(tx, tenant, actor, AuditAction::DestinationCreated, id, now)?;
            Ok((id, revision))
        })
        .await
    }

    async fn update_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(ConfigRevision, StoredDestination)> {
        let patch = patch.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let patched = write_patch(tx, tenant, id, patch, now)?;
            audit(tx, tenant, actor, AuditAction::DestinationChanged, id, now)?;
            Ok((revision, patched.written))
        })
        .await
    }

    async fn rotate_destination_secret(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(ConfigRevision, StoredDestination)> {
        if patch.config.is_none() {
            return Err(StoreError::Conflict);
        }
        let besides_secret = DestinationPatch {
            config: None,
            ..patch.clone()
        } != DestinationPatch::default();
        let patch = patch.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let patched = write_patch(tx, tenant, id, patch, now)?;
            audit(
                tx,
                tenant,
                actor,
                AuditAction::DestinationSecretRotated,
                id,
                now,
            )?;
            if besides_secret || patched.retargeted {
                audit(tx, tenant, actor, AuditAction::DestinationChanged, id, now)?;
            }
            Ok((revision, patched.written))
        })
        .await
    }

    async fn set_destination_status(
        &self,
        tenant: TenantId,
        id: DestinationId,
        change: &DestinationStatusChange,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let change = change.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            if change.status == DestinationStatus::Active {
                // Turned back on, it counts failed attempts afresh (A §7.3), in the transaction
                // that turns it on; the activation epoch bumped below keeps the outcomes of
                // requests authorized before out of the new streak.
                tx.execute(
                    "DELETE FROM delivery_failure_streaks WHERE tenant_id = ?1 AND destination_id = ?2
                       AND EXISTS (SELECT 1 FROM destinations WHERE tenant_id = ?1 AND id = ?2
                                     AND status <> ?3)",
                    (
                        tenant_key(tenant),
                        uuid_key(id.as_uuid()),
                        status_name(DestinationStatus::Active),
                    ),
                )?;
            }
            found(tx.execute(
                "UPDATE destinations SET status = ?3, status_reason = ?4, updated_at = ?5,
                     activation_epoch = activation_epoch + (status <> ?6 AND ?3 = ?6)
                 WHERE tenant_id = ?1 AND id = ?2",
                (
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    status_name(change.status),
                    change.reason.as_ref().map(|reason| reason.as_str()),
                    now.as_millis(),
                    status_name(DestinationStatus::Active),
                ),
            )?)?;
            audit(tx, tenant, actor, AuditAction::DestinationStatusChanged, id, now)?;
            Ok(revision)
        })
        .await
    }

    async fn delete_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            found(tx.execute(
                "DELETE FROM destinations WHERE tenant_id = ?1 AND id = ?2",
                (tenant_key(tenant), uuid_key(id.as_uuid())),
            )?)?;
            // In the same transaction: it invalidates every outstanding lease on the destination's
            // rows, so no new request starts; a request already in flight cannot be recalled.
            finalize_deleted_destination(tx, tenant, id, now)?;
            audit(tx, tenant, actor, AuditAction::DestinationDeleted, id, now)?;
            Ok(revision)
        })
        .await
    }

    async fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> StoreResult<Option<StoredDestination>> {
        self.reads()
            .with(move |tx| Ok(read_destinations(tx, tenant, Some(id))?.pop()))
            .await
    }

    async fn destinations(&self, tenant: TenantId) -> StoreResult<Vec<StoredDestination>> {
        self.reads()
            .with(move |tx| read_destinations(tx, tenant, None))
            .await
    }

    async fn active_destinations(&self) -> StoreResult<Vec<ActiveDestination>> {
        self.reads()
            .with(|tx| {
                let mut rows = tx.prepare(
                    "SELECT d.tenant_id, d.id, d.kind FROM destinations d
                     JOIN tenants t ON t.id = d.tenant_id
                     WHERE t.status = ?1 AND d.status = ?2
                     ORDER BY d.created_at, d.id",
                )?;
                rows.query_map(
                    (
                        TenantStatus::Active.as_str(),
                        status_name(DestinationStatus::Active),
                    ),
                    |row| {
                        Ok(ActiveDestination {
                            tenant: TenantId::from_uuid(uuid_at(row, 0)?),
                            id: DestinationId::from_uuid(uuid_at(row, 1)?),
                            kind: kind_at(row, 2)?,
                        })
                    },
                )?
                .collect()
            })
            .await
    }
}
