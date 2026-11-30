//! Quiet-hours schedules and tenant settings on SQLite (A §7.7, §8.1). A schedule in use by a
//! destination or as the tenant default cannot be deleted; settings name only the tenant's own
//! destination and schedule.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, DestinationId, ScheduleId, TenantId};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::{
    NewSchedule, ScheduleStore, StoredSchedule, TenantSettings, TenantSettingsPatch,
    TenantSettingsStore,
};
use rusqlite::{OptionalExtension, Transaction};

use super::{
    Fail, bump, control, found, json_at, millis_at, on_foreign_key, opt_uuid_at, parsed_at,
    to_json, uuid_at, uuid_key,
};
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;

/// The tenant's schedules, oldest first, or only `id`.
pub(super) fn read_schedules(
    tx: &Transaction<'_>,
    tenant: TenantId,
    id: Option<ScheduleId>,
) -> rusqlite::Result<Vec<StoredSchedule>> {
    let mut rows = tx.prepare(
        "SELECT id, name, schedule_json, created_at FROM schedules
         WHERE tenant_id = ?1 AND (?2 IS NULL OR id = ?2) ORDER BY created_at, id",
    )?;
    rows.query_map(
        (tenant_key(tenant), id.map(|id| uuid_key(id.as_uuid()))),
        |row| {
            Ok(StoredSchedule {
                id: ScheduleId::from_uuid(uuid_at(row, 0)?),
                name: parsed_at(row, 1)?,
                schedule: json_at(row, 2)?,
                created_at: millis_at(row, 3)?,
            })
        },
    )?
    .collect()
}

/// The tenant's settings, or `None` for an unknown tenant.
pub(super) fn read_settings(
    tx: &Transaction<'_>,
    tenant: TenantId,
) -> rusqlite::Result<Option<TenantSettings>> {
    tx.query_row(
        "SELECT ops_destination_id, default_quiet_schedule_id FROM tenants WHERE id = ?1",
        [tenant_key(tenant)],
        |row| {
            Ok(TenantSettings {
                ops_destination: opt_uuid_at(row, 0)?.map(DestinationId::from_uuid),
                default_quiet_schedule: opt_uuid_at(row, 1)?.map(ScheduleId::from_uuid),
            })
        },
    )
    .optional()
}

/// Whether the tenant has the row `id` in `table`.
fn owns(tx: &Transaction<'_>, table: &str, tenant: TenantId, id: [u8; 16]) -> Result<bool, Fail> {
    Ok(tx.query_row(
        &format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE tenant_id = ?1 AND id = ?2)"),
        (tenant_key(tenant), id),
        |row| row.get(0),
    )?)
}

impl ScheduleStore for SqliteStore {
    async fn create_schedule(
        &self,
        tenant: TenantId,
        schedule: &NewSchedule,
        now: UtcMillis,
    ) -> StoreResult<(ScheduleId, ConfigRevision)> {
        let schedule = schedule.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let id = ScheduleId::new(now);
            tx.execute(
                "INSERT INTO schedules (tenant_id, id, name, schedule_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                (
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    schedule.name.as_str(),
                    to_json(&schedule.schedule)?,
                    now.as_millis(),
                ),
            )?;
            Ok((id, revision))
        })
        .await
    }

    async fn update_schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
        schedule: &NewSchedule,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let schedule = schedule.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            found(tx.execute(
                "UPDATE schedules SET name = ?3, schedule_json = ?4, updated_at = ?5
                 WHERE tenant_id = ?1 AND id = ?2",
                (
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    schedule.name.as_str(),
                    to_json(&schedule.schedule)?,
                    now.as_millis(),
                ),
            )?)?;
            Ok(revision)
        })
        .await
    }

    async fn delete_schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
        _now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let deleted = tx.execute(
                "DELETE FROM schedules WHERE tenant_id = ?1 AND id = ?2",
                (tenant_key(tenant), uuid_key(id.as_uuid())),
            );
            found(on_foreign_key(deleted, StoreError::Conflict)?)?;
            Ok(revision)
        })
        .await
    }

    async fn schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
    ) -> StoreResult<Option<StoredSchedule>> {
        self.reads()
            .with(move |tx| Ok(read_schedules(tx, tenant, Some(id))?.pop()))
            .await
    }

    async fn schedules(&self, tenant: TenantId) -> StoreResult<Vec<StoredSchedule>> {
        self.reads()
            .with(move |tx| read_schedules(tx, tenant, None))
            .await
    }
}

impl TenantSettingsStore for SqliteStore {
    async fn tenant_settings(&self, tenant: TenantId) -> StoreResult<TenantSettings> {
        self.reads()
            .with(move |tx| read_settings(tx, tenant))
            .await?
            .ok_or(StoreError::NotFound)
    }

    async fn update_tenant_settings(
        &self,
        tenant: TenantId,
        patch: &TenantSettingsPatch,
        _now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let patch = patch.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let ops = patch
                .ops_destination
                .map(|ops| ops.map(|id| uuid_key(id.as_uuid())));
            let quiet = patch
                .default_quiet_schedule
                .map(|quiet| quiet.map(|id| uuid_key(id.as_uuid())));
            let foreign = matches!(ops, Some(Some(id)) if !owns(tx, "destinations", tenant, id)?)
                || matches!(quiet, Some(Some(id)) if !owns(tx, "schedules", tenant, id)?);
            if foreign {
                return Err(Fail::Store(StoreError::NotFound));
            }
            tx.execute(
                "UPDATE tenants SET
                     ops_destination_id = CASE WHEN ?2 THEN ?3 ELSE ops_destination_id END,
                     default_quiet_schedule_id =
                         CASE WHEN ?4 THEN ?5 ELSE default_quiet_schedule_id END
                 WHERE id = ?1",
                (
                    tenant_key(tenant),
                    ops.is_some(),
                    ops.flatten(),
                    quiet.is_some(),
                    quiet.flatten(),
                ),
            )?;
            Ok(revision)
        })
        .await
    }
}
