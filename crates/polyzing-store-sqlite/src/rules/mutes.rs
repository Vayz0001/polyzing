//! Mutes on SQLite (A §6.1). A mute targets every Human route or one of the tenant's
//! destinations, and is deleted with that destination.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, DestinationId, MuteId, TenantId};
use polyzing_core::rules::ast::{MuteBody, MuteTarget};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::{MuteStore, StoredMute};
use rusqlite::Transaction;

use super::{
    bump, control, found, json_at, millis_at, on_foreign_key, opt_millis_at, opt_uuid_at,
    parsed_at, to_json, uuid_at, uuid_key,
};
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;

/// The tenant's mutes, oldest first; with `now`, only those that have not expired at it (a
/// mute applies while `now` is before its `expires_at`).
pub(super) fn read_mutes(
    tx: &Transaction<'_>,
    tenant: TenantId,
    now: Option<UtcMillis>,
) -> rusqlite::Result<Vec<StoredMute>> {
    let mut rows = tx.prepare(
        "SELECT id, subject_json, target_destination_id, spare_at, expires_at, created_at
         FROM mutes
         WHERE tenant_id = ?1 AND (?2 IS NULL OR expires_at IS NULL OR expires_at > ?2)
         ORDER BY created_at, id",
    )?;
    rows.query_map((tenant_key(tenant), now.map(UtcMillis::as_millis)), |row| {
        let target = opt_uuid_at(row, 2)?.map_or(MuteTarget::Human, |destination| {
            MuteTarget::Destination(DestinationId::from_uuid(destination))
        });
        Ok(StoredMute {
            id: MuteId::from_uuid(uuid_at(row, 0)?),
            body: MuteBody {
                subject: json_at(row, 1)?,
                target,
                spare_at: parsed_at(row, 3)?,
                expires_at: opt_millis_at(row, 4)?,
            },
            created_at: millis_at(row, 5)?,
        })
    })?
    .collect()
}

impl MuteStore for SqliteStore {
    async fn create_mute(
        &self,
        tenant: TenantId,
        mute: &MuteBody,
        now: UtcMillis,
    ) -> StoreResult<(MuteId, ConfigRevision)> {
        let mute = mute.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let id = MuteId::new(now);
            let target = match mute.target {
                MuteTarget::Human => None,
                MuteTarget::Destination(destination) => Some(uuid_key(destination.as_uuid())),
            };
            let inserted = tx.execute(
                "INSERT INTO mutes (tenant_id, id, subject_json, target_destination_id, spare_at,
                     expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    to_json(&mute.subject)?,
                    target,
                    mute.spare_at.as_str(),
                    mute.expires_at.map(UtcMillis::as_millis),
                    now.as_millis(),
                ),
            );
            on_foreign_key(inserted, StoreError::NotFound)?;
            Ok((id, revision))
        })
        .await
    }

    async fn delete_mute(
        &self,
        tenant: TenantId,
        id: MuteId,
        _now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            found(tx.execute(
                "DELETE FROM mutes WHERE tenant_id = ?1 AND id = ?2",
                (tenant_key(tenant), uuid_key(id.as_uuid())),
            )?)?;
            Ok(revision)
        })
        .await
    }

    async fn mutes(&self, tenant: TenantId, now: UtcMillis) -> StoreResult<Vec<StoredMute>> {
        self.reads()
            .with(move |tx| read_mutes(tx, tenant, Some(now)))
            .await
    }
}
