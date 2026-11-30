//! Lists and their members on SQLite (A §6.1). A member is stored as its text form, in the order
//! it was first added.

use std::collections::HashMap;

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::{Action, Growth, Limits, check};
use polyzing_core::ids::{ConfigRevision, ListId, TenantId};
use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::{ListStore, StoredList};
use rusqlite::{OptionalExtension, Row, Transaction};

use super::save::{DetectorKeys, check_detector_growth, detector_keys};
use super::{
    Fail, bump, control, count, found, invalid, millis_at, on_foreign_key, parsed_at, uuid_at,
    uuid_key,
};
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;

/// The list kind in column `idx`.
pub(super) fn list_kind_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<ListKind> {
    let text: String = row.get(idx)?;
    [
        ListKind::Wallets,
        ListKind::Markets,
        ListKind::Tokens,
        ListKind::Tags,
    ]
    .into_iter()
    .find(|kind| kind.as_str() == text)
    .ok_or_else(|| invalid(idx, format!("unknown list kind {text:?}")))
}

/// A member's stored text: the 0x wallet or condition, the decimal token, the tag.
fn item_text(item: &ListItem) -> String {
    match item {
        ListItem::Wallet(wallet) => wallet.to_string(),
        ListItem::Market(market) => market.to_string(),
        ListItem::Token(token) => token.to_string(),
        ListItem::Tag(tag) => tag.to_string(),
    }
}

/// The member of a `kind` list stored as `text`.
fn parse_item(kind: ListKind, text: &str, idx: usize) -> rusqlite::Result<ListItem> {
    match kind {
        ListKind::Wallets => text
            .parse()
            .map(ListItem::Wallet)
            .map_err(|e| invalid(idx, e)),
        ListKind::Markets => text
            .parse()
            .map(ListItem::Market)
            .map_err(|e| invalid(idx, e)),
        ListKind::Tokens => text
            .parse()
            .map(ListItem::Token)
            .map_err(|e| invalid(idx, e)),
        ListKind::Tags => text.parse().map(ListItem::Tag).map_err(|e| invalid(idx, e)),
    }
}

/// The tenant's lists with their members, oldest first, or only `id`.
pub(super) fn read_lists(
    tx: &Transaction<'_>,
    tenant: TenantId,
    id: Option<ListId>,
) -> rusqlite::Result<Vec<StoredList>> {
    let params = (tenant_key(tenant), id.map(|id| uuid_key(id.as_uuid())));
    let mut members: HashMap<[u8; 16], Vec<(String, Option<String>)>> = HashMap::new();
    let mut rows = tx.prepare(
        "SELECT list_id, item, label FROM list_members
         WHERE tenant_id = ?1 AND (?2 IS NULL OR list_id = ?2) ORDER BY list_id, position",
    )?;
    let mut found = rows.query(params)?;
    while let Some(row) = found.next()? {
        members
            .entry(row.get(0)?)
            .or_default()
            .push((row.get(1)?, row.get(2)?));
    }
    let mut rows = tx.prepare(
        "SELECT id, name, kind, created_at FROM lists
         WHERE tenant_id = ?1 AND (?2 IS NULL OR id = ?2) ORDER BY created_at, id",
    )?;
    rows.query_map(params, |row| {
        let key: [u8; 16] = row.get(0)?;
        let kind = list_kind_at(row, 2)?;
        let members = members
            .remove(&key)
            .unwrap_or_default()
            .into_iter()
            .map(|(item, label)| {
                Ok(ListMember {
                    item: parse_item(kind, &item, 1)?,
                    label: label
                        .map(|label| label.parse().map_err(|error| invalid(2, error)))
                        .transpose()?,
                })
            })
            .collect::<rusqlite::Result<_>>()?;
        Ok(StoredList {
            id: ListId::from_uuid(uuid_at(row, 0)?),
            body: ListBody {
                name: parsed_at(row, 1)?,
                kind,
            },
            members,
            created_at: millis_at(row, 3)?,
        })
    })?
    .collect()
}

/// The kind of the tenant's list `id`, or `StoreError::NotFound`.
fn kind_of(tx: &Transaction<'_>, tenant: TenantId, id: ListId) -> Result<ListKind, Fail> {
    tx.query_row(
        "SELECT kind FROM lists WHERE tenant_id = ?1 AND id = ?2",
        (tenant_key(tenant), uuid_key(id.as_uuid())),
        |row| list_kind_at(row, 0),
    )
    .optional()?
    .ok_or(Fail::Store(StoreError::NotFound))
}

/// Checks `Limits::wallets` or `Limits::markets` for adding `items` to a `kind` list: the
/// tenant's distinct wallets or markets across all its lists of that kind (A §11).
fn check_followed(
    tx: &Transaction<'_>,
    tenant: TenantId,
    kind: ListKind,
    items: &[String],
    limits: &Limits,
) -> Result<(), Fail> {
    let action: fn(Growth) -> Action = match kind {
        ListKind::Wallets => Action::AddWallets,
        ListKind::Markets => Action::AddMarkets,
        ListKind::Tokens | ListKind::Tags => return Ok(()),
    };
    let tenant_key = tenant_key(tenant);
    let existing = count(
        tx,
        "SELECT count(DISTINCT m.item) FROM list_members m JOIN lists l ON l.id = m.list_id
         WHERE m.tenant_id = ?1 AND l.kind = ?2",
        (tenant_key, kind.as_str()),
    )?;
    let mut followed = tx.prepare(
        "SELECT EXISTS (SELECT 1 FROM list_members m JOIN lists l ON l.id = m.list_id
             WHERE m.tenant_id = ?1 AND l.kind = ?2 AND m.item = ?3)",
    )?;
    let mut adding = 0_u32;
    for item in items {
        if !followed.query_row((tenant_key, kind.as_str(), item), |row| {
            row.get::<_, bool>(0)
        })? {
            adding = adding.saturating_add(1);
        }
    }
    check(limits, action(Growth { existing, adding }))?;
    Ok(())
}

/// The tenant's detector keys before members are added to list `id`, when a live detector rule
/// selects it; `None` otherwise, as new members then add no detector.
fn watched_by_detectors(
    tx: &Transaction<'_>,
    tenant: TenantId,
    kind: ListKind,
    id: ListId,
) -> Result<Option<DetectorKeys>, Fail> {
    if kind != ListKind::Tokens {
        return Ok(None);
    }
    let selected: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM rule_lists l
             JOIN rules r ON r.id = l.rule_id
             JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
             WHERE l.tenant_id = ?1 AND l.list_id = ?2 AND r.deleted_at IS NULL
                 AND v.trigger_kind IN (?3, ?4))",
        (
            tenant_key(tenant),
            uuid_key(id.as_uuid()),
            TriggerKind::BookPriceMove.as_str(),
            TriggerKind::BookDepthChange.as_str(),
        ),
        |row| row.get(0),
    )?;
    if selected {
        Ok(Some(detector_keys(tx, tenant, None)?))
    } else {
        Ok(None)
    }
}

impl ListStore for SqliteStore {
    async fn create_list(
        &self,
        tenant: TenantId,
        list: &ListBody,
        now: UtcMillis,
    ) -> StoreResult<(ListId, ConfigRevision)> {
        let list = list.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let id = ListId::new(now);
            tx.execute(
                "INSERT INTO lists (tenant_id, id, name, kind, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                (
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    list.name.as_str(),
                    list.kind.as_str(),
                    now.as_millis(),
                ),
            )?;
            Ok((id, revision))
        })
        .await
    }

    async fn update_list(
        &self,
        tenant: TenantId,
        id: ListId,
        list: &ListBody,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let list = list.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            if kind_of(tx, tenant, id)? != list.kind {
                return Err(Fail::Store(StoreError::Conflict));
            }
            tx.execute(
                "UPDATE lists SET name = ?3, updated_at = ?4 WHERE tenant_id = ?1 AND id = ?2",
                (
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    list.name.as_str(),
                    now.as_millis(),
                ),
            )?;
            Ok(revision)
        })
        .await
    }

    async fn delete_list(
        &self,
        tenant: TenantId,
        id: ListId,
        _now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let deleted = tx.execute(
                "DELETE FROM lists WHERE tenant_id = ?1 AND id = ?2",
                (tenant_key(tenant), uuid_key(id.as_uuid())),
            );
            found(on_foreign_key(deleted, StoreError::Conflict)?)?;
            Ok(revision)
        })
        .await
    }

    async fn list(&self, tenant: TenantId, id: ListId) -> StoreResult<Option<StoredList>> {
        self.reads()
            .with(move |tx| Ok(read_lists(tx, tenant, Some(id))?.pop()))
            .await
    }

    async fn lists(&self, tenant: TenantId) -> StoreResult<Vec<StoredList>> {
        self.reads()
            .with(move |tx| read_lists(tx, tenant, None))
            .await
    }

    async fn add_members(
        &self,
        tenant: TenantId,
        id: ListId,
        members: &[ListMember],
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let members = members.to_vec();
        let limits = limits.clone();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            let kind = kind_of(tx, tenant, id)?;
            if members.iter().any(|member| member.item.kind() != kind) {
                return Err(Fail::Store(StoreError::Conflict));
            }
            let mut items: Vec<String> = members.iter().map(|m| item_text(&m.item)).collect();
            items.sort_unstable();
            items.dedup();
            check_followed(tx, tenant, kind, &items, &limits)?;
            let detectors_before = watched_by_detectors(tx, tenant, kind, id)?;
            let mut upsert = tx.prepare(
                "INSERT INTO list_members (tenant_id, list_id, item, label, position)
                 VALUES (?1, ?2, ?3, ?4,
                     (SELECT coalesce(max(position), 0) + 1 FROM list_members WHERE list_id = ?2))
                 ON CONFLICT (list_id, item) DO UPDATE SET label = excluded.label",
            )?;
            for member in &members {
                upsert.execute((
                    tenant_key(tenant),
                    uuid_key(id.as_uuid()),
                    item_text(&member.item),
                    member.label.as_ref().map(|label| label.as_str()),
                ))?;
            }
            if let Some(before) = detectors_before {
                let after = detector_keys(tx, tenant, None)?;
                check_detector_growth(&before, &after, &limits)?;
            }
            tx.execute(
                "UPDATE lists SET updated_at = ?3 WHERE tenant_id = ?1 AND id = ?2",
                (tenant_key(tenant), uuid_key(id.as_uuid()), now.as_millis()),
            )?;
            Ok(revision)
        })
        .await
    }

    async fn remove_members(
        &self,
        tenant: TenantId,
        id: ListId,
        members: &[ListMember],
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let items: Vec<String> = members.iter().map(|m| item_text(&m.item)).collect();
        control(self, move |tx| {
            let revision = bump(tx, tenant)?;
            kind_of(tx, tenant, id)?;
            let mut delete = tx.prepare(
                "DELETE FROM list_members WHERE tenant_id = ?1 AND list_id = ?2 AND item = ?3",
            )?;
            for item in &items {
                delete.execute((tenant_key(tenant), uuid_key(id.as_uuid()), item))?;
            }
            tx.execute(
                "UPDATE lists SET updated_at = ?3 WHERE tenant_id = ?1 AND id = ?2",
                (tenant_key(tenant), uuid_key(id.as_uuid()), now.as_millis()),
            )?;
            Ok(revision)
        })
        .await
    }
}
