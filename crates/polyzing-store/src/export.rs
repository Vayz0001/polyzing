//! Tenant export (an allowlist, secrets masked) and tenant deletion (A §10.7).
//!
//! An export holds exactly the sections of [`ExportSection`], each a list of rows of the fields
//! the backend allowlists for it: the tenant's rules with their versions, lists with their
//! members, destinations, mutes, schedules, alerts with their transitions and delivery rows,
//! connector events and daily usage. It never holds a password hash, session, API-key hash, setup
//! token, sealed blob or content hash: a destination is exported without its sealed config and
//! target hash, so its secrets are masked by leaving them out.
//!
//! Deleting a tenant removes every row it owns in one writer transaction. [`erase_tenant`] then
//! prunes the public facts no alert references any more, by the pruner's last-reference rule
//! without its grace period: the ones only the deleted tenant's alerts referenced, and any older
//! orphan with them. Nothing reads an unreferenced fact, and alerts are deduplicated by fact key
//! and seen facts, not by public fact rows, so removing one early re-fires nothing.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use serde_json::{Map, Value};

use crate::error::{StoreError, StoreResult};
use crate::retention::{PruneBatch, PruneCursor, PruneTarget, RetentionStore};
use crate::tenancy::Tenant;

/// The export document's format name.
pub const EXPORT_FORMAT: &str = "polyzing.tenant_export/v1";

/// One exported row: its allowlisted fields by name.
pub type ExportRow = Map<String, Value>;

/// The sections of an export, in document order (A §10.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportSection {
    /// Rules, deleted ones included while they are kept.
    Rules,
    /// Every stored version of those rules, with its body.
    RuleVersions,
    /// Lists.
    Lists,
    /// The members of those lists.
    ListMembers,
    /// Destinations, without their sealed config or target hash.
    Destinations,
    /// Mutes.
    Mutes,
    /// Schedules.
    Schedules,
    /// Alerts.
    Alerts,
    /// The transitions of those alerts.
    AlertTransitions,
    /// Delivery rows: one per transition and destination, or one per digest window.
    Deliveries,
    /// Connector events; system events are PolyZing's own and stay out.
    Events,
    /// Daily usage.
    Usage,
}

impl ExportSection {
    /// Every section, in document order.
    pub const ALL: [Self; 12] = [
        Self::Rules,
        Self::RuleVersions,
        Self::Lists,
        Self::ListMembers,
        Self::Destinations,
        Self::Mutes,
        Self::Schedules,
        Self::Alerts,
        Self::AlertTransitions,
        Self::Deliveries,
        Self::Events,
        Self::Usage,
    ];

    /// The section's name in the document.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::RuleVersions => "rule_versions",
            Self::Lists => "lists",
            Self::ListMembers => "list_members",
            Self::Destinations => "destinations",
            Self::Mutes => "mutes",
            Self::Schedules => "schedules",
            Self::Alerts => "alerts",
            Self::AlertTransitions => "alert_transitions",
            Self::Deliveries => "deliveries",
            Self::Events => "events",
            Self::Usage => "usage",
        }
    }
}

/// One tenant's export: the tenant and the rows of every section, all read in one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedTenant {
    /// The tenant. Its id, slug, status and creation time are exported.
    pub tenant: Tenant,
    sections: Vec<(ExportSection, Vec<ExportRow>)>,
}

impl ExportedTenant {
    /// An export of `tenant` with every section empty.
    #[must_use]
    pub fn new(tenant: Tenant) -> Self {
        Self {
            tenant,
            sections: ExportSection::ALL
                .into_iter()
                .map(|section| (section, Vec::new()))
                .collect(),
        }
    }

    /// The rows of `section`.
    #[must_use]
    pub fn rows(&self, section: ExportSection) -> &[ExportRow] {
        self.sections
            .iter()
            .find(|(found, _)| *found == section)
            .map_or(&[], |(_, rows)| rows.as_slice())
    }

    /// Adds `row` to `section`.
    pub fn push(&mut self, section: ExportSection, row: ExportRow) {
        if let Some((_, rows)) = self
            .sections
            .iter_mut()
            .find(|(found, _)| *found == section)
        {
            rows.push(row);
        }
    }

    /// The export as one JSON document: `format`, `tenant`, then every section by name.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut document = Map::new();
        document.insert("format".to_owned(), EXPORT_FORMAT.into());
        let tenant = &self.tenant;
        let mut header = Map::new();
        header.insert("id".to_owned(), tenant.id.as_uuid().to_string().into());
        header.insert("slug".to_owned(), tenant.slug.as_str().into());
        header.insert("status".to_owned(), tenant.status.as_str().into());
        header.insert(
            "created_at".to_owned(),
            tenant.created_at.as_millis().into(),
        );
        document.insert("tenant".to_owned(), Value::Object(header));
        for (section, rows) in &self.sections {
            let rows = rows.iter().cloned().map(Value::Object).collect();
            document.insert(section.as_str().to_owned(), Value::Array(rows));
        }
        Value::Object(document)
    }
}

/// A tenant's export and deletion.
pub trait TenantDataStore: Send + Sync {
    /// The tenant's export, read in one snapshot; `None` for an unknown tenant.
    fn export_tenant(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Option<ExportedTenant>>> + Send;

    /// Deletes the tenant and every row it owns in one writer transaction, its queued delivery
    /// rows too: a delivery claimed before the deletion is never authorized to send after it.
    /// Global rows stay; [`erase_tenant`] prunes the public facts no alert references any more.
    /// `StoreError::NotFound` for an unknown tenant, `StoreError::Conflict` for the instance's
    /// default tenant, which self-host serves.
    fn delete_tenant(&self, tenant: TenantId) -> impl Future<Output = StoreResult<()>> + Send;
}

/// Why [`erase_tenant`] failed, and whether the tenant is gone.
#[derive(Debug, thiserror::Error)]
pub enum EraseError {
    /// The deletion failed and changed nothing: the tenant and all its rows are still there.
    #[error("the tenant was not deleted: {0}")]
    NotDeleted(#[source] StoreError),
    /// The tenant and every row it owned are deleted, but pruning the public facts it left
    /// unreferenced failed. [`prune_unreferenced_public_facts`] retries it; otherwise the regular
    /// pruner removes them once they pass the public-facts retention period.
    #[error(
        "the tenant was deleted, but pruning the public facts no alert references any more \
         failed: {0}"
    )]
    Cleanup(#[source] StoreError),
}

/// Deletes the tenant ([`TenantDataStore::delete_tenant`]), then prunes the public facts no
/// alert references any more ([`prune_unreferenced_public_facts`]), whichever tenant's alerts
/// referenced them. Returns the public facts removed.
///
/// # Errors
///
/// [`EraseError::NotDeleted`] when the deletion failed, which leaves everything in place, and
/// [`EraseError::Cleanup`] for the first pruner error after the deletion committed.
pub async fn erase_tenant<S>(
    store: &S,
    tenant: TenantId,
    limit: NonZeroU32,
) -> Result<u64, EraseError>
where
    S: TenantDataStore + RetentionStore,
{
    store
        .delete_tenant(tenant)
        .await
        .map_err(EraseError::NotDeleted)?;
    prune_unreferenced_public_facts(store, limit)
        .await
        .map_err(EraseError::Cleanup)
}

/// Removes the public facts no alert references any more, whatever their age, in pruner batches
/// of at most `limit` rows: the pruner's last-reference rule without its grace period. Returns
/// the public facts removed. Running it again is harmless.
///
/// # Errors
///
/// The first pruner error; the batches before it stay committed.
pub async fn prune_unreferenced_public_facts<S>(store: &S, limit: NonZeroU32) -> StoreResult<u64>
where
    S: RetentionStore,
{
    let mut from = PruneCursor::START;
    let mut removed = 0_u64;
    loop {
        let pruned = store
            .prune(PruneBatch {
                target: PruneTarget::PublicEvents,
                before: UtcMillis::from_millis(i64::MAX),
                from,
                limit,
            })
            .await?;
        removed = removed.saturating_add(u64::from(pruned.removed));
        match pruned.next {
            Some(next) => from = next,
            None => return Ok(removed),
        }
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::ConfigRevision;

    use super::*;
    use crate::tenancy::{TenantSlug, TenantStatus};

    fn tenant() -> Tenant {
        let at = UtcMillis::from_millis(1_764_000_000_000);
        Tenant {
            id: TenantId::new(at),
            slug: TenantSlug::new("acme").unwrap(),
            status: TenantStatus::Active,
            config_revision: ConfigRevision::new(3),
            created_at: at,
        }
    }

    #[test]
    fn an_empty_export_names_every_section_once_and_the_tenant_without_its_revision() {
        let export = ExportedTenant::new(tenant());
        let document = export.to_json();
        let fields: Vec<&str> = document
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut expected = vec!["format", "tenant"];
        expected.extend(ExportSection::ALL.map(ExportSection::as_str));
        let mut sorted = expected.clone();
        sorted.sort_unstable();
        let mut found = fields.clone();
        found.sort_unstable();
        assert_eq!(found, sorted);
        for section in ExportSection::ALL {
            assert_eq!(document[section.as_str()], Value::Array(Vec::new()));
        }
        assert_eq!(document["format"], EXPORT_FORMAT);
        let header = document["tenant"].as_object().unwrap();
        let mut keys: Vec<&str> = header.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["created_at", "id", "slug", "status"]);
        assert_eq!(header["slug"], "acme");
    }

    #[test]
    fn rows_land_in_their_own_section_in_order() {
        let mut export = ExportedTenant::new(tenant());
        for n in 0..3 {
            let mut row = ExportRow::new();
            row.insert("n".to_owned(), n.into());
            export.push(ExportSection::Lists, row);
        }
        let ns: Vec<&Value> = export
            .rows(ExportSection::Lists)
            .iter()
            .map(|row| &row["n"])
            .collect();
        assert_eq!(ns, [0, 1, 2]);
        assert!(export.rows(ExportSection::Rules).is_empty());
        assert_eq!(export.to_json()["lists"].as_array().map(Vec::len), Some(3));
    }

    /// A store whose deletion answers `delete` and whose every prune batch fails.
    struct FailingPrune {
        delete: fn() -> StoreResult<()>,
        deleted: std::sync::atomic::AtomicBool,
        prunes: std::sync::atomic::AtomicU32,
    }

    impl FailingPrune {
        fn new(delete: fn() -> StoreResult<()>) -> Self {
            Self {
                delete,
                deleted: false.into(),
                prunes: 0.into(),
            }
        }
    }

    impl TenantDataStore for FailingPrune {
        async fn export_tenant(&self, _tenant: TenantId) -> StoreResult<Option<ExportedTenant>> {
            Ok(None)
        }

        async fn delete_tenant(&self, _tenant: TenantId) -> StoreResult<()> {
            (self.delete)()?;
            self.deleted
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    impl RetentionStore for FailingPrune {
        async fn prune(&self, _batch: PruneBatch) -> StoreResult<crate::retention::Pruned> {
            self.prunes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(StoreError::Saturated)
        }

        async fn sample_gauges(&self, _tenant: TenantId, _at: UtcMillis) -> StoreResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_cleanup_failure_after_the_deletion_says_the_tenant_is_gone() {
        let store = FailingPrune::new(|| Ok(()));
        let erased = erase_tenant(&store, tenant().id, NonZeroU32::MIN).await;
        assert!(
            matches!(erased, Err(EraseError::Cleanup(StoreError::Saturated))),
            "{erased:?}"
        );
        assert!(store.deleted.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_refused_deletion_prunes_nothing() {
        let store = FailingPrune::new(|| Err(StoreError::Conflict));
        let erased = erase_tenant(&store, tenant().id, NonZeroU32::MIN).await;
        assert!(
            matches!(erased, Err(EraseError::NotDeleted(StoreError::Conflict))),
            "{erased:?}"
        );
        assert_eq!(store.prunes.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
