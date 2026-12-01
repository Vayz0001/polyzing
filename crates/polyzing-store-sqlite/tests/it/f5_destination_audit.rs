//! F5: destination changes and secret rotations are audited in the transaction that makes them
//! (A §10.2): one entry per mutation with its actor and the destination, none for a failed call,
//! and a refused entry rolls the change back. No entry holds a secret, a target or a config. The
//! migration that lets an entry target a destination keeps every row already logged.

use std::num::NonZeroU32;
use std::sync::LazyLock;

use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{ApiKeyId, DestinationId, TenantId, UserId};
use polyzing_store::auth::{AuditAction, AuditActor, AuditLog, AuditTarget, StoredAuditEntry};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::{
    DestinationPatch, DestinationStatusChange, DestinationStore, NewDestination, SealedConfig,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::migrate::{self, MIGRATIONS};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use rusqlite::Connection;
use rusqlite::types::ValueRef;

use crate::u12_destinations::destination;
use crate::u12_rules::{NOW, at, open, other_tenant};

/// A secret every config in these tests carries, in its sealed bytes and its target. Built from
/// short words, so the source holds no literal a secret scanner would flag.
fn secret() -> String {
    ["whsec", "f5", "never", "logged"].join("-")
}

/// A webhook URL at `path` that carries the secret.
fn url(path: &str) -> String {
    format!("https://hooks.test/{path}?token={}", secret())
}

fn target_url() -> String {
    url("f5")
}

fn moved_url() -> String {
    url("moved")
}

/// The Owner, one user for the whole test binary.
static OWNER: LazyLock<UserId> = LazyLock::new(|| UserId::new(NOW));

fn owner() -> AuditActor {
    AuditActor::User(*OWNER)
}

fn key() -> AuditActor {
    AuditActor::ApiKey(ApiKeyId::from_bytes([7; 10]))
}

/// A config for `target` sealed with the secret `n`.
fn sealed(target: &str, n: u8) -> SealedConfig {
    SealedConfig {
        sealed: format!("sealed {} {n}", secret()).into_bytes(),
        target: target.to_owned(),
    }
}

/// A webhook at [`target_url`] whose sealed config holds the secret.
fn webhook() -> NewDestination {
    let target = target_url();
    NewDestination {
        config: sealed(&target, 1),
        ..destination(DestinationKind::Webhook, &target)
    }
}

fn entry(
    actor: AuditActor,
    action: AuditAction,
    id: DestinationId,
    minute: i64,
) -> StoredAuditEntry {
    StoredAuditEntry {
        actor,
        action,
        target: Some(AuditTarget::Destination(id)),
        at: at(minute),
    }
}

/// The tenant's audit entries, oldest first.
#[cfg(test)]
async fn entries(store: &SqliteStore, tenant: TenantId) -> Vec<StoredAuditEntry> {
    let mut entries = store.audit_entries(tenant, NonZeroU32::MAX).await.unwrap();
    entries.reverse();
    entries
}

/// Whether `result` failed because the audit insert was refused.
fn audit_refused<T>(result: StoreResult<T>) -> bool {
    matches!(result, Err(StoreError::Backend(_)))
}

/// Makes every later audit insert fail, as a full disk or a broken log would.
#[cfg(test)]
async fn refuse_audit_inserts(store: &SqliteStore) {
    store
        .writer()
        .run(WriteLane::Control, |tx, _| {
            tx.execute_batch(
                "CREATE TRIGGER audit_log_refuse_insert BEFORE INSERT ON audit_log
                 BEGIN SELECT RAISE(ABORT, 'test: the audit insert fails'); END",
            )
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap();
}

/// Every value of every audit row, as text; blobs lossily.
#[cfg(test)]
async fn raw_audit_values(store: &SqliteStore) -> Vec<String> {
    store
        .writer()
        .run(WriteLane::Control, |tx, _| {
            let read = || -> rusqlite::Result<Vec<String>> {
                let mut rows = tx.prepare("SELECT * FROM audit_log")?;
                let columns = rows.column_count();
                let mut values = Vec::new();
                let mut found = rows.query([])?;
                while let Some(row) = found.next()? {
                    for idx in 0..columns {
                        values.push(match row.get_ref(idx)? {
                            ValueRef::Text(text) | ValueRef::Blob(text) => {
                                String::from_utf8_lossy(text).into_owned()
                            }
                            other => format!("{other:?}"),
                        });
                    }
                }
                Ok(values)
            };
            read().map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn each_destination_mutation_writes_one_entry_with_its_actor_and_target() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let new = webhook();
    let id = new.id;
    store
        .create_destination(tenant, &new, &Limits::default(), owner(), at(1))
        .await
        .unwrap();
    let rename = DestinationPatch {
        name: Some("Renamed".parse().unwrap()),
        ..DestinationPatch::default()
    };
    store
        .update_destination(tenant, id, &rename, key(), at(2))
        .await
        .unwrap();
    let rotation = DestinationPatch {
        config: Some(sealed(&target_url(), 2)),
        ..DestinationPatch::default()
    };
    let (_, rotated) = store
        .rotate_destination_secret(tenant, id, &rotation, owner(), at(3))
        .await
        .unwrap();
    assert_eq!(rotated.config_generation, 1, "a rotation keeps the target");
    let rotated_and_moved = DestinationPatch {
        config: Some(sealed(&moved_url(), 3)),
        ..DestinationPatch::default()
    };
    let (_, moved) = store
        .rotate_destination_secret(tenant, id, &rotated_and_moved, owner(), at(4))
        .await
        .unwrap();
    assert_eq!(moved.config_generation, 2, "a new target");
    let rotated_and_renamed = DestinationPatch {
        name: Some("Again".parse().unwrap()),
        config: Some(sealed(&moved_url(), 4)),
        ..DestinationPatch::default()
    };
    store
        .rotate_destination_secret(tenant, id, &rotated_and_renamed, key(), at(5))
        .await
        .unwrap();
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: Some("failing".parse().unwrap()),
    };
    store
        .set_destination_status(tenant, id, &off, AuditActor::System, at(6))
        .await
        .unwrap();
    store
        .delete_destination(tenant, id, owner(), at(7))
        .await
        .unwrap();

    assert_eq!(
        entries(&store, tenant).await,
        [
            entry(owner(), AuditAction::DestinationCreated, id, 1),
            entry(key(), AuditAction::DestinationChanged, id, 2),
            entry(owner(), AuditAction::DestinationSecretRotated, id, 3),
            entry(owner(), AuditAction::DestinationSecretRotated, id, 4),
            entry(owner(), AuditAction::DestinationChanged, id, 4),
            entry(key(), AuditAction::DestinationSecretRotated, id, 5),
            entry(key(), AuditAction::DestinationChanged, id, 5),
            entry(
                AuditActor::System,
                AuditAction::DestinationStatusChanged,
                id,
                6
            ),
            entry(owner(), AuditAction::DestinationDeleted, id, 7),
        ]
    );
    assert!(
        entries(&store, other).await.is_empty(),
        "another tenant's log"
    );
}

#[tokio::test]
async fn a_failed_destination_call_writes_no_entry() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let new = webhook();
    let id = new.id;
    store
        .create_destination(tenant, &new, &Limits::default(), owner(), NOW)
        .await
        .unwrap();
    let logged = entries(&store, tenant).await;
    assert_eq!(logged.len(), 1);

    let missing = DestinationId::new(at(1));
    let rename = DestinationPatch {
        name: Some("Renamed".parse().unwrap()),
        ..DestinationPatch::default()
    };
    let rotation = DestinationPatch {
        config: Some(sealed(&target_url(), 2)),
        ..DestinationPatch::default()
    };
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: None,
    };
    let limits = Limits::default();
    let results = [
        (
            "reused id",
            store
                .create_destination(other, &new, &limits, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "update missing",
            store
                .update_destination(tenant, missing, &rename, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "update elsewhere",
            store
                .update_destination(other, id, &rename, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "rotate nothing",
            store
                .rotate_destination_secret(tenant, id, &rename, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "rotate missing",
            store
                .rotate_destination_secret(tenant, missing, &rotation, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "rotate elsewhere",
            store
                .rotate_destination_secret(other, id, &rotation, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "status elsewhere",
            store
                .set_destination_status(other, id, &off, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "delete missing",
            store
                .delete_destination(tenant, missing, owner(), at(1))
                .await
                .map(drop),
        ),
        (
            "delete elsewhere",
            store
                .delete_destination(other, id, owner(), at(1))
                .await
                .map(drop),
        ),
    ];
    for (case, result) in results {
        assert!(
            matches!(result, Err(StoreError::Conflict | StoreError::NotFound)),
            "{case}: {result:?}"
        );
    }
    assert_eq!(entries(&store, tenant).await, logged);
    assert!(entries(&store, other).await.is_empty());
}

#[tokio::test]
async fn a_destination_change_whose_audit_entry_cannot_be_written_changes_nothing() {
    let (_backend, store, tenant) = open().await;
    let new = webhook();
    let id = new.id;
    store
        .create_destination(tenant, &new, &Limits::default(), owner(), NOW)
        .await
        .unwrap();
    let kept = store.destination(tenant, id).await.unwrap();
    let revision = store.config_revision(tenant).await.unwrap();
    refuse_audit_inserts(&store).await;

    let fresh = NewDestination {
        id: DestinationId::new(at(1)),
        ..webhook()
    };
    assert!(audit_refused(
        store
            .create_destination(tenant, &fresh, &Limits::default(), owner(), at(1))
            .await
    ));
    assert_eq!(store.destination(tenant, fresh.id).await.unwrap(), None);
    let rename = DestinationPatch {
        name: Some("Renamed".parse().unwrap()),
        ..DestinationPatch::default()
    };
    assert!(audit_refused(
        store
            .update_destination(tenant, id, &rename, owner(), at(1))
            .await
    ));
    let rotation = DestinationPatch {
        config: Some(sealed(&moved_url(), 2)),
        ..rename
    };
    assert!(audit_refused(
        store
            .rotate_destination_secret(tenant, id, &rotation, owner(), at(1))
            .await
    ));
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: None,
    };
    assert!(audit_refused(
        store
            .set_destination_status(tenant, id, &off, owner(), at(1))
            .await
    ));
    assert!(audit_refused(
        store.delete_destination(tenant, id, owner(), at(1)).await
    ));

    assert_eq!(store.destination(tenant, id).await.unwrap(), kept);
    assert_eq!(store.config_revision(tenant).await.unwrap(), revision);
    assert_eq!(entries(&store, tenant).await.len(), 1, "the create only");
}

#[tokio::test]
async fn no_audit_row_holds_a_secret_a_target_or_a_config() {
    let (_backend, store, tenant) = open().await;
    let new = webhook();
    let id = new.id;
    store
        .create_destination(tenant, &new, &Limits::default(), owner(), at(1))
        .await
        .unwrap();
    let moved = DestinationPatch {
        config: Some(sealed(&moved_url(), 2)),
        ..DestinationPatch::default()
    };
    store
        .update_destination(tenant, id, &moved, key(), at(2))
        .await
        .unwrap();
    let rotation = DestinationPatch {
        name: Some("Rotated".parse().unwrap()),
        config: Some(sealed(&moved_url(), 3)),
        ..DestinationPatch::default()
    };
    store
        .rotate_destination_secret(tenant, id, &rotation, key(), at(3))
        .await
        .unwrap();
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: Some(format!("refused {}", secret()).parse().unwrap()),
    };
    store
        .set_destination_status(tenant, id, &off, owner(), at(4))
        .await
        .unwrap();
    store
        .delete_destination(tenant, id, owner(), at(5))
        .await
        .unwrap();

    assert_eq!(entries(&store, tenant).await.len(), 6);
    let values = raw_audit_values(&store).await;
    assert!(
        values.iter().any(|value| value == "destination"),
        "the target is kept by kind and id"
    );
    for value in &values {
        for leak in [
            &secret(),
            "hooks.test",
            "sealed",
            "Rotated",
            "Main",
            "refused",
        ] {
            assert!(!value.contains(leak), "{leak:?} in {value:?}");
        }
    }
}

/// Every audit row, by id.
type AuditRow = (
    i64,
    Vec<u8>,
    i64,
    String,
    Option<Vec<u8>>,
    String,
    Option<String>,
    Option<Vec<u8>>,
);

#[cfg(test)]
fn audit_rows(conn: &Connection) -> Vec<AuditRow> {
    let mut rows = conn
        .prepare(
            "SELECT id, tenant_id, at, actor_kind, actor_id, action, target_kind, target_id
             FROM audit_log ORDER BY id",
        )
        .unwrap();
    rows.query_map([], |row| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
        ))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

/// Appends an entry of tenant 1 targeting `kind` with a 16-byte id.
fn insert_target(conn: &Connection, kind: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO audit_log (tenant_id, at, actor_kind, actor_id, action, target_kind, target_id)
         VALUES (zeroblob(16), 20, 'system', NULL, 'destination.created', ?1, randomblob(16))",
        [kind],
    )
}

#[test]
fn the_destination_target_migration_keeps_every_logged_row() {
    let mut conn = Connection::open_in_memory().unwrap();
    let earlier: Vec<_> = MIGRATIONS
        .iter()
        .copied()
        .filter(|migration| migration.name != "0013_audit_destination_target")
        .collect();
    assert_eq!(earlier.len() + 1, MIGRATIONS.len());
    migrate::migrate(&mut conn, &earlier, NOW).unwrap();
    conn.execute_batch(
        "INSERT INTO tenants (id, slug, status, created_at) VALUES (zeroblob(16), 'a', 'active', 1);
         INSERT INTO audit_log (tenant_id, at, actor_kind, actor_id, action, target_kind, target_id)
         VALUES (zeroblob(16), 10, 'user', x'0202', 'auth.setup', 'user', x'0202'),
                (zeroblob(16), 11, 'unauthenticated', NULL, 'auth.login_failed', NULL, NULL),
                (zeroblob(16), 12, 'api_key', x'0303', 'source.created', 'source', x'0404'),
                (zeroblob(16), 13, 'system', NULL, 'api_key.revoked', 'api_key', x'0505'),
                (zeroblob(16), 14, 'system', NULL, 'auth.locked_out', NULL, NULL);
         DELETE FROM audit_log WHERE at = 11;",
    )
    .unwrap();
    let logged = audit_rows(&conn);
    assert_eq!(logged.len(), 4);
    assert!(
        insert_target(&conn, "destination").is_err(),
        "the old schema refuses a destination target"
    );

    assert_eq!(migrate::migrate(&mut conn, MIGRATIONS, NOW).unwrap(), [13]);
    assert_eq!(audit_rows(&conn), logged, "the ids, with their gap, too");
    insert_target(&conn, "destination").unwrap();
    assert!(insert_target(&conn, "rule").is_err(), "still a closed set");
    let index: String = conn
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'index' AND name = 'audit_log_by_tenant'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        index,
        "CREATE INDEX audit_log_by_tenant ON audit_log (tenant_id, at, id)"
    );
    // The rebuilt table still goes with its tenant.
    conn.execute_batch("PRAGMA foreign_keys = ON; DELETE FROM tenants;")
        .unwrap();
    assert!(audit_rows(&conn).is_empty());
}
