//! U06b: the tenancy contract suite on SQLite, the SQLite backend every contract suite runs
//! against, and config revision bumps.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, TenantId};
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::batch::TxError;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::tenancy::bump_config_revision;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// Fresh SQLite stores for the contract suites, each in its own directory, kept until the
/// backend is dropped. Reads run under a `ManualClock` that never moves, so no read times out.
#[derive(Debug, Default)]
pub(crate) struct SqliteBackend {
    dirs: Mutex<Vec<TempDir>>,
}

impl SqliteBackend {
    async fn open_at(path: PathBuf) -> StoreResult<SqliteStore> {
        SqliteStore::open(&path, Arc::new(ManualClock::new(NOW))).await
    }
}

impl Backend for SqliteBackend {
    type Store = SqliteStore;

    async fn open(&self) -> StoreResult<SqliteStore> {
        let dir = TempDir::new().map_err(|error| StoreError::Backend(error.into()))?;
        let path = dir.path().join("polyzing.db");
        self.dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(dir);
        Self::open_at(path).await
    }

    async fn reopen(&self, store: SqliteStore) -> StoreResult<SqliteStore> {
        let path = store.path().to_owned();
        store.close().await?;
        Self::open_at(path).await
    }
}

#[tokio::test]
async fn the_tenancy_suite_passes() {
    let report = contract::run_tenancy(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "tenancy",
        cases: 7,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

/// What a bump job fails with.
#[derive(Debug, thiserror::Error)]
enum JobError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Tx(#[from] TxError),
}

async fn bump(store: &SqliteStore, tenant: TenantId) -> Result<ConfigRevision, JobError> {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            Ok(bump_config_revision(tx, tenant)?)
        })
        .await
}

async fn open() -> StoreResult<(SqliteBackend, SqliteStore)> {
    let backend = SqliteBackend::default();
    let store = backend.open().await?;
    Ok((backend, store))
}

#[tokio::test]
async fn bumps_increase_one_tenants_revision_only() {
    let (_backend, store) = open().await.unwrap();
    let a = store.ensure_default_tenant(NOW).await.unwrap();
    let b = store
        .create_tenant(&TenantSlug::new("b").unwrap(), NOW)
        .await
        .unwrap();
    for expected in 1..=3 {
        assert_eq!(
            bump(&store, a).await.unwrap(),
            ConfigRevision::new(expected)
        );
    }
    assert_eq!(
        store.config_revision(a).await.unwrap(),
        ConfigRevision::new(3)
    );
    assert_eq!(
        store.config_revision(b).await.unwrap(),
        ConfigRevision::new(0)
    );
    assert_eq!(bump(&store, b).await.unwrap(), ConfigRevision::new(1));
}

#[tokio::test]
async fn concurrent_bumps_hand_out_distinct_increasing_revisions() {
    let (_backend, store) = open().await.unwrap();
    let tenant = store.ensure_default_tenant(NOW).await.unwrap();
    let tasks: Vec<_> = (0..50)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { bump(&store, tenant).await })
        })
        .collect();
    let mut revisions = Vec::with_capacity(tasks.len());
    for task in tasks {
        revisions.push(task.await.unwrap().unwrap().get());
    }
    revisions.sort_unstable();
    assert_eq!(revisions, (1..=50).collect::<Vec<_>>());
    assert_eq!(
        store.config_revision(tenant).await.unwrap(),
        ConfigRevision::new(50)
    );
}

#[tokio::test]
async fn a_bump_survives_a_reopen() {
    let (backend, store) = open().await.unwrap();
    let tenant = store.ensure_default_tenant(NOW).await.unwrap();
    bump(&store, tenant).await.unwrap();
    let store = backend.reopen(store).await.unwrap();
    assert_eq!(
        store.config_revision(tenant).await.unwrap(),
        ConfigRevision::new(1)
    );
    assert_eq!(bump(&store, tenant).await.unwrap(), ConfigRevision::new(2));
}

#[tokio::test]
async fn bumping_an_unknown_tenant_fails_and_changes_nothing() {
    let (_backend, store) = open().await.unwrap();
    let tenant = store.ensure_default_tenant(NOW).await.unwrap();
    let unknown = TenantId::new(NOW);
    let error = bump(&store, unknown).await.unwrap_err();
    assert!(
        matches!(
            error,
            JobError::Tx(TxError::Sqlite(rusqlite::Error::QueryReturnedNoRows))
        ),
        "{error:?}"
    );
    assert_eq!(
        store.config_revision(tenant).await.unwrap(),
        ConfigRevision::new(0)
    );
}

#[tokio::test]
async fn a_revision_at_its_largest_stored_value_does_not_wrap() {
    let (_backend, store) = open().await.unwrap();
    let tenant = store.ensure_default_tenant(NOW).await.unwrap();
    let key = *tenant.as_uuid().as_bytes();
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| -> Result<(), JobError> {
            tx.execute(
                "UPDATE tenants SET config_revision = ?1 WHERE id = ?2",
                (i64::MAX, key),
            )
            .map_err(TxError::from)?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(bump(&store, tenant).await.is_err());
    let max = ConfigRevision::new(u64::try_from(i64::MAX).unwrap());
    assert_eq!(store.config_revision(tenant).await.unwrap(), max);
}

#[tokio::test]
async fn the_default_tenant_cannot_take_a_slug_another_tenant_holds() {
    let (_backend, store) = open().await.unwrap();
    let squatter = store
        .create_tenant(&TenantSlug::default_tenant(), NOW)
        .await
        .unwrap();
    assert!(matches!(
        store.ensure_default_tenant(NOW).await,
        Err(StoreError::Conflict)
    ));
    let tenants = store.tenants().await.unwrap();
    assert_eq!(
        tenants.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![squatter]
    );
}

#[tokio::test]
async fn the_default_tenant_cannot_be_deleted() {
    let (_backend, store) = open().await.unwrap();
    let tenant = store.ensure_default_tenant(NOW).await.unwrap();
    let key = *tenant.as_uuid().as_bytes();
    let deleted = store
        .writer()
        .run(
            WriteLane::Control,
            move |tx, _| -> Result<usize, JobError> {
                Ok(tx
                    .execute("DELETE FROM tenants WHERE id = ?1", [key])
                    .map_err(TxError::from)?)
            },
        )
        .await;
    assert!(deleted.is_err(), "{deleted:?}");
    assert!(store.tenant(tenant).await.unwrap().is_some());
}

#[tokio::test]
async fn a_closed_store_refuses_writes() {
    let (_backend, store) = open().await.unwrap();
    let clone = store.clone();
    store.close().await.unwrap();
    assert!(matches!(
        clone.ensure_default_tenant(NOW).await,
        Err(StoreError::Closed)
    ));
    assert!(matches!(store.close().await, Err(StoreError::Closed)));
}
