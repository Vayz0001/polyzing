//! Discord bot installations on SQLite (migration 0008): `DiscordInstallationStore` on
//! `SqliteStore`.
//!
//! A guild id is stored as its snowflake, an `INTEGER`; one past `i64::MAX` is refused as a
//! backend error rather than wrapped. Claims go through the writer's control lane, reads through
//! the read pool, and every query names the tenant.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::DiscordGuildId;
use polyzing_store::discord::DiscordInstallationStore;
use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::{Row, Transaction};

use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::writer::WriteLane;

/// A guild id as stored.
#[derive(Debug, thiserror::Error)]
#[error("a Discord guild id past the stored range")]
struct GuildOutOfRange;

fn guild_key(guild: DiscordGuildId) -> StoreResult<i64> {
    i64::try_from(guild.get()).map_err(|_| StoreError::Backend(GuildOutOfRange.into()))
}

fn guild_at(row: &Row<'_>) -> rusqlite::Result<DiscordGuildId> {
    let stored: i64 = row.get(0)?;
    u64::try_from(stored)
        .ok()
        .and_then(DiscordGuildId::new_checked)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(0, stored))
}

/// `tenant`'s guilds, ascending.
fn owned(tx: &Transaction<'_>, tenant: TenantId) -> rusqlite::Result<Vec<DiscordGuildId>> {
    let mut rows = tx.prepare_cached(
        "SELECT guild_id FROM discord_installations WHERE tenant_id = ?1 ORDER BY guild_id",
    )?;
    rows.query_map([tenant_key(tenant)], guild_at)?.collect()
}

fn claim(
    tx: &Transaction<'_>,
    tenant: TenantId,
    guilds: &[i64],
    now: UtcMillis,
) -> StoreResult<Vec<DiscordGuildId>> {
    let mut insert = tx
        .prepare_cached(
            "INSERT INTO discord_installations (guild_id, tenant_id, installed_at)
             VALUES (?1, ?2, ?3) ON CONFLICT (guild_id) DO NOTHING",
        )
        .map_err(store_error)?;
    for guild in guilds {
        insert
            .execute((guild, tenant_key(tenant), now.as_millis()))
            .map_err(store_error)?;
    }
    let mut mine = owned(tx, tenant).map_err(store_error)?;
    mine.retain(|guild| {
        i64::try_from(guild.get()).is_ok_and(|key| guilds.binary_search(&key).is_ok())
    });
    Ok(mine)
}

impl DiscordInstallationStore for SqliteStore {
    async fn claim_guilds(
        &self,
        tenant: TenantId,
        guilds: &[DiscordGuildId],
        now: UtcMillis,
    ) -> StoreResult<Vec<DiscordGuildId>> {
        let mut keys = guilds
            .iter()
            .map(|guild| guild_key(*guild))
            .collect::<StoreResult<Vec<i64>>>()?;
        keys.sort_unstable();
        keys.dedup();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                claim(tx, tenant, &keys, now)
            })
            .await
    }

    async fn installed_guilds(&self, tenant: TenantId) -> StoreResult<Vec<DiscordGuildId>> {
        self.reads().with(move |tx| owned(tx, tenant)).await
    }

    async fn owns_guild(&self, tenant: TenantId, guild: DiscordGuildId) -> StoreResult<bool> {
        let Ok(key) = i64::try_from(guild.get()) else {
            // Never stored, so nobody owns it.
            return Ok(false);
        };
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM discord_installations
                     WHERE tenant_id = ?1 AND guild_id = ?2)",
                    (tenant_key(tenant), key),
                    |row| row.get(0),
                )
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use polyzing_store::tenancy::{TenantSlug, TenantStore as _};
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;
    use rusqlite::Connection;

    use super::*;
    use crate::migrate::{MIGRATIONS, Migration, migrate};

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn guild(id: u64) -> DiscordGuildId {
        DiscordGuildId::new(id)
    }

    async fn two_tenants(dir: &TempDir) -> (SqliteStore, TenantId, TenantId) {
        let store = SqliteStore::open(
            &dir.path().join("polyzing.db"),
            Arc::new(ManualClock::new(T0)),
        )
        .await
        .unwrap();
        let a = store.ensure_default_tenant(T0).await.unwrap();
        let b = store
            .create_tenant(&TenantSlug::new("other").unwrap(), T0)
            .await
            .unwrap();
        (store, a, b)
    }

    #[tokio::test]
    async fn the_first_claim_owns_a_guild_and_another_tenant_never_takes_it() {
        let dir = TempDir::new().unwrap();
        let (store, a, b) = two_tenants(&dir).await;
        let claimed = store
            .claim_guilds(a, &[guild(30), guild(10), guild(10)], T0)
            .await
            .unwrap();
        assert_eq!(claimed, [guild(10), guild(30)]);

        let claimed = store
            .claim_guilds(b, &[guild(10), guild(20)], T0)
            .await
            .unwrap();
        assert_eq!(claimed, [guild(20)], "B gets only the unowned guild");
        assert_eq!(
            store.installed_guilds(a).await.unwrap(),
            [guild(10), guild(30)]
        );
        assert_eq!(store.installed_guilds(b).await.unwrap(), [guild(20)]);
        assert!(store.owns_guild(a, guild(10)).await.unwrap());
        assert!(!store.owns_guild(b, guild(10)).await.unwrap());
        assert!(!store.owns_guild(b, guild(99)).await.unwrap());
        assert!(!store.owns_guild(a, guild(u64::MAX)).await.unwrap());

        let again = store
            .claim_guilds(a, &[guild(10), guild(20)], T0)
            .await
            .unwrap();
        assert_eq!(again, [guild(10)], "a repeated claim changes nothing");
        assert!(store.claim_guilds(a, &[], T0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_guild_id_past_the_stored_range_is_refused() {
        let dir = TempDir::new().unwrap();
        let (store, a, _) = two_tenants(&dir).await;
        let error = store
            .claim_guilds(a, &[guild(1), guild(u64::MAX)], T0)
            .await
            .unwrap_err();
        assert!(matches!(error, StoreError::Backend(_)), "{error:?}");
        assert!(store.installed_guilds(a).await.unwrap().is_empty());
    }

    #[test]
    fn migration_0008_applies_after_the_later_migrations_once_written() {
        // This build, plus a reserved zero-byte stub after its last migration, as a later unit
        // may add.
        let last = MIGRATIONS.last().unwrap();
        let build: Vec<Migration> = MIGRATIONS
            .iter()
            .copied()
            .chain([Migration {
                version: last.version + 1,
                name: "reserved",
                sql: "",
            }])
            .collect();
        // A database migrated while 0008 was still a zero-byte stub, then by this build.
        let stubbed: Vec<Migration> = build
            .iter()
            .map(|migration| Migration {
                sql: if migration.version == 8 {
                    ""
                } else {
                    migration.sql
                },
                ..*migration
            })
            .collect();
        // Zero-byte stubs of other units are skipped until written, as 0008 was.
        let written = |migrations: &[Migration]| -> Vec<u32> {
            migrations
                .iter()
                .filter(|migration| !migration.sql.is_empty())
                .map(|migration| migration.version)
                .collect()
        };
        let later: Vec<u32> = written(&build)
            .into_iter()
            .filter(|version| *version > 8)
            .collect();
        assert!(!later.is_empty(), "this build has migrations after 0008");
        let mut conn = Connection::open_in_memory().unwrap();
        let first = migrate(&mut conn, &stubbed, T0).unwrap();
        // Every written migration but 0008 is applied, the last of this build included.
        assert_eq!(first, written(&stubbed));
        assert!(!first.contains(&8));
        let recorded = |conn: &Connection| -> Vec<u32> {
            conn.prepare("SELECT version FROM schema_migrations ORDER BY version")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let mut before = recorded(&conn);
        before.retain(|version| *version > 8);
        assert_eq!(before, later, "every later migration is recorded first");

        // The upgrade applies exactly 0008, after them, and nothing else.
        assert_eq!(migrate(&mut conn, &build, T0).unwrap(), [8]);
        assert_eq!(recorded(&conn), written(&build));
        assert!(migrate(&mut conn, &build, T0).unwrap().is_empty());
        let table: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'discord_installations')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(table);
    }
}
