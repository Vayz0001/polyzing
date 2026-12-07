//! Discord bot installations (migration 0008) and their button allowlists (migration 0017) on
//! SQLite: `DiscordInstallationStore` on `SqliteStore`.
//!
//! A guild, role or user id is stored as its snowflake, an `INTEGER`; one past `i64::MAX` is
//! refused as a backend error rather than wrapped. An allowlist row is written only in the
//! transaction that checks its tenant owns the guild, and goes with the installation. Claims go through the writer's control lane, reads through
//! the read pool, and every query names the tenant.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{ButtonAllow, DiscordGuildId, MAX_BUTTON_ALLOWS};
use polyzing_store::discord::{AllowOutcome, DiscordInstallationStore};
use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::{Row, Transaction};

use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::writer::WriteLane;

/// A guild id as stored.
#[derive(Debug, thiserror::Error)]
#[error("a Discord guild id past the stored range")]
struct GuildOutOfRange;

/// A role or user id as stored.
#[derive(Debug, thiserror::Error)]
#[error("a Discord role or user id past the stored range")]
struct AllowOutOfRange;

fn guild_key(guild: DiscordGuildId) -> StoreResult<i64> {
    i64::try_from(guild.get()).map_err(|_| StoreError::Backend(GuildOutOfRange.into()))
}

/// An allowlist entry as stored: its `kind` and id, or `None` past the stored range.
fn allow_key(allow: ButtonAllow) -> Option<(&'static str, i64)> {
    let (kind, id) = match allow {
        ButtonAllow::Role(role) => ("role", role.get()),
        ButtonAllow::User(user) => ("user", user.get()),
    };
    i64::try_from(id).ok().map(|id| (kind, id))
}

fn allow_at(row: &Row<'_>) -> rusqlite::Result<ButtonAllow> {
    let kind: String = row.get(0)?;
    let stored: i64 = row.get(1)?;
    let id = u64::try_from(stored)
        .ok()
        .and_then(std::num::NonZeroU64::new)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(1, stored))?;
    match kind.as_str() {
        "role" => Ok(ButtonAllow::Role(id.into())),
        "user" => Ok(ButtonAllow::User(id.into())),
        _ => Err(rusqlite::Error::InvalidColumnType(
            0,
            "kind".to_owned(),
            rusqlite::types::Type::Text,
        )),
    }
}

/// Adds `(kind, id)` to `guild`'s allowlist in `tenant`, within the cap.
fn allow(
    tx: &Transaction<'_>,
    tenant: TenantId,
    guild: i64,
    (kind, id): (&'static str, i64),
    now: UtcMillis,
) -> StoreResult<AllowOutcome> {
    let tenant = tenant_key(tenant);
    let (owned, present, held): (bool, bool, i64) = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM discord_installations
                 WHERE tenant_id = ?1 AND guild_id = ?2),
             EXISTS (SELECT 1 FROM discord_button_allows
                 WHERE tenant_id = ?1 AND guild_id = ?2 AND kind = ?3 AND discord_id = ?4),
             (SELECT count(*) FROM discord_button_allows WHERE tenant_id = ?1 AND guild_id = ?2)",
            (tenant, guild, kind, id),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(store_error)?;
    if !owned {
        return Err(StoreError::NotFound);
    }
    if present {
        return Ok(AllowOutcome::AlreadyAllowed);
    }
    if usize::try_from(held).map_or(true, |held| held >= MAX_BUTTON_ALLOWS) {
        return Ok(AllowOutcome::Full);
    }
    tx.execute(
        "INSERT INTO discord_button_allows (tenant_id, guild_id, kind, discord_id, added_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        (tenant, guild, kind, id, now.as_millis()),
    )
    .map_err(store_error)?;
    Ok(AllowOutcome::Added)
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

    async fn button_allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> StoreResult<Vec<ButtonAllow>> {
        let Ok(guild) = i64::try_from(guild.get()) else {
            // Never stored, so never installed.
            return Ok(Vec::new());
        };
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(
                    "SELECT kind, discord_id FROM discord_button_allows
                     WHERE tenant_id = ?1 AND guild_id = ?2 ORDER BY kind, discord_id",
                )?;
                rows.query_map((tenant_key(tenant), guild), allow_at)?
                    .collect()
            })
            .await
    }

    async fn allow_button(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
        now: UtcMillis,
    ) -> StoreResult<AllowOutcome> {
        let guild = guild_key(guild).map_err(|_| StoreError::NotFound)?;
        let key = allow_key(allow).ok_or_else(|| StoreError::Backend(AllowOutOfRange.into()))?;
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                self::allow(tx, tenant, guild, key, now)
            })
            .await
    }

    async fn disallow_button(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> StoreResult<bool> {
        let (Ok(guild), Some((kind, id))) = (i64::try_from(guild.get()), allow_key(allow)) else {
            // Never stored, so not on any list.
            return Ok(false);
        };
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.execute(
                    "DELETE FROM discord_button_allows
                     WHERE tenant_id = ?1 AND guild_id = ?2 AND kind = ?3 AND discord_id = ?4",
                    (tenant_key(tenant), guild, kind, id),
                )
                .map(|deleted| deleted > 0)
                .map_err(store_error)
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

    use polyzing_core::seams::{DiscordRoleId, DiscordUserId, MAX_BUTTON_ALLOWS};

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

    fn role(id: u64) -> ButtonAllow {
        ButtonAllow::Role(DiscordRoleId::new(id))
    }

    fn user(id: u64) -> ButtonAllow {
        ButtonAllow::User(DiscordUserId::new(id))
    }

    #[tokio::test]
    async fn an_allowlist_lists_roles_then_users_and_adds_and_removes_each_once() {
        let dir = TempDir::new().unwrap();
        let (store, a, _) = two_tenants(&dir).await;
        store.claim_guilds(a, &[guild(10)], T0).await.unwrap();
        assert!(
            store
                .button_allowlist(a, guild(10))
                .await
                .unwrap()
                .is_empty()
        );
        for allow in [user(7), role(5), role(3)] {
            let added = store.allow_button(a, guild(10), allow, T0).await.unwrap();
            assert_eq!(added, AllowOutcome::Added, "{allow:?}");
        }
        assert_eq!(
            store.button_allowlist(a, guild(10)).await.unwrap(),
            [role(3), role(5), user(7)]
        );
        let again = store.allow_button(a, guild(10), role(5), T0).await.unwrap();
        assert_eq!(again, AllowOutcome::AlreadyAllowed);
        // The same number as a user is another entry.
        let as_user = store.allow_button(a, guild(10), user(5), T0).await.unwrap();
        assert_eq!(as_user, AllowOutcome::Added);

        assert!(store.disallow_button(a, guild(10), role(5)).await.unwrap());
        assert!(!store.disallow_button(a, guild(10), role(5)).await.unwrap());
        assert!(!store.disallow_button(a, guild(10), role(99)).await.unwrap());
        assert_eq!(
            store.button_allowlist(a, guild(10)).await.unwrap(),
            [role(3), user(5), user(7)]
        );
    }

    #[tokio::test]
    async fn an_allowlist_is_its_guilds_and_its_tenants_only() {
        let dir = TempDir::new().unwrap();
        let (store, a, b) = two_tenants(&dir).await;
        store
            .claim_guilds(a, &[guild(10), guild(30)], T0)
            .await
            .unwrap();
        store.claim_guilds(b, &[guild(20)], T0).await.unwrap();
        store.allow_button(a, guild(10), role(5), T0).await.unwrap();
        store.allow_button(b, guild(20), role(5), T0).await.unwrap();
        assert!(
            store
                .button_allowlist(a, guild(30))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.button_allowlist(a, guild(10)).await.unwrap(),
            [role(5)]
        );
        // Another tenant's guild reads as empty and cannot be written, like an unowned one.
        assert!(
            store
                .button_allowlist(b, guild(10))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .button_allowlist(a, guild(20))
                .await
                .unwrap()
                .is_empty()
        );
        for (tenant, other) in [(b, guild(10)), (a, guild(20)), (a, guild(99))] {
            let refused = store.allow_button(tenant, other, role(6), T0).await;
            assert!(matches!(refused, Err(StoreError::NotFound)), "{refused:?}");
            assert!(!store.disallow_button(tenant, other, role(5)).await.unwrap());
        }
        assert_eq!(
            store.button_allowlist(a, guild(10)).await.unwrap(),
            [role(5)]
        );
        assert_eq!(
            store.button_allowlist(b, guild(20)).await.unwrap(),
            [role(5)]
        );
        assert!(
            store
                .button_allowlist(a, guild(u64::MAX))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_allowlist_holds_at_most_its_cap() {
        let dir = TempDir::new().unwrap();
        let (store, a, _) = two_tenants(&dir).await;
        store
            .claim_guilds(a, &[guild(10), guild(30)], T0)
            .await
            .unwrap();
        let cap = u64::try_from(MAX_BUTTON_ALLOWS).unwrap();
        for id in 1..=cap {
            let allow = if id % 2 == 0 { role(id) } else { user(id) };
            let added = store.allow_button(a, guild(10), allow, T0).await.unwrap();
            assert_eq!(added, AllowOutcome::Added, "{id}");
        }
        let full = store.allow_button(a, guild(10), role(cap + 2), T0).await;
        assert_eq!(full.unwrap(), AllowOutcome::Full);
        let present = store.allow_button(a, guild(10), role(2), T0).await;
        assert_eq!(present.unwrap(), AllowOutcome::AlreadyAllowed);
        assert_eq!(
            store.button_allowlist(a, guild(10)).await.unwrap().len(),
            MAX_BUTTON_ALLOWS
        );
        // The cap is per guild.
        let other = store.allow_button(a, guild(30), role(cap + 2), T0).await;
        assert_eq!(other.unwrap(), AllowOutcome::Added);
        assert!(store.disallow_button(a, guild(10), role(2)).await.unwrap());
        let room = store.allow_button(a, guild(10), role(cap + 2), T0).await;
        assert_eq!(room.unwrap(), AllowOutcome::Added);
    }

    #[tokio::test]
    async fn an_id_past_the_stored_range_is_refused_and_changes_nothing() {
        let dir = TempDir::new().unwrap();
        let (store, a, _) = two_tenants(&dir).await;
        store.claim_guilds(a, &[guild(10)], T0).await.unwrap();
        for allow in [role(u64::MAX), user(u64::MAX)] {
            let refused = store.allow_button(a, guild(10), allow, T0).await;
            assert!(
                matches!(refused, Err(StoreError::Backend(_))),
                "{refused:?}"
            );
            assert!(!store.disallow_button(a, guild(10), allow).await.unwrap());
        }
        assert!(
            store
                .button_allowlist(a, guild(10))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_uninstalled_guild_takes_its_allowlist_with_it() {
        let dir = TempDir::new().unwrap();
        let (store, a, _) = two_tenants(&dir).await;
        store
            .claim_guilds(a, &[guild(10), guild(30)], T0)
            .await
            .unwrap();
        for g in [guild(10), guild(30)] {
            store.allow_button(a, g, role(5), T0).await.unwrap();
            store.allow_button(a, g, user(7), T0).await.unwrap();
        }
        store
            .writer()
            .run(WriteLane::Control, |tx, _| {
                tx.execute("DELETE FROM discord_installations WHERE guild_id = 10", [])
                    .map_err(store_error)
            })
            .await
            .unwrap();
        let rows = |guild_id: i64| {
            let store = store.clone();
            async move {
                store
                    .reads()
                    .with(move |tx| {
                        tx.query_row(
                            "SELECT count(*) FROM discord_button_allows WHERE guild_id = ?1",
                            [guild_id],
                            |row| row.get::<_, i64>(0),
                        )
                    })
                    .await
                    .unwrap()
            }
        };
        assert_eq!(rows(10).await, 0);
        assert_eq!(rows(30).await, 2);
        // Installed again, it starts with an empty list.
        store.claim_guilds(a, &[guild(10)], T0).await.unwrap();
        assert!(
            store
                .button_allowlist(a, guild(10))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn migration_0017_adds_the_allowlist_to_a_database_at_the_previous_version() {
        let previous: Vec<Migration> = MIGRATIONS
            .iter()
            .copied()
            .filter(|migration| migration.version < 17)
            .collect();
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate(&mut conn, &previous, T0).unwrap();
        conn.execute_batch(
            "INSERT INTO tenants (id, slug, status, created_at)
             VALUES (x'00000000000000000000000000000001', 'a', 'active', 0);
             INSERT INTO discord_installations (guild_id, tenant_id, installed_at)
             VALUES (10, x'00000000000000000000000000000001', 0);",
        )
        .unwrap();

        let through_17: Vec<Migration> = MIGRATIONS
            .iter()
            .copied()
            .filter(|migration| migration.version <= 17)
            .collect();
        assert_eq!(migrate(&mut conn, &through_17, T0).unwrap(), [17]);
        let installed: i64 = conn
            .query_row("SELECT count(*) FROM discord_installations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(installed, 1, "the installation is kept");
        let insert = "INSERT INTO discord_button_allows (tenant_id, guild_id, kind, discord_id,
                 added_at) VALUES (x'00000000000000000000000000000001', ?1, ?2, ?3, 0)";
        conn.execute(insert, (10, "role", 5)).unwrap();
        for (guild_id, kind, id) in [
            (10, "role", 5),
            (11, "role", 5),
            (10, "member", 6),
            (10, "user", 0),
        ] {
            assert!(
                conn.execute(insert, (guild_id, kind, id)).is_err(),
                "{guild_id} {kind} {id}"
            );
        }
        conn.execute("DELETE FROM tenants", []).unwrap();
        let left: i64 = conn
            .query_row("SELECT count(*) FROM discord_button_allows", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(left, 0, "the tenant's erasure takes its allowlist");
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
