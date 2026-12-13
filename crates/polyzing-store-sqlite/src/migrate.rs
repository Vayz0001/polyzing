//! The migrator: embedded `migrations/*.sql` applied in order, one transaction each, recorded with
//! a sha256; a changed applied file is a startup error and a zero-byte file is skipped and never
//! recorded (A §10.3).
//!
//! A zero-byte file is "not written yet", so the stubs created up front cannot brick a database,
//! and it is applied once it has content, even after a higher number. Migrations are
//! forward-only: a database that records a migration this build does not have is refused, so an
//! older binary never runs on a newer schema.

use polyzing_core::clock::UtcMillis;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

/// One migration file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    /// Its number, `NNNN` in the file name.
    pub version: u32,
    /// The file name without `.sql`.
    pub name: &'static str,
    /// Its SQL; empty while the file is a zero-byte stub.
    pub sql: &'static str,
}

impl Migration {
    /// The sha256 of its SQL, as recorded in `schema_migrations`.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        let digest = ring::digest::digest(&ring::digest::SHA256, self.sql.as_bytes());
        let mut sha = [0; 32];
        sha.copy_from_slice(digest.as_ref());
        sha
    }

    /// Whether the file is a zero-byte stub, which is skipped and never recorded.
    #[must_use]
    pub const fn is_stub(&self) -> bool {
        self.sql.is_empty()
    }
}

macro_rules! migrations {
    ($($version:literal $name:literal),* $(,)?) => {
        [$(Migration {
            version: $version,
            name: $name,
            sql: include_str!(concat!("../migrations/", $name, ".sql")),
        }),*]
    };
}

/// Every migration of this build, in order. Each file has one owner (BUILD-PLAN 0.1).
pub const MIGRATIONS: &[Migration] = &migrations![
    1 "0001_instance_tenants",
    2 "0002_events_alerts",
    3 "0003_auth",
    4 "0004_rules",
    5 "0005_markets",
    6 "0006_chain",
    7 "0007_positions",
    8 "0008_discord_bot",
    9 "0009_delivery_followups",
    10 "0010_flood_assignments",
    11 "0011_delivery_disable",
    12 "0012_system_notices",
    13 "0013_audit_destination_target",
    14 "0014_retention",
    15 "0015_seq_floor",
    16 "0016_public_events_by_content",
    17 "0017_discord_button_allows",
    18 "0018_deliveries_unsent",
];

/// Why the database cannot be migrated. Every variant stops startup.
#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    /// An applied migration's file changed since it was applied.
    #[error("migration {name} changed after it was applied; restore the file it was applied from")]
    Modified {
        /// Its file name without `.sql`.
        name: &'static str,
    },
    /// The database records a migration this build does not have: it was migrated by a newer
    /// build.
    #[error("the database has migration {version}, which this build does not know")]
    Unknown {
        /// The recorded number.
        version: i64,
    },
    /// A migration failed and rolled back; it is not recorded.
    #[error("migration {name} failed: {source}")]
    Failed {
        /// Its file name without `.sql`.
        name: &'static str,
        /// SQLite's error.
        #[source]
        source: rusqlite::Error,
    },
    /// Reading or writing `schema_migrations` failed.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

/// The migrations of `migrations` that `conn`'s database has not applied, stubs left out, in
/// order. For `polyzing migrate --check`.
///
/// # Errors
///
/// [`MigrateError::Modified`] or [`MigrateError::Unknown`] when the applied ones do not match
/// `migrations`, or any SQLite error.
pub fn pending<'m>(
    conn: &Connection,
    migrations: &'m [Migration],
) -> Result<Vec<&'m Migration>, MigrateError> {
    create_table(conn)?;
    let applied = applied(conn)?;
    verify(&applied, migrations)?;
    Ok(migrations
        .iter()
        .filter(|migration| !migration.is_stub())
        .filter(|migration| {
            !applied
                .iter()
                .any(|(version, _)| *version == i64::from(migration.version))
        })
        .collect())
}

/// Applies the pending migrations of `migrations` in order, each in its own transaction that
/// also records it at `now`, and returns their numbers. Every applied migration is checked
/// first, so nothing runs on a database whose history does not match.
///
/// # Errors
///
/// As [`pending`]; [`MigrateError::Failed`] when a migration fails, after the ones before it
/// were applied.
pub fn migrate(
    conn: &mut Connection,
    migrations: &[Migration],
    now: UtcMillis,
) -> Result<Vec<u32>, MigrateError> {
    let pending = pending(conn, migrations)?;
    let mut done = Vec::with_capacity(pending.len());
    for migration in pending {
        apply(conn, migration, now)?;
        done.push(migration.version);
    }
    Ok(done)
}

/// [`pending`] for a caller holding no lock (`polyzing migrate --check`): the database at `path`
/// is opened read-only, in whatever journal mode it is (a restored backup is in rollback mode),
/// and neither the database nor its history table is written or created; a database without
/// one has every written migration pending. In WAL mode SQLite may create the `-wal` and
/// `-shm` files, which hold no data of their own, and a read-only directory then fails to open
/// with SQLite's error. A plain open, never `immutable`, so a writer's commits still in its WAL
/// are seen, through a symlink too. Blocking.
///
/// # Errors
///
/// As [`pending`], and any error opening the database.
pub fn pending_read_only<'m>(
    path: &Path,
    migrations: &'m [Migration],
) -> Result<Vec<&'m Migration>, MigrateError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let has_history: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |row| row.get(0),
    )?;
    let applied = if has_history {
        applied(&conn)?
    } else {
        Vec::new()
    };
    verify(&applied, migrations)?;
    Ok(migrations
        .iter()
        .filter(|migration| !migration.is_stub())
        .filter(|migration| {
            !applied
                .iter()
                .any(|(version, _)| *version == i64::from(migration.version))
        })
        .collect())
}

fn create_table(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            sha256 BLOB NOT NULL CHECK (length(sha256) = 32),
            applied_at INTEGER NOT NULL
        ) STRICT",
    )
}

/// The recorded migrations: number and sha256.
fn applied(conn: &Connection) -> rusqlite::Result<Vec<(i64, [u8; 32])>> {
    let mut rows =
        conn.prepare("SELECT version, sha256 FROM schema_migrations ORDER BY version")?;
    rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

fn verify(applied: &[(i64, [u8; 32])], migrations: &[Migration]) -> Result<(), MigrateError> {
    for &(version, sha) in applied {
        let migration = migrations
            .iter()
            .find(|migration| i64::from(migration.version) == version)
            .ok_or(MigrateError::Unknown { version })?;
        if migration.sha256() != sha {
            return Err(MigrateError::Modified {
                name: migration.name,
            });
        }
    }
    Ok(())
}

fn apply(conn: &mut Connection, migration: &Migration, now: UtcMillis) -> Result<(), MigrateError> {
    let failed = |source| MigrateError::Failed {
        name: migration.name,
        source,
    };
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(failed)?;
    tx.execute_batch(migration.sql).map_err(failed)?;
    tx.execute(
        "INSERT INTO schema_migrations (version, name, sha256, applied_at) VALUES (?1, ?2, ?3, ?4)",
        (
            migration.version,
            migration.name,
            migration.sha256(),
            now.as_millis(),
        ),
    )
    .map_err(failed)?;
    tx.commit().map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database at `path` in `mode` with every migration applied, closed.
    fn migrated(path: &Path, mode: &str) {
        let mut conn = Connection::open(path).unwrap();
        let _: String = conn
            .pragma_update_and_check(None, "journal_mode", mode, |row| row.get(0))
            .unwrap();
        migrate(&mut conn, MIGRATIONS, UtcMillis::from_millis(0)).unwrap();
        conn.close().unwrap();
    }

    /// Whether the database at `path` has a migration history table.
    fn has_history(path: &Path) -> bool {
        Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'schema_migrations')",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn a_read_only_check_never_writes_the_database_in_either_journal_mode() {
        for mode in ["wal", "delete"] {
            let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
            let path = dir.path().join("polyzing.db");
            migrated(&path, mode);
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                pending_read_only(&path, MIGRATIONS).unwrap().is_empty(),
                "{mode}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{mode}");
        }
    }

    #[test]
    fn a_read_only_check_of_a_database_without_history_creates_none() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let conn = Connection::open(&path).unwrap();
        let _: String = conn
            .pragma_update_and_check(None, "journal_mode", "wal", |row| row.get(0))
            .unwrap();
        conn.close().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let pending = pending_read_only(&path, MIGRATIONS).unwrap();
        let written = MIGRATIONS.iter().filter(|migration| !migration.is_stub());
        assert_eq!(pending.len(), written.count());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(!has_history(&path));
    }

    #[test]
    fn a_read_only_check_sees_what_a_live_writer_committed_to_its_wal() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        migrated(&path, "wal");
        // A running writer: its WAL holds a commit no checkpoint has copied yet.
        let writer = Connection::open(&path).unwrap();
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        writer
            .execute("DELETE FROM schema_migrations WHERE version = 1", [])
            .unwrap();
        // Through a symlink elsewhere too, whose name has no -wal beside it.
        let elsewhere = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let link = elsewhere.path().join("linked.db");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        for opened in [&path, &link] {
            let pending: Vec<u32> = pending_read_only(opened, MIGRATIONS)
                .unwrap()
                .into_iter()
                .map(|migration| migration.version)
                .collect();
            assert_eq!(pending, [1], "{}", opened.display());
        }
        drop(writer);
    }

    #[test]
    fn embedded_migrations_are_numbered_in_order_after_their_files() {
        let mut previous = 0;
        for migration in MIGRATIONS {
            assert_eq!(migration.version, previous + 1, "{}", migration.name);
            assert!(
                migration
                    .name
                    .starts_with(&format!("{:04}_", migration.version)),
                "{}",
                migration.name
            );
            previous = migration.version;
        }
    }
}
