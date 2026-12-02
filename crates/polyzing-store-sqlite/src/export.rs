//! Tenant export and deletion on SQLite (A §10.7).
//!
//! The export reads the tenant and every section in one read transaction on a read-only
//! connection of its own, so it sees one snapshot, has no time limit and never holds a pooled
//! reader. Each section is an allowlist of columns: a column not named there is never read, and
//! that is what keeps hashes, sessions, tokens and sealed blobs out. Each named column also has
//! the one kind of value it may hold, and a value of another type (a 32-byte hash where a 16-byte
//! id was expected, a float, text that is not JSON) fails the export instead of appearing in it.
//!
//! Deletion is one writer job: deleting the tenant's row cascades to every row it owns, as every
//! tenant table references `tenants` ON DELETE CASCADE, directly or through its parent. Its
//! queued delivery rows go in the same transaction, so `mark_sent`, which authorizes every
//! request in the writer, finds nothing to authorize afterwards. The same transaction raises the
//! instance's seq floor to the highest seq committed, so the deleted tenant's seqs are never
//! handed out again after a restart.

use std::path::Path;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, TenantId};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::export::{ExportRow, ExportSection, ExportedTenant, TenantDataStore};
use polyzing_store::tenancy::{Tenant, TenantSlug, UnknownTenantStatus};
use rusqlite::types::{Type, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, Transaction};
use serde_json::Value;
use uuid::Uuid;

use crate::pragmas::{self, PragmaError};
use crate::store::{SqliteStore, highest_seq, store_error};
use crate::tenancy::tenant_key;
use crate::writer::WriteLane;

/// What an exported column holds; `NULL` is `null` in every kind.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// A 16-byte id, written as a UUID.
    Id,
    /// An integer.
    Int,
    /// 0 or 1, written as a boolean.
    Bool,
    /// Text.
    Text,
    /// JSON text, written as the JSON it holds.
    Json,
}

/// One exported field: its name in the document, its column and what the column holds.
struct Field {
    name: &'static str,
    column: &'static str,
    kind: Kind,
}

/// A field named as its column.
const fn field(name: &'static str, kind: Kind) -> Field {
    Field {
        name,
        column: name,
        kind,
    }
}

/// A JSON column, named without its `_json` suffix.
const fn json(name: &'static str, column: &'static str) -> Field {
    Field {
        name,
        column,
        kind: Kind::Json,
    }
}

/// One section: the tenant's rows of `table` that match `filter`, in `order`.
struct Section {
    section: ExportSection,
    table: &'static str,
    filter: &'static str,
    order: &'static str,
    fields: &'static [Field],
}

/// The allowlist (A §10.7). Columns left out on purpose: sealed configs and target hashes of
/// destinations, content hashes, claim tokens and leases of delivery rows, render specs, and
/// bookkeeping only the store reads (state generations, config generations, epochs, last seqs).
/// Credentials, sessions, API keys, sources, the audit log and system events have no section.
const SECTIONS: [Section; 12] = [
    Section {
        section: ExportSection::Rules,
        table: "rules",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            field("status", Kind::Text),
            field("status_reason", Kind::Text),
            field("built_in", Kind::Bool),
            field("current_version", Kind::Int),
            field("created_at", Kind::Int),
            field("updated_at", Kind::Int),
            field("deleted_at", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::RuleVersions,
        table: "rule_versions",
        filter: "",
        order: "rule_id, version",
        fields: &[
            field("rule_id", Kind::Id),
            field("version", Kind::Int),
            json("body", "body_json"),
            field("trigger_kind", Kind::Text),
            field("saved_at", Kind::Int),
            field("activated_at", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::Lists,
        table: "lists",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            field("name", Kind::Text),
            field("kind", Kind::Text),
            field("created_at", Kind::Int),
            field("updated_at", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::ListMembers,
        table: "list_members",
        filter: "",
        order: "list_id, position",
        fields: &[
            field("list_id", Kind::Id),
            field("item", Kind::Text),
            field("label", Kind::Text),
            field("position", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::Destinations,
        table: "destinations",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            field("kind", Kind::Text),
            field("class", Kind::Text),
            field("name", Kind::Text),
            field("auto_route", Kind::Bool),
            field("status", Kind::Text),
            field("status_reason", Kind::Text),
            json("mentions", "mentions_json"),
            field("digest_every_ms", Kind::Int),
            field("digest_max_items", Kind::Int),
            json("default_format", "default_format_json"),
            field("quiet_schedule_id", Kind::Id),
            field("created_at", Kind::Int),
            field("updated_at", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::Mutes,
        table: "mutes",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            json("subject", "subject_json"),
            field("target_destination_id", Kind::Id),
            field("spare_at", Kind::Text),
            field("expires_at", Kind::Int),
            field("created_at", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::Schedules,
        table: "schedules",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            field("name", Kind::Text),
            json("schedule", "schedule_json"),
            field("created_at", Kind::Int),
            field("updated_at", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::Alerts,
        table: "alerts",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            field("rule_id", Kind::Id),
            field("rule_version", Kind::Int),
            field("fact_key", Kind::Text),
            field("fact_revision", Kind::Int),
            field("finality", Kind::Text),
            field("severity", Kind::Text),
            field("state", Kind::Text),
            field("origin", Kind::Text),
            field("flood_destination_id", Kind::Id),
            field("flood_latched", Kind::Bool),
            field("created_at", Kind::Int),
            field("acknowledged_at", Kind::Int),
            field("last_n", Kind::Int),
        ],
    },
    Section {
        section: ExportSection::AlertTransitions,
        table: "alert_transitions",
        filter: "",
        order: "seq",
        fields: &[
            field("id", Kind::Id),
            field("alert_id", Kind::Id),
            field("n", Kind::Int),
            field("kind", Kind::Text),
            field("seq", Kind::Int),
            field("at", Kind::Int),
            field("rule_version", Kind::Int),
            field("severity", Kind::Text),
            json("facts", "facts_json"),
            field("corrects", Kind::Id),
            field("event_id", Kind::Id),
        ],
    },
    Section {
        section: ExportSection::Deliveries,
        table: "deliveries",
        filter: "",
        order: "created_at, id",
        fields: &[
            field("id", Kind::Id),
            field("destination_id", Kind::Id),
            field("destination_kind", Kind::Text),
            field("alert_id", Kind::Id),
            field("transition_n", Kind::Int),
            field("digest_id", Kind::Id),
            field("status", Kind::Text),
            field("reason", Kind::Text),
            field("notify", Kind::Text),
            field("attempts", Kind::Int),
            field("created_at", Kind::Int),
            field("next_attempt_at", Kind::Int),
            field("last_attempt_at", Kind::Int),
            field("external_id", Kind::Text),
        ],
    },
    Section {
        section: ExportSection::Events,
        table: "events",
        filter: " AND source_id IS NOT NULL",
        order: "seq",
        fields: &[
            field("id", Kind::Id),
            field("seq", Kind::Int),
            field("source_id", Kind::Id),
            field("dedup_key", Kind::Text),
            field("fact_key", Kind::Text),
            field("kind", Kind::Text),
            field("severity", Kind::Text),
            field("occurred_at", Kind::Int),
            field("observed_at", Kind::Int),
            json("payload", "payload_json"),
        ],
    },
    Section {
        section: ExportSection::Usage,
        table: "usage_daily",
        filter: "",
        order: "day, metric",
        fields: &[
            field("day", Kind::Int),
            field("metric", Kind::Text),
            field("value", Kind::Int),
        ],
    },
];

impl TenantDataStore for SqliteStore {
    async fn export_tenant(&self, tenant: TenantId) -> StoreResult<Option<ExportedTenant>> {
        let path = self.path().to_owned();
        tokio::task::spawn_blocking(move || export(&path, tenant))
            .await
            .map_err(|error| StoreError::Backend(error.into()))?
    }

    async fn delete_tenant(&self, tenant: TenantId) -> StoreResult<()> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| delete(tx, tenant))
            .await
    }
}

/// Reads `tenant`'s export from the database at `path`; `None` for an unknown tenant.
fn export(path: &Path, tenant: TenantId) -> StoreResult<Option<ExportedTenant>> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut conn = Connection::open_with_flags(path, flags).map_err(store_error)?;
    pragmas::configure_reader(&conn, pragmas::BUSY_TIMEOUT).map_err(|error| match error {
        PragmaError::Sqlite(error) => store_error(error),
        error @ PragmaError::NotWal(_) => StoreError::Backend(error.into()),
    })?;
    let tx = conn.transaction().map_err(store_error)?;
    let key = tenant_key(tenant);
    let found = tx
        .query_row(
            "SELECT slug, status, config_revision, created_at FROM tenants WHERE id = ?1",
            [key],
            |row| header(row, tenant),
        )
        .optional()
        .map_err(store_error)?;
    let Some(found) = found else {
        return Ok(None);
    };
    let mut exported = ExportedTenant::new(found);
    for section in &SECTIONS {
        for row in rows(&tx, key, section).map_err(store_error)? {
            exported.push(section.section, row);
        }
    }
    Ok(Some(exported))
}

/// The tenant row of `id`: slug, status, config revision and creation time.
fn header(row: &Row<'_>, id: TenantId) -> rusqlite::Result<Tenant> {
    let invalid = |idx, error: Box<dyn std::error::Error + Send + Sync>| {
        rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, error)
    };
    let slug: String = row.get(0)?;
    let status: String = row.get(1)?;
    let revision: i64 = row.get(2)?;
    Ok(Tenant {
        id,
        slug: TenantSlug::new(&slug).map_err(|error| invalid(0, error.into()))?,
        status: status
            .parse()
            .map_err(|error: UnknownTenantStatus| invalid(1, error.into()))?,
        config_revision: u64::try_from(revision)
            .map(ConfigRevision::new)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(2, revision))?,
        created_at: UtcMillis::from_millis(row.get(3)?),
    })
}

/// The tenant's rows of `section`, each with its allowlisted fields only.
fn rows(
    tx: &Transaction<'_>,
    tenant: [u8; 16],
    section: &Section,
) -> rusqlite::Result<Vec<ExportRow>> {
    let columns: Vec<&str> = section.fields.iter().map(|field| field.column).collect();
    let sql = format!(
        "SELECT {} FROM {} WHERE tenant_id = ?1{} ORDER BY {}",
        columns.join(", "),
        section.table,
        section.filter,
        section.order
    );
    let mut statement = tx.prepare(&sql)?;
    statement
        .query_map([tenant], |row| {
            section
                .fields
                .iter()
                .enumerate()
                .map(|(idx, field)| Ok((field.name.to_owned(), value(row, idx, field)?)))
                .collect()
        })?
        .collect()
}

/// Column `idx` of `row` as `field` exports it, refusing any value of another kind.
fn value(row: &Row<'_>, idx: usize, field: &Field) -> rusqlite::Result<Value> {
    let invalid = |error: Box<dyn std::error::Error + Send + Sync>, found: Type| {
        rusqlite::Error::FromSqlConversionFailure(idx, found, error)
    };
    Ok(match (field.kind, row.get_ref(idx)?) {
        (_, ValueRef::Null) => Value::Null,
        (Kind::Id, ValueRef::Blob(bytes)) => Uuid::from_slice(bytes)
            .map_err(|error| invalid(error.into(), Type::Blob))?
            .to_string()
            .into(),
        (Kind::Int, ValueRef::Integer(number)) => number.into(),
        (Kind::Bool, ValueRef::Integer(flag @ (0 | 1))) => (flag == 1).into(),
        (Kind::Text, ValueRef::Text(text)) => std::str::from_utf8(text)
            .map_err(|error| invalid(error.into(), Type::Text))?
            .into(),
        (Kind::Json, ValueRef::Text(text)) => {
            serde_json::from_slice(text).map_err(|error| invalid(error.into(), Type::Text))?
        }
        (_, found) => {
            return Err(rusqlite::Error::InvalidColumnType(
                idx,
                field.column.to_owned(),
                found.data_type(),
            ));
        }
    })
}

/// Deletes the tenant's row, and with it every row it owns.
fn delete(tx: &Transaction<'_>, tenant: TenantId) -> StoreResult<()> {
    let key = tenant_key(tenant);
    let default: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM instance WHERE default_tenant_id = ?1)",
            [key],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    if default {
        return Err(StoreError::Conflict);
    }
    // The tenant may hold the highest seqs; the floor keeps a restart from handing them out
    // again (migration 0015). A refused deletion rolls it back with the job.
    let highest = highest_seq(tx).map_err(store_error)?;
    let raised = tx
        .execute(
            "UPDATE instance SET seq_floor = max(seq_floor, ?1)",
            [highest.get()],
        )
        .map_err(store_error)?;
    if raised != 1 {
        return Err(StoreError::Backend(
            format!("the instance row is missing: {raised} rows updated").into(),
        ));
    }
    match tx
        .execute("DELETE FROM tenants WHERE id = ?1", [key])
        .map_err(store_error)?
    {
        0 => Err(StoreError::NotFound),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `field` makes of the value `sql` selects.
    fn read(sql: &str, kind: Kind) -> rusqlite::Result<Value> {
        let conn = Connection::open_in_memory().unwrap();
        let field = Field {
            name: "value",
            column: "value",
            kind,
        };
        conn.query_row(sql, [], |row| value(row, 0, &field))
    }

    #[test]
    fn an_id_is_sixteen_bytes_so_no_hash_token_or_sealed_blob_passes_as_one() {
        assert_eq!(
            read("SELECT zeroblob(16)", Kind::Id).unwrap(),
            Value::from(Uuid::nil().to_string())
        );
        for sql in [
            "SELECT zeroblob(32)",
            "SELECT zeroblob(10)",
            "SELECT zeroblob(0)",
            "SELECT 'text'",
            "SELECT 7",
        ] {
            assert!(read(sql, Kind::Id).is_err(), "{sql}");
        }
    }

    #[test]
    fn every_kind_takes_null_and_only_its_own_type() {
        for kind in [Kind::Id, Kind::Int, Kind::Bool, Kind::Text, Kind::Json] {
            assert_eq!(read("SELECT NULL", kind).unwrap(), Value::Null);
            assert!(read("SELECT 1.5", kind).is_err(), "{kind:?} takes no float");
        }
        assert_eq!(read("SELECT 1", Kind::Bool).unwrap(), Value::Bool(true));
        assert_eq!(read("SELECT 0", Kind::Bool).unwrap(), Value::Bool(false));
        assert!(read("SELECT 2", Kind::Bool).is_err());
        assert_eq!(read("SELECT -3", Kind::Int).unwrap(), Value::from(-3));
        assert!(read("SELECT zeroblob(4)", Kind::Text).is_err());
        assert!(read("SELECT 'not json'", Kind::Json).is_err());
        assert_eq!(
            read("SELECT '{\"a\":[1]}'", Kind::Json).unwrap(),
            serde_json::json!({"a": [1]})
        );
    }
}
