//! Events and connector dedup on SQLite: the `events` table of migration 0002, the
//! `public_events` table as migration 0016 keys it, `retention_marks` reads and `EventStore` on
//! `SqliteStore`.

use std::collections::HashSet;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{EventId, Seq, SourceId, TenantId};
use polyzing_store::error::StoreResult;
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventOrigin, EventStore, KindPattern, NewEvent,
    StoredEvent, StoredPublicEvent, StreamTopic,
};
use rusqlite::{OptionalExtension, Row, Transaction, params};

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, Query};
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;
use crate::writer::SeqAlloc;

const EVENT_COLUMNS: &str = "tenant_id, id, seq, source_id, dedup_key, fact_key, kind, severity, \
    occurred_at, observed_at, payload_json, content_hash";

/// Inserts one event of a batch (`BatchItem::Event`), giving a tenant event the next `seq`.
/// `TxError::Conflict` when its dedup key or fact key is already committed. A public fact
/// already stored under its id with the same fact key, revision and content hash is kept as it
/// is; under another id, or its id with other content, it is `TxError::Conflict`.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure.
pub fn insert_event(
    tx: &Transaction<'_>,
    seq: &mut SeqAlloc,
    event: &NewEvent,
) -> Result<(), TxError> {
    let payload = col::json_text(&event.payload)?;
    let hash = event.content_hash.as_bytes();
    let (tenant, source, dedup_key, severity) = match &event.origin {
        EventOrigin::Public => {
            let inserted = tx
                .prepare_cached(
                    "INSERT INTO public_events (fact_key, revision, id, kind, occurred_at,
                         observed_at, payload_json, content_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT DO NOTHING",
                )?
                .execute(params![
                    event.fact_key.as_str(),
                    event.revision,
                    event.id.as_uuid().as_bytes(),
                    event.kind,
                    event.occurred_at.as_millis(),
                    event.observed_at.as_millis(),
                    payload,
                    hash,
                ])?;
            if inserted > 0 {
                return Ok(());
            }
            // The row the engine names, written again: kept as it is.
            let same: bool = tx
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM public_events
                         WHERE id = ?1 AND fact_key = ?2 AND revision = ?3 AND content_hash = ?4)",
                )?
                .query_row(
                    params![
                        event.id.as_uuid().as_bytes(),
                        event.fact_key.as_str(),
                        event.revision,
                        hash,
                    ],
                    |row| row.get(0),
                )?;
            return if same { Ok(()) } else { Err(TxError::Conflict) };
        }
        EventOrigin::Connector {
            tenant,
            source,
            dedup_key,
            severity,
        } => (*tenant, Some(*source), dedup_key.client(), *severity),
        EventOrigin::System { tenant, severity } => (*tenant, None, None, *severity),
    };
    let seq = seq.next_seq()?;
    let inserted = tx
        .prepare_cached(&format!(
            "INSERT INTO events ({EVENT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) ON CONFLICT DO NOTHING"
        ))?
        .execute(params![
            tenant_key(tenant),
            event.id.as_uuid().as_bytes(),
            seq.get(),
            source.map(|source| *source.as_uuid().as_bytes()),
            dedup_key,
            event.fact_key.as_str(),
            event.kind,
            severity.as_str(),
            event.occurred_at.as_millis(),
            event.observed_at.as_millis(),
            payload,
            hash,
        ])?;
    if inserted == 0 {
        return Err(TxError::Conflict);
    }
    Ok(())
}

/// A row of `EVENT_COLUMNS`.
fn stored_event(row: &Row<'_>) -> rusqlite::Result<StoredEvent> {
    Ok(StoredEvent {
        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
        id: EventId::from_uuid(col::uuid(row, 1)?),
        seq: col::seq(row, 2)?,
        source: col::opt_uuid(row, 3)?.map(SourceId::from_uuid),
        dedup_key: col::opt_parsed(row, 4)?,
        fact_key: col::parsed(row, 5)?,
        kind: row.get(6)?,
        severity: col::parsed(row, 7)?,
        occurred_at: col::millis(row, 8)?,
        observed_at: col::millis(row, 9)?,
        payload: col::json(row, 10)?,
        content_hash: col::hash(row, 11)?,
    })
}

/// The retained events under the client keys among `keys`; a server-assigned key matches
/// nothing.
fn lookup_dedup(tx: &Transaction<'_>, keys: &[DedupLookup]) -> rusqlite::Result<Vec<DedupHit>> {
    // A key asked for twice would otherwise be found twice when the copies land in two chunks.
    let mut seen = HashSet::new();
    let client: Vec<(&DedupLookup, &str)> = keys
        .iter()
        .filter_map(|lookup| lookup.key.client().map(|key| (lookup, key)))
        .filter(|(lookup, key)| seen.insert((lookup.tenant, lookup.source, *key)))
        .collect();
    let mut hits = Vec::new();
    for chunk in client.chunks(CHUNK) {
        let mut query = Query::new(
            "SELECT tenant_id, source_id, dedup_key, id, content_hash FROM events
             WHERE (tenant_id, source_id, dedup_key) IN (VALUES ",
        );
        for (index, (lookup, key)) in chunk.iter().enumerate() {
            if index > 0 {
                query.sql(", ");
            }
            query
                .sql("(")
                .bind(tenant_key(lookup.tenant).to_vec())
                .sql(", ")
                .bind(lookup.source.as_uuid().as_bytes().to_vec())
                .sql(", ")
                .bind((*key).to_owned())
                .sql(")");
        }
        query.sql(")");
        hits.extend(query.rows(tx, |row| {
            Ok(DedupHit {
                lookup: DedupLookup {
                    tenant: TenantId::from_uuid(col::uuid(row, 0)?),
                    source: SourceId::from_uuid(col::uuid(row, 1)?),
                    key: col::parsed(row, 2)?,
                },
                event: EventId::from_uuid(col::uuid(row, 3)?),
                content_hash: col::hash(row, 4)?,
            })
        })?);
    }
    Ok(hits)
}

/// The public event rows of the facts among `keys`, each once.
fn public_events_for_facts(
    tx: &Transaction<'_>,
    keys: &[FactKey],
) -> rusqlite::Result<Vec<StoredPublicEvent>> {
    // A key twice would otherwise find its rows twice when the copies land in two chunks.
    let mut keys: Vec<&FactKey> = keys.iter().collect();
    keys.sort_unstable();
    keys.dedup();
    let mut rows = Vec::new();
    for chunk in keys.chunks(CHUNK) {
        let mut query = Query::new(
            "SELECT id, fact_key, revision, kind, occurred_at, observed_at, payload_json,
                 content_hash
             FROM public_events WHERE 1",
        );
        query.any_of("fact_key", chunk.iter().map(|key| key.as_str().to_owned()));
        rows.extend(query.rows(tx, |row| {
            Ok(StoredPublicEvent {
                id: EventId::from_uuid(col::uuid(row, 0)?),
                fact_key: col::parsed(row, 1)?,
                revision: col::int(row, 2)?,
                kind: row.get(3)?,
                occurred_at: col::millis(row, 4)?,
                observed_at: col::millis(row, 5)?,
                payload: col::json(row, 6)?,
                content_hash: col::hash(row, 7)?,
            })
        })?);
    }
    Ok(rows)
}

/// The ids among `ids` of the tenant's stored events, each once.
fn events_present(
    tx: &Transaction<'_>,
    tenant: TenantId,
    ids: &[EventId],
) -> rusqlite::Result<Vec<EventId>> {
    let mut ids: Vec<EventId> = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut present = Vec::new();
    for chunk in ids.chunks(CHUNK) {
        let mut query = Query::new("SELECT id FROM events WHERE tenant_id = ");
        query.bind(tenant_key(tenant).to_vec()).any_of(
            "id",
            chunk.iter().map(|id| id.as_uuid().as_bytes().to_vec()),
        );
        present.extend(query.rows(tx, |row| Ok(EventId::from_uuid(col::uuid(row, 0)?)))?);
    }
    Ok(present)
}

fn events_after(
    tx: &Transaction<'_>,
    tenant: TenantId,
    after: Seq,
    filter: &EventFilter,
    limit: NonZeroU32,
) -> rusqlite::Result<Vec<StoredEvent>> {
    let mut query = Query::new(&format!(
        "SELECT {EVENT_COLUMNS} FROM events WHERE tenant_id = "
    ));
    query
        .bind(tenant_key(tenant).to_vec())
        .sql(" AND seq > ")
        .bind(after.get());
    if !filter.kinds.is_empty() {
        query.sql(" AND (");
        for (index, pattern) in filter.kinds.iter().enumerate() {
            if index > 0 {
                query.sql(" OR ");
            }
            match pattern {
                KindPattern::Exact(kind) => query.sql("kind = ").bind(kind.clone()),
                KindPattern::Prefix(prefix) => query
                    .sql("substr(kind, 1, length(")
                    .bind(prefix.clone())
                    .sql(")) = ")
                    .bind(prefix.clone()),
            };
        }
        query.sql(")");
    }
    query.any_of(
        "source_id",
        filter
            .sources
            .iter()
            .map(|source| source.as_uuid().as_bytes().to_vec()),
    );
    query
        .sql(" ORDER BY seq LIMIT ")
        .bind(i64::from(limit.get()));
    query.rows(tx, stored_event)
}

impl EventStore for SqliteStore {
    async fn lookup_dedup(&self, keys: &[DedupLookup]) -> StoreResult<Vec<DedupHit>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let keys = keys.to_vec();
        self.engine_reader()
            .with(move |tx| lookup_dedup(tx, &keys))
            .await
    }

    async fn public_events_for_facts(
        &self,
        keys: &[FactKey],
    ) -> StoreResult<Vec<StoredPublicEvent>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let keys = keys.to_vec();
        self.engine_reader()
            .with(move |tx| public_events_for_facts(tx, &keys))
            .await
    }

    async fn events_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &EventFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<StoredEvent>> {
        let filter = filter.clone();
        self.reads()
            .with(move |tx| events_after(tx, tenant, after, &filter, limit))
            .await
    }

    async fn events_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<StoredEvent>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(&format!(
                    "SELECT {EVENT_COLUMNS} FROM events
                     WHERE tenant_id = ?1 AND occurred_at >= ?2 AND occurred_at < ?3
                     ORDER BY occurred_at, seq LIMIT ?4"
                ))?;
                rows.query_map(
                    params![
                        tenant_key(tenant),
                        from.as_millis(),
                        to.as_millis(),
                        limit.get()
                    ],
                    stored_event,
                )?
                .collect()
            })
            .await
    }

    async fn event(&self, tenant: TenantId, id: EventId) -> StoreResult<Option<StoredEvent>> {
        self.reads()
            .with(move |tx| {
                tx.prepare_cached(&format!(
                    "SELECT {EVENT_COLUMNS} FROM events WHERE tenant_id = ?1 AND id = ?2"
                ))?
                .query_row(
                    params![tenant_key(tenant), id.as_uuid().as_bytes()],
                    stored_event,
                )
                .optional()
            })
            .await
    }

    async fn events_present(&self, tenant: TenantId, ids: &[EventId]) -> StoreResult<Vec<EventId>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = ids.to_vec();
        self.reads()
            .with(move |tx| events_present(tx, tenant, &ids))
            .await
    }

    async fn pruned_through(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
    ) -> StoreResult<Option<Seq>> {
        self.reads()
            .with(move |tx| {
                tx.prepare_cached(
                    "SELECT pruned_through_seq FROM retention_marks
                     WHERE tenant_id = ?1 AND topic = ?2",
                )?
                .query_row(params![tenant_key(tenant), topic.as_str()], |row| {
                    col::seq(row, 0)
                })
                .optional()
            })
            .await
    }
}
