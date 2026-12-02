//! The pruner on SQLite (A §10.4): each batch is one writer job on the facts lane, removing at
//! most its limit of rows and moving its stream's retention mark in the same transaction.
//!
//! Events and alerts are read a page at a time in `seq` order from the batch's cursor, and the
//! pass over them stops at the first row young enough to keep, so rows committed after a clock
//! step back wait for a later pass rather than going early. A protected row (A §10.4: referenced
//! by an open alert or a pending delivery) is passed over, and so is kept below the mark. The
//! other targets delete the oldest matching rows by an index, and a batch that removed its limit
//! asks for another.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::rules::ast::{ListKind, RuleStatus};
use polyzing_core::usage::UsageMetric;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::StreamTopic;
use polyzing_store::retention::{PruneBatch, PruneCursor, PruneTarget, Pruned, RetentionStore};
use polyzing_store::usage::{GaugeSample, UtcDay};
use rusqlite::{Transaction, params};

use crate::batch::TxError;
use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::usage::sample_gauge;
use crate::writer::WriteLane;

/// A page of the tenant's alerts by `last_seq`: rowid, `last_seq`, the time of the latest
/// transition, and whether the alert is kept: an open detector signal, an unacknowledged flood
/// trip, an open unacknowledged alert of the built-in system rule, or one with a delivery row that
/// may still be sent (pending, leased, retrying, or digested into a window not sent yet).
const ALERTS_PAGE: &str = "
    SELECT a.rowid, a.last_seq, t.at,
        (a.state = 'open' AND substr(a.fact_key, 1, 4) = 'sig:')
        OR (a.acknowledged_at IS NULL AND (a.origin = 'flood_trip'
            OR (a.state = 'open' AND EXISTS (SELECT 1 FROM rules r
                WHERE r.id = a.rule_id AND r.tenant_id = a.tenant_id AND r.built_in = 1))))
        OR EXISTS (SELECT 1 FROM deliveries d WHERE d.alert_id = a.id AND (
            d.status IN ('pending', 'leased', 'retrying')
            OR (d.status = 'digested' AND EXISTS (SELECT 1 FROM digests g
                WHERE g.id = d.digest_id AND (g.closed_at IS NULL OR EXISTS (
                    SELECT 1 FROM deliveries s WHERE s.id = g.delivery_id
                    AND s.status IN ('pending', 'leased', 'retrying')))))))
    FROM alerts a JOIN alert_transitions t ON t.alert_id = a.id AND t.n = a.last_n
    WHERE a.tenant_id = ?1 AND a.last_seq > ?2
    ORDER BY a.last_seq LIMIT ?3";

/// A page of the tenant's events by `seq`: rowid, `seq`, `observed_at`, and whether the event
/// is kept: an alert transition reflects it, or it is a `system.rule_route_dropped` whose rule is
/// undeleted at the version it names, so activation does not raise it again.
const EVENTS_PAGE: &str = "
    SELECT e.rowid, e.seq, e.observed_at,
        EXISTS (SELECT 1 FROM alert_transitions t WHERE t.event_id = e.id)
        OR (e.kind = 'system.rule_route_dropped' AND EXISTS (SELECT 1 FROM rules r
            WHERE r.id = unhex(substr(json_extract(e.payload_json, '$.payload.details.rule_id'), 5))
                AND r.tenant_id = e.tenant_id AND r.deleted_at IS NULL
                AND r.current_version
                    = json_extract(e.payload_json, '$.payload.details.rule_version')))
    FROM events e WHERE e.tenant_id = ?1 AND e.seq > ?2
    ORDER BY e.seq LIMIT ?3";

/// The tenant's delivery rows of alerts created before ?2 that can no longer be sent. Digest
/// windows and their members go with [`DIGESTS_PAGE`].
const DELIVERIES: &str = "
    DELETE FROM deliveries WHERE rowid IN (SELECT rowid FROM deliveries
        WHERE tenant_id = ?1 AND created_at < ?2 AND digest_id IS NULL
            AND status NOT IN ('pending', 'leased', 'retrying')
        LIMIT ?3)";

/// The tenant's digest windows closed before ?2 whose delivery row, if any, can no longer be sent.
const DIGESTS_PAGE: &str = "
    SELECT g.rowid, g.id FROM digests g
    WHERE g.tenant_id = ?1 AND g.closed_at IS NOT NULL AND g.closed_at < ?2
        AND NOT EXISTS (SELECT 1 FROM deliveries s WHERE s.id = g.delivery_id
            AND s.status IN ('pending', 'leased', 'retrying'))
    ORDER BY g.closed_at LIMIT ?3";

const AUDIT_LOG: &str = "
    DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log
        WHERE tenant_id = ?1 AND at < ?2 ORDER BY at, id LIMIT ?3)";

/// The tenant's rules deleted before ?2 that no alert references; their versions, lists and
/// remaining state go with them.
const DELETED_RULES: &str = "
    DELETE FROM rules WHERE rowid IN (SELECT r.rowid FROM rules r
        WHERE r.tenant_id = ?1 AND r.deleted_at < ?2
            AND NOT EXISTS (SELECT 1 FROM alerts a
                WHERE a.tenant_id = r.tenant_id AND a.rule_id = r.id)
        LIMIT ?3)";

/// Tombstones of destinations deleted before ?2 that no delivery row, digest window or system
/// notice names any more.
const DELETED_DESTINATIONS: &str = "
    DELETE FROM deleted_destinations WHERE rowid IN (SELECT x.rowid FROM deleted_destinations x
        WHERE x.tenant_id = ?1 AND x.deleted_at < ?2
            AND NOT EXISTS (SELECT 1 FROM deliveries d
                WHERE d.tenant_id = x.tenant_id AND d.destination_id = x.destination_id)
            AND NOT EXISTS (SELECT 1 FROM digests g
                WHERE g.tenant_id = x.tenant_id AND g.destination_id = x.destination_id)
            AND NOT EXISTS (SELECT 1 FROM system_notices n
                WHERE n.tenant_id = x.tenant_id AND n.destination_id = x.destination_id)
        LIMIT ?3)";

const SEEN_FACTS: &str = "
    DELETE FROM seen_facts WHERE rowid IN (SELECT rowid FROM seen_facts
        WHERE seen_at < ?1 ORDER BY seen_at LIMIT ?2)";

const SUPPRESSIONS: &str = "
    DELETE FROM suppressions WHERE id IN (SELECT id FROM suppressions
        WHERE at < ?1 ORDER BY at LIMIT ?2)";

/// ?1 is a UTC day number: rows of the days before it go.
const RULE_COUNTERS: &str = "
    DELETE FROM rule_counters WHERE rowid IN (SELECT rowid FROM rule_counters
        WHERE day < ?1 LIMIT ?2)";

/// ?1 is a UTC day number: rows of the days before it go.
const USAGE: &str = "
    DELETE FROM usage_daily WHERE rowid IN (SELECT rowid FROM usage_daily
        WHERE day < ?1 LIMIT ?2)";

const PUBLIC_EVENTS: &str = "
    DELETE FROM public_events WHERE rowid IN (SELECT p.rowid FROM public_events p
        WHERE p.observed_at < ?1
            AND NOT EXISTS (SELECT 1 FROM alert_transitions t WHERE t.event_id = p.id)
        ORDER BY p.observed_at LIMIT ?2)";

impl RetentionStore for SqliteStore {
    async fn prune(&self, batch: PruneBatch) -> StoreResult<Pruned> {
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                prune_batch(tx, &batch).map_err(store_error)
            })
            .await
    }

    async fn sample_gauges(&self, tenant: TenantId, at: UtcMillis) -> StoreResult<()> {
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                for (metric, value) in gauges(tx, tenant).map_err(store_error)? {
                    let sample = GaugeSample::new(tenant, metric, at, value)
                        .map_err(|error| StoreError::Backend(error.into()))?;
                    sample_gauge(tx, &sample).map_err(|error| match error {
                        TxError::Conflict => StoreError::Conflict,
                        TxError::Sqlite(error) => store_error(error),
                    })?;
                }
                Ok(())
            })
            .await
    }
}

/// Runs `batch` inside the writer's transaction.
fn prune_batch(tx: &Transaction<'_>, batch: &PruneBatch) -> rusqlite::Result<Pruned> {
    let before = batch.before.as_millis();
    let limit = batch.limit;
    let day = UtcDay::of(batch.before).number();
    match batch.target {
        PruneTarget::Alerts(tenant) => prune_stream(
            tx,
            &Stream {
                tenant,
                topic: StreamTopic::Alerts,
                page: ALERTS_PAGE,
                delete: "DELETE FROM alerts WHERE rowid = ?1",
            },
            batch,
        ),
        PruneTarget::Events(tenant) => prune_stream(
            tx,
            &Stream {
                tenant,
                topic: StreamTopic::Events,
                page: EVENTS_PAGE,
                delete: "DELETE FROM events WHERE rowid = ?1",
            },
            batch,
        ),
        PruneTarget::Digests(tenant) => prune_digests(tx, tenant, before, limit),
        PruneTarget::Deliveries(tenant) => tenant_rows(tx, DELIVERIES, tenant, before, limit),
        PruneTarget::AuditLog(tenant) => tenant_rows(tx, AUDIT_LOG, tenant, before, limit),
        PruneTarget::DeletedRules(tenant) => tenant_rows(tx, DELETED_RULES, tenant, before, limit),
        PruneTarget::DeletedDestinations(tenant) => {
            tenant_rows(tx, DELETED_DESTINATIONS, tenant, before, limit)
        }
        PruneTarget::SeenFacts => instance_rows(tx, SEEN_FACTS, before, limit),
        PruneTarget::Suppressions => instance_rows(tx, SUPPRESSIONS, before, limit),
        PruneTarget::RuleCounters => instance_rows(tx, RULE_COUNTERS, day, limit),
        PruneTarget::Usage => instance_rows(tx, USAGE, day, limit),
        PruneTarget::PublicEvents => instance_rows(tx, PUBLIC_EVENTS, before, limit),
    }
}

/// What a batch that deletes with one statement reports: another batch when it removed its
/// limit, as more rows may match.
fn deleted(removed: usize, limit: NonZeroU32) -> Pruned {
    let removed = u32::try_from(removed).unwrap_or(u32::MAX);
    Pruned {
        removed,
        next: (removed >= limit.get()).then_some(PruneCursor::START),
    }
}

fn tenant_rows(
    tx: &Transaction<'_>,
    sql: &str,
    tenant: TenantId,
    before: i64,
    limit: NonZeroU32,
) -> rusqlite::Result<Pruned> {
    let removed =
        tx.prepare_cached(sql)?
            .execute(params![tenant_key(tenant), before, limit.get()])?;
    Ok(deleted(removed, limit))
}

fn instance_rows(
    tx: &Transaction<'_>,
    sql: &str,
    before: i64,
    limit: NonZeroU32,
) -> rusqlite::Result<Pruned> {
    let removed = tx
        .prepare_cached(sql)?
        .execute(params![before, limit.get()])?;
    Ok(deleted(removed, limit))
}

/// One of the two streams a cursor reads, with the page it is read by and how a row goes.
struct Stream {
    tenant: TenantId,
    topic: StreamTopic,
    /// Selects rowid, seq, time and kept after ?2 for tenant ?1, at most ?3, in `seq` order.
    page: &'static str,
    /// Deletes rowid ?1.
    delete: &'static str,
}

/// One page of a stream: removes its rows older than the batch's `before` that are not kept,
/// up to the first row that is young enough, and moves the stream's mark to the highest `seq`
/// removed. The cursor is the last `seq` looked at.
fn prune_stream(
    tx: &Transaction<'_>,
    stream: &Stream,
    batch: &PruneBatch,
) -> rusqlite::Result<Pruned> {
    // Read whole before deleting: SQLite leaves a query undefined once its table changes.
    let page = tx
        .prepare_cached(stream.page)?
        .query_map(
            params![
                tenant_key(stream.tenant),
                batch.from.raw(),
                batch.limit.get()
            ],
            |row| {
                Ok::<_, rusqlite::Error>((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut delete = tx.prepare_cached(stream.delete)?;
    let mut removed = 0_u32;
    let mut last = batch.from.raw();
    let mut highest = None;
    for &(rowid, seq, at, kept) in &page {
        if at >= batch.before.as_millis() {
            return finish(tx, stream, highest, removed, None);
        }
        last = seq;
        if !kept {
            delete.execute([rowid])?;
            removed = removed.saturating_add(1);
            highest = Some(seq);
        }
    }
    let full = page.len() >= limit_usize(batch.limit);
    let next = full.then_some(PruneCursor::from_raw(last));
    finish(tx, stream, highest, removed, next)
}

/// Records the stream's mark when the page removed rows, and reports the page.
fn finish(
    tx: &Transaction<'_>,
    stream: &Stream,
    highest: Option<i64>,
    removed: u32,
    next: Option<PruneCursor>,
) -> rusqlite::Result<Pruned> {
    if let Some(highest) = highest {
        tx.prepare_cached(
            "INSERT INTO retention_marks (tenant_id, topic, pruned_through_seq)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (tenant_id, topic) DO UPDATE
             SET pruned_through_seq = max(pruned_through_seq, excluded.pruned_through_seq)",
        )?
        .execute(params![
            tenant_key(stream.tenant),
            stream.topic.as_str(),
            highest
        ])?;
    }
    Ok(Pruned { removed, next })
}

/// Removes whole digest windows, each with its member rows and its delivery row, until the batch
/// has removed its limit of rows.
fn prune_digests(
    tx: &Transaction<'_>,
    tenant: TenantId,
    before: i64,
    limit: NonZeroU32,
) -> rusqlite::Result<Pruned> {
    let mut page = tx.prepare_cached(DIGESTS_PAGE)?;
    let windows = page
        .query_map(params![tenant_key(tenant), before, limit.get()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut rows = tx.prepare_cached("DELETE FROM deliveries WHERE digest_id = ?1")?;
    let mut window = tx.prepare_cached("DELETE FROM digests WHERE rowid = ?1")?;
    let mut removed = 0_usize;
    for (rowid, id) in &windows {
        removed = removed
            .saturating_add(rows.execute([id])?)
            .saturating_add(window.execute([rowid])?);
        if removed >= limit_usize(limit) {
            return Ok(deleted(removed, limit));
        }
    }
    let full = windows.len() >= limit_usize(limit);
    Ok(Pruned {
        removed: u32::try_from(removed).unwrap_or(u32::MAX),
        next: full.then_some(PruneCursor::START),
    })
}

fn limit_usize(limit: NonZeroU32) -> usize {
    usize::try_from(limit.get()).unwrap_or(usize::MAX)
}

/// The tenant's gauges now: distinct followed wallets, counted as `Limits::wallets` counts them,
/// and active rules other than the built-in one.
fn gauges(tx: &Transaction<'_>, tenant: TenantId) -> rusqlite::Result<[(UsageMetric, u32); 2]> {
    let tenant = tenant_key(tenant);
    let wallets: u32 = tx
        .prepare_cached(
            "SELECT count(DISTINCT m.item) FROM list_members m JOIN lists l ON l.id = m.list_id
             WHERE m.tenant_id = ?1 AND l.kind = ?2",
        )?
        .query_row(params![tenant, ListKind::Wallets.as_str()], |row| {
            row.get(0)
        })?;
    let rules: u32 = tx
        .prepare_cached(
            "SELECT count(*) FROM rules
             WHERE tenant_id = ?1 AND built_in = 0 AND deleted_at IS NULL AND status = ?2",
        )?
        .query_row(params![tenant, RuleStatus::Active.as_str()], |row| {
            row.get(0)
        })?;
    Ok([
        (UsageMetric::WalletsFollowedMax, wallets),
        (UsageMetric::ActiveRulesMax, rules),
    ])
}

#[cfg(test)]
mod tests {
    use polyzing_core::event::kinds::SystemKind;

    use super::*;

    #[test]
    fn the_events_page_names_the_dropped_route_kind_as_the_engine_stores_it() {
        let kind = format!("'{}'", SystemKind::RuleRouteDropped.as_str());
        assert!(EVENTS_PAGE.contains(&kind));
    }
}
