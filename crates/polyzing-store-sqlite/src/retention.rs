//! The pruner on SQLite (A §10.4): each batch is one writer job on the facts lane, removing at
//! most its limit of rows and moving its stream's retention mark in the same transaction.
//!
//! Events and alerts are read a page at a time in `seq` order from the batch's cursor, and the
//! pass over them stops at the first row young enough to keep, so rows committed after a clock
//! step back wait for a later pass rather than going early. A protected row (A §10.4: referenced
//! by an open alert or a pending delivery) is passed over, and so is kept below the mark. The
//! other targets delete the oldest matching rows by an index, and a batch that removed its limit
//! asks for another.
//!
//! The limit counts every row a batch deletes, children included: an alert's delivery rows and
//! transitions, a digest window's rows, a deleted rule's versions. An alert is deleted whole in
//! one batch, as a writer reading or correcting it must never meet it without its firing: a batch
//! starts an alert only when all its rows fit in what is left of the limit, and an alert larger
//! than the whole limit takes a batch of its own. Its rows are bounded by its revisions times its
//! destinations. A digest window's delivery row goes in its first batch, so no replay or retry
//! sends it once its members start going, and the members and the window follow over as many
//! batches as they need. A deleted rule's rows go over several batches too, children first.
//!
//! The firing rows of an open detector signal stay whatever their age, in a digest window or
//! not: its clear is routed to the destinations of its firing rows (A §7.2), and the receiver must
//! get it.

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
use crate::rules::save::detector_keys;
use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::usage::sample_gauge;
use crate::writer::WriteLane;

/// A page of the tenant's alerts by `last_seq`: rowid, `last_seq`, the time of the latest
/// transition, whether the alert is kept, and its rows with its transitions and delivery rows.
/// It is kept when it is an open detector signal, a latched flood trip not acknowledged yet (it
/// holds its destination until then), an open unacknowledged alert of the built-in system rule
/// other than a flood trip, or one with a delivery row that may still be sent: pending, leased,
/// retrying, or digested into a window not sent yet or whose delivery a replay can send again.
const ALERTS_PAGE: &str = "
    SELECT a.rowid, a.last_seq, t.at,
        (a.state = 'open' AND substr(a.fact_key, 1, 4) = 'sig:')
        OR (a.acknowledged_at IS NULL AND (
            (a.origin = 'flood_trip' AND a.flood_latched = 1)
            OR (a.origin <> 'flood_trip' AND a.state = 'open' AND EXISTS (SELECT 1 FROM rules r
                WHERE r.id = a.rule_id AND r.tenant_id = a.tenant_id AND r.built_in = 1))))
        OR EXISTS (SELECT 1 FROM deliveries d WHERE d.alert_id = a.id AND (
            d.status IN ('pending', 'leased', 'retrying')
            OR (d.status = 'digested' AND EXISTS (SELECT 1 FROM digests g
                WHERE g.id = d.digest_id AND (g.closed_at IS NULL OR EXISTS (
                    SELECT 1 FROM deliveries s WHERE s.id = g.delivery_id
                    AND (s.status IN ('pending', 'leased', 'retrying')
                        OR (s.status = 'skipped' AND s.reason = 'destination_changed')))))))),
        1 + (SELECT count(*) FROM alert_transitions n WHERE n.alert_id = a.id)
            + (SELECT count(*) FROM deliveries d WHERE d.alert_id = a.id)
    FROM alerts a JOIN alert_transitions t ON t.alert_id = a.id AND t.n = a.last_n
    WHERE a.tenant_id = ?1 AND a.last_seq > ?2
    ORDER BY a.last_seq LIMIT ?3";

/// A page of the tenant's events by `seq`: rowid, `seq`, `observed_at`, whether the event is
/// kept, and its one row. It is kept when an alert transition reflects it, or it is a `system.rule_route_dropped` whose rule is
/// undeleted at the version it names, so activation does not raise it again.
const EVENTS_PAGE: &str = "
    SELECT e.rowid, e.seq, e.observed_at,
        EXISTS (SELECT 1 FROM alert_transitions t WHERE t.event_id = e.id)
        OR (e.kind = 'system.rule_route_dropped' AND EXISTS (SELECT 1 FROM rules r
            WHERE r.id = unhex(substr(json_extract(e.payload_json, '$.payload.details.rule_id'), 5))
                AND r.tenant_id = e.tenant_id AND r.deleted_at IS NULL
                AND r.current_version
                    = json_extract(e.payload_json, '$.payload.details.rule_version'))),
        1
    FROM events e WHERE e.tenant_id = ?1 AND e.seq > ?2
    ORDER BY e.seq LIMIT ?3";

/// The tenant's delivery rows of alerts created before ?2 that can no longer be sent, except the
/// firing rows of an open detector signal. Digest windows and their members go with
/// [`DIGESTS_PAGE`].
const DELIVERIES: &str = "
    DELETE FROM deliveries WHERE rowid IN (SELECT d.rowid FROM deliveries d
        WHERE d.tenant_id = ?1 AND d.created_at < ?2 AND d.digest_id IS NULL
            AND d.status NOT IN ('pending', 'leased', 'retrying')
            AND NOT (d.transition_n = 1 AND EXISTS (SELECT 1 FROM alerts a
                WHERE a.id = d.alert_id AND a.state = 'open'
                    AND substr(a.fact_key, 1, 4) = 'sig:'))
        LIMIT ?3)";

/// The tenant's digest windows closed before ?2 whose delivery row, if any, can no longer be
/// sent, and that hold no firing row of an open detector signal.
const DIGESTS_PAGE: &str = "
    SELECT g.rowid, g.id FROM digests g
    WHERE g.tenant_id = ?1 AND g.closed_at IS NOT NULL AND g.closed_at < ?2
        AND NOT EXISTS (SELECT 1 FROM deliveries s WHERE s.id = g.delivery_id
            AND s.status IN ('pending', 'leased', 'retrying'))
        AND NOT EXISTS (SELECT 1 FROM deliveries m JOIN alerts a ON a.id = m.alert_id
            WHERE m.digest_id = g.id AND m.transition_n = 1 AND a.state = 'open'
                AND substr(a.fact_key, 1, 4) = 'sig:')
    ORDER BY g.closed_at LIMIT ?3";

/// The delivery row of digest window ?1, which sends its members.
const DIGEST_DELIVERY: &str = "
    DELETE FROM deliveries WHERE digest_id = ?1 AND transition_id IS NULL";

/// Up to ?2 members of digest window ?1.
const DIGEST_MEMBERS: &str = "
    DELETE FROM deliveries WHERE rowid IN (SELECT rowid FROM deliveries
        WHERE digest_id = ?1 LIMIT ?2)";

const AUDIT_LOG: &str = "
    DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log
        WHERE tenant_id = ?1 AND at < ?2 ORDER BY at, id LIMIT ?3)";

/// The tenant's rules deleted before ?2 that no alert references.
const DELETED_RULES_PAGE: &str = "
    SELECT r.rowid, r.id FROM rules r
    WHERE r.tenant_id = ?1 AND r.deleted_at < ?2
        AND NOT EXISTS (SELECT 1 FROM alerts a
            WHERE a.tenant_id = r.tenant_id AND a.rule_id = r.id)
    LIMIT ?3";

/// The tables whose rows go with a rule, each deleted up to ?3 rows of tenant ?1 and rule ?2 at a
/// time before the rule itself.
const RULE_CHILDREN: [&str; 5] = [
    "DELETE FROM rule_versions WHERE rowid IN (SELECT rowid FROM rule_versions
         WHERE tenant_id = ?1 AND rule_id = ?2 LIMIT ?3)",
    "DELETE FROM rule_lists WHERE rowid IN (SELECT rowid FROM rule_lists
         WHERE tenant_id = ?1 AND rule_id = ?2 LIMIT ?3)",
    "DELETE FROM rule_state WHERE rowid IN (SELECT rowid FROM rule_state
         WHERE tenant_id = ?1 AND rule_id = ?2 LIMIT ?3)",
    "DELETE FROM rule_counters WHERE rowid IN (SELECT rowid FROM rule_counters
         WHERE tenant_id = ?1 AND rule_id = ?2 LIMIT ?3)",
    "DELETE FROM suppressions WHERE rowid IN (SELECT rowid FROM suppressions
         WHERE tenant_id = ?1 AND rule_id = ?2 LIMIT ?3)",
];

/// The transitions of alert ?1, with their seqs.
const ALERT_TRANSITIONS: &str = "DELETE FROM alert_transitions WHERE alert_id = ?1 RETURNING seq";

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
                for (metric, value) in gauges(tx, tenant)? {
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
                remove: remove_alert,
            },
            batch,
        ),
        PruneTarget::Events(tenant) => prune_stream(
            tx,
            &Stream {
                tenant,
                topic: StreamTopic::Events,
                page: EVENTS_PAGE,
                remove: remove_event,
            },
            batch,
        ),
        PruneTarget::Digests(tenant) => prune_digests(tx, tenant, before, limit),
        PruneTarget::Deliveries(tenant) => tenant_rows(tx, DELIVERIES, tenant, before, limit),
        PruneTarget::AuditLog(tenant) => tenant_rows(tx, AUDIT_LOG, tenant, before, limit),
        PruneTarget::DeletedRules(tenant) => prune_deleted_rules(tx, tenant, before, limit),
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

/// Rows a statement deleted, as a batch counts them.
fn count(rows: usize) -> u32 {
    u32::try_from(rows).unwrap_or(u32::MAX)
}

/// What a batch that deletes with one statement reports: another batch when it removed its
/// limit, as more rows may match.
fn deleted(removed: u32, limit: NonZeroU32) -> Pruned {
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
    Ok(deleted(count(removed), limit))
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
    Ok(deleted(count(removed), limit))
}

/// One of the two streams a cursor reads, with the page it is read by and how a row goes.
struct Stream {
    tenant: TenantId,
    topic: StreamTopic,
    /// Selects rowid, seq, time, kept and the row's rows with its children after ?2 for tenant
    /// ?1, at most ?3, in `seq` order.
    page: &'static str,
    /// Deletes the row at a rowid and `seq` with its children.
    remove: fn(&Transaction<'_>, i64, i64) -> rusqlite::Result<Removed>,
}

/// What removing one stream row deleted: its rows with its children, and the highest `seq`
/// among them.
struct Removed {
    rows: u32,
    highest: Option<i64>,
}

/// An event has no children.
fn remove_event(tx: &Transaction<'_>, rowid: i64, seq: i64) -> rusqlite::Result<Removed> {
    let rows = tx
        .prepare_cached("DELETE FROM events WHERE rowid = ?1")?
        .execute([rowid])?;
    Ok(Removed {
        rows: count(rows),
        highest: Some(seq),
    })
}

/// An alert goes with its delivery rows and transitions, all in one batch.
fn remove_alert(tx: &Transaction<'_>, rowid: i64, _seq: i64) -> rusqlite::Result<Removed> {
    let id: Vec<u8> = tx
        .prepare_cached("SELECT id FROM alerts WHERE rowid = ?1")?
        .query_row([rowid], |row| row.get(0))?;
    let deliveries = tx
        .prepare_cached("DELETE FROM deliveries WHERE alert_id = ?1")?
        .execute([&id])?;
    let seqs = tx
        .prepare_cached(ALERT_TRANSITIONS)?
        .query_map([&id], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let alert = tx
        .prepare_cached("DELETE FROM alerts WHERE rowid = ?1")?
        .execute([rowid])?;
    let rows = count(deliveries)
        .saturating_add(count(seqs.len()))
        .saturating_add(count(alert));
    Ok(Removed {
        rows,
        highest: seqs.into_iter().max(),
    })
}

/// One page of a stream: removes its rows older than the batch's `before` that are not kept, up
/// to the first row that is young enough or does not fit in what is left of the batch's limit,
/// and moves the stream's mark to the highest `seq` removed. A row larger than the whole limit
/// is removed alone. The cursor is the last row passed.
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
                    row.get::<_, u32>(4)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let limit = batch.limit.get();
    let mut removed = 0_u32;
    let mut last = batch.from;
    let mut highest = None;
    for &(rowid, seq, at, kept, rows) in &page {
        if at >= batch.before.as_millis() {
            return finish(tx, stream, highest, removed, None);
        }
        if !kept {
            if removed > 0 && removed.saturating_add(rows) > limit {
                return finish(tx, stream, highest, removed, Some(last));
            }
            let removal = (stream.remove)(tx, rowid, seq)?;
            removed = removed.saturating_add(removal.rows);
            highest = highest.max(removal.highest);
        }
        last = PruneCursor::from_raw(seq);
    }
    let full = page.len() >= limit_usize(batch.limit);
    finish(tx, stream, highest, removed, full.then_some(last))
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

/// Removes digest windows, each with its delivery row, then its members, then itself, until the
/// batch has removed its limit of rows; a window with more rows than that goes over several
/// batches, its delivery row in the first so nothing sends it part-deleted.
fn prune_digests(
    tx: &Transaction<'_>,
    tenant: TenantId,
    before: i64,
    limit: NonZeroU32,
) -> rusqlite::Result<Pruned> {
    let windows = tx
        .prepare_cached(DIGESTS_PAGE)?
        .query_map(params![tenant_key(tenant), before, limit.get()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut delivery = tx.prepare_cached(DIGEST_DELIVERY)?;
    let mut members = tx.prepare_cached(DIGEST_MEMBERS)?;
    let mut window = tx.prepare_cached("DELETE FROM digests WHERE rowid = ?1")?;
    let mut removed = 0_u32;
    for (rowid, id) in &windows {
        removed = removed.saturating_add(count(delivery.execute([id])?));
        if removed >= limit.get() {
            return Ok(deleted(removed, limit));
        }
        let budget = limit.get() - removed;
        removed = removed.saturating_add(count(members.execute(params![id, budget])?));
        if removed >= limit.get() {
            return Ok(deleted(removed, limit));
        }
        removed = removed.saturating_add(count(window.execute([rowid])?));
        if removed >= limit.get() {
            return Ok(deleted(removed, limit));
        }
    }
    let full = windows.len() >= limit_usize(limit);
    Ok(Pruned {
        removed,
        next: full.then_some(PruneCursor::START),
    })
}

/// Removes deleted rules, each after the rows that go with it, until the batch has removed its
/// limit of rows; a rule with more rows than that goes over several batches.
fn prune_deleted_rules(
    tx: &Transaction<'_>,
    tenant: TenantId,
    before: i64,
    limit: NonZeroU32,
) -> rusqlite::Result<Pruned> {
    let tenant = tenant_key(tenant);
    let rules = tx
        .prepare_cached(DELETED_RULES_PAGE)?
        .query_map(params![tenant, before, limit.get()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut removed = 0_u32;
    for (rowid, id) in &rules {
        for children in RULE_CHILDREN {
            let budget = limit.get() - removed;
            let rows = tx
                .prepare_cached(children)?
                .execute(params![tenant, id, budget])?;
            removed = removed.saturating_add(count(rows));
            if removed >= limit.get() {
                return Ok(deleted(removed, limit));
            }
        }
        let rows = tx
            .prepare_cached("DELETE FROM rules WHERE rowid = ?1")?
            .execute([rowid])?;
        removed = removed.saturating_add(count(rows));
        if removed >= limit.get() {
            return Ok(deleted(removed, limit));
        }
    }
    let full = rules.len() >= limit_usize(limit);
    Ok(Pruned {
        removed,
        next: full.then_some(PruneCursor::START),
    })
}

fn limit_usize(limit: NonZeroU32) -> usize {
    usize::try_from(limit.get()).unwrap_or(usize::MAX)
}

/// The tenant's gauges now: distinct followed wallets and distinct book tokens with detectors,
/// each counted as its plan limit counts it, and active rules other than the built-in one.
fn gauges(tx: &Transaction<'_>, tenant: TenantId) -> StoreResult<[(UsageMetric, u32); 3]> {
    let tokens = detector_keys(tx, tenant, None).map_err(StoreError::from)?;
    let tokens = u32::try_from(tokens.len()).unwrap_or(u32::MAX);
    let (wallets, rules) = counts(tx, tenant).map_err(store_error)?;
    Ok([
        (UsageMetric::WalletsFollowedMax, wallets),
        (UsageMetric::ActiveRulesMax, rules),
        (UsageMetric::BookTokensMax, tokens),
    ])
}

/// The tenant's distinct followed wallets and active rules other than the built-in one.
fn counts(tx: &Transaction<'_>, tenant: TenantId) -> rusqlite::Result<(u32, u32)> {
    let tenant = tenant_key(tenant);
    let wallets = tx
        .prepare_cached(
            "SELECT count(DISTINCT m.item) FROM list_members m JOIN lists l ON l.id = m.list_id
             WHERE m.tenant_id = ?1 AND l.kind = ?2",
        )?
        .query_row(params![tenant, ListKind::Wallets.as_str()], |row| {
            row.get(0)
        })?;
    let rules = tx
        .prepare_cached(
            "SELECT count(*) FROM rules
             WHERE tenant_id = ?1 AND built_in = 0 AND deleted_at IS NULL AND status = ?2",
        )?
        .query_row(params![tenant, RuleStatus::Active.as_str()], |row| {
            row.get(0)
        })?;
    Ok((wallets, rules))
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
