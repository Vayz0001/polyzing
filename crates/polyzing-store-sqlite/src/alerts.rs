//! Alerts and transitions on SQLite: the `alerts` and `alert_transitions` tables of migration
//! 0002, the flood guard's `flood_assignments` of 0010, and `AlertStore` on `SqliteStore`.

use std::collections::HashMap;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationClass;
use polyzing_core::event::alert::{AlertTransition, TransitionKind, delivery_id};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    AlertId, DeliveryId, DestinationId, DigestId, EventId, RuleId, Seq, TenantId, TransitionId,
};
use polyzing_core::rules::firing::{FLOOD_LIMIT, FLOOD_WINDOW};
use polyzing_core::rules::policy::{DigestWindow, RouteOutcome};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{
    AlertDetail, AlertFilter, AlertFinalityChange, AlertMatch, AlertOrigin, AlertState, AlertStore,
    AlertSummary, Firing, FiringDelivery, FloodAssignment, FloodTrip, NewAlert, NewTransition,
    TransitionRow,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{DeliveryRecord, NewDelivery};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::Deserialize as _;
use serde_json::Value;
use uuid::Uuid;

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, FINALITIES, Query, TRANSITION_COLUMNS};
use crate::outbox::{self, STATUS_COLUMNS};
use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::writer::{SeqAlloc, WriteLane};

/// Inserts a new alert of a batch (`BatchItem::Alert`): the alert row, its `fired` transition
/// with the next `seq` and the event it reflects, and its delivery rows through
/// `outbox::insert_deliveries`. `TxError::Conflict` when the alert, transition or a delivery row
/// exists.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure, a firing
/// that is not transition 1 of kind `fired`, a delivery row of another transition or with
/// another id than its natural key, or an event that is neither the tenant's nor public.
pub fn insert_alert(
    tx: &Transaction<'_>,
    seq: &mut SeqAlloc,
    alert: &NewAlert,
) -> Result<(), TxError> {
    let fired = &alert.fired;
    if fired.n != NonZeroU32::MIN || fired.kind != TransitionKind::Fired {
        return Err(col::invalid("a new alert's transition is n = 1 and fired"));
    }
    let seq = seq.next_seq()?;
    let (origin, flood_destination, flood_latched) = match alert.origin {
        AlertOrigin::Rule => ("rule", None, None),
        AlertOrigin::Test => ("test", None, None),
        AlertOrigin::FloodTrip {
            destination,
            until_acknowledged,
        } => (
            "flood_trip",
            Some(*destination.as_uuid().as_bytes()),
            Some(until_acknowledged),
        ),
    };
    let inserted = tx
        .prepare_cached(
            "INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
                 content_hash, finality, severity, state, origin, flood_destination_id,
                 flood_latched, created_at, last_n, last_seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10, ?11, ?12, ?13, 1, ?14)
             ON CONFLICT DO NOTHING",
        )?
        .execute(params![
            tenant_key(alert.tenant),
            fired.alert_id.as_uuid().as_bytes(),
            fired.rule_id.as_uuid().as_bytes(),
            fired.rule_version.get(),
            alert.fact_key.as_str(),
            alert.fact_revision,
            alert.content_hash.as_bytes(),
            alert.finality.as_str(),
            fired.severity.as_str(),
            origin,
            flood_destination,
            flood_latched,
            fired.at.as_millis(),
            seq.get(),
        ])?;
    if inserted == 0 {
        return Err(TxError::Conflict);
    }
    insert_transition_row(tx, alert.tenant, fired, seq, alert.event)?;
    insert_bound_deliveries(tx, alert.tenant, fired, &alert.deliveries)
}

/// Inserts a later transition of a batch (`BatchItem::Transition`) with the next `seq`, updates
/// the alert row, and inserts its delivery rows. `TxError::Conflict` when the transition or a
/// delivery row exists.
///
/// The alert must be the tenant's, of the transition's rule, with `n - 1` as its latest
/// transition; otherwise the engine's view of it was stale, which is a conflict too.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure, a
/// transition of kind `fired`, or a delivery row or event that does not belong to it (as for
/// [`insert_alert`]).
pub fn insert_transition(
    tx: &Transaction<'_>,
    seq: &mut SeqAlloc,
    transition: &NewTransition,
) -> Result<(), TxError> {
    let t = &transition.transition;
    if t.kind == TransitionKind::Fired || t.n == NonZeroU32::MIN {
        return Err(col::invalid("a later transition is n > 1 and not fired"));
    }
    let seq = seq.next_seq()?;
    let updated = tx
        .prepare_cached(
            "UPDATE alerts SET rule_version = ?1, fact_revision = ?2, content_hash = ?3,
                 finality = ?4, severity = ?5, state = ?6, last_n = ?7, last_seq = ?8
             WHERE id = ?9 AND tenant_id = ?10 AND rule_id = ?11 AND last_n = ?7 - 1",
        )?
        .execute(params![
            t.rule_version.get(),
            transition.fact_revision,
            transition.content_hash.as_bytes(),
            transition.finality.as_str(),
            t.severity.as_str(),
            state_name(AlertState::after(t.kind)),
            t.n.get(),
            seq.get(),
            t.alert_id.as_uuid().as_bytes(),
            tenant_key(transition.tenant),
            t.rule_id.as_uuid().as_bytes(),
        ])?;
    if updated == 0 {
        return Err(TxError::Conflict);
    }
    insert_transition_row(tx, transition.tenant, t, seq, transition.event)?;
    insert_bound_deliveries(tx, transition.tenant, t, &transition.deliveries)
}

/// Inserts the delivery rows of `transition`, refusing any row that names another transition or
/// does not carry the natural-key id of its destination, so an item never writes a row for
/// another alert or tenant, then records the flood guard's assignments among them.
fn insert_bound_deliveries(
    tx: &Transaction<'_>,
    tenant: TenantId,
    transition: &AlertTransition,
    deliveries: &[NewDelivery],
) -> Result<(), TxError> {
    let bound = deliveries.iter().all(|row| {
        row.transition == transition.id && row.id == delivery_id(transition.id, row.destination)
    });
    if !bound {
        return Err(col::invalid(
            "a delivery row belongs to the transition it is committed with",
        ));
    }
    outbox::insert_deliveries(tx, deliveries)?;
    record_flood_assignments(tx, tenant, transition.at, deliveries)
}

/// Records each row route policy assigned as an immediate delivery to a destination it routed
/// as Human (`AlertStore::recent_flood_assignments`), whatever the outbox made of it, and
/// deletes the records that have left the flood window by `at`, the batch time. The class is
/// the one the engine routed with, read from the row's render spec, never the destination's
/// current class, which a saved but not yet activated change may already have moved. Only a
/// destination of the row's tenant is recorded, whether it still exists or was deleted since
/// routing: the engine restores the window by destination id alone, so a row naming another
/// tenant's destination must never count towards that destination's guard.
fn record_flood_assignments(
    tx: &Transaction<'_>,
    tenant: TenantId,
    at: UtcMillis,
    deliveries: &[NewDelivery],
) -> Result<(), TxError> {
    let mut immediate = deliveries
        .iter()
        .filter(|row| matches!(row.decision.outcome, RouteOutcome::Pending(_)))
        .filter(|row| routed_class(&row.render_spec) == Some(DestinationClass::Human))
        .peekable();
    if immediate.peek().is_none() {
        return Ok(());
    }
    let mut insert = tx.prepare_cached(
        "INSERT INTO flood_assignments (delivery_id, tenant_id, destination_id, at)
         SELECT ?1, ?2, ?3, ?4
         WHERE EXISTS (SELECT 1 FROM destinations WHERE tenant_id = ?2 AND id = ?3)
             OR EXISTS (SELECT 1 FROM deleted_destinations
                        WHERE tenant_id = ?2 AND destination_id = ?3)",
    )?;
    for row in immediate {
        insert.execute(params![
            row.id.as_uuid().as_bytes(),
            tenant_key(tenant),
            row.destination.as_uuid().as_bytes(),
            at.as_millis(),
        ])?;
    }
    tx.prepare_cached("DELETE FROM flood_assignments WHERE at <= ?1")?
        .execute([at.saturating_sub(FLOOD_WINDOW).as_millis()])?;
    Ok(())
}

/// The class a delivery row was routed for: the `class` tag of the `RenderSpec` the engine
/// resolved with the class it routed with. The store keeps the rest of the spec opaque; a spec
/// without the tag names no class, so its row is never counted.
fn routed_class(spec: &Value) -> Option<DestinationClass> {
    spec.get("class")
        .and_then(|class| DestinationClass::deserialize(class).ok())
}

fn insert_transition_row(
    tx: &Transaction<'_>,
    tenant: TenantId,
    t: &AlertTransition,
    seq: Seq,
    event: Option<EventId>,
) -> Result<(), TxError> {
    if let Some(event) = event {
        // The tenant's own event, or a public fact; never another tenant's event.
        let stored: bool = tx
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM events WHERE id = ?1 AND tenant_id = ?2)
                     OR EXISTS (SELECT 1 FROM public_events WHERE id = ?1)",
            )?
            .query_row(
                params![event.as_uuid().as_bytes(), tenant_key(tenant)],
                |row| row.get(0),
            )?;
        if !stored {
            return Err(col::invalid(
                "a transition's event is the tenant's or public, committed first",
            ));
        }
    }
    let inserted = tx
        .prepare_cached(
            "INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at,
                 rule_version, severity, facts_json, corrects, event_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) ON CONFLICT DO NOTHING",
        )?
        .execute(params![
            tenant_key(tenant),
            t.id.as_uuid().as_bytes(),
            t.alert_id.as_uuid().as_bytes(),
            t.n.get(),
            col::transition_kind_name(t.kind),
            seq.get(),
            t.at.as_millis(),
            t.rule_version.get(),
            t.severity.as_str(),
            col::json_text(&t.facts)?,
            t.corrects.map(|corrected| *corrected.as_uuid().as_bytes()),
            event.map(|event| *event.as_uuid().as_bytes()),
        ])?;
    if inserted == 0 {
        return Err(TxError::Conflict);
    }
    Ok(())
}

/// Updates an alert's finality without a transition (`BatchItem::AlertFinality`).
///
/// # Errors
///
/// [`TxError::Conflict`] when the tenant has no such alert, and [`TxError::Sqlite`] for any
/// SQLite failure.
pub fn set_alert_finality(
    tx: &Transaction<'_>,
    change: &AlertFinalityChange,
) -> Result<(), TxError> {
    let updated = tx
        .prepare_cached("UPDATE alerts SET finality = ?1 WHERE id = ?2 AND tenant_id = ?3")?
        .execute(params![
            change.finality.as_str(),
            change.alert.as_uuid().as_bytes(),
            tenant_key(change.tenant)
        ])?;
    if updated == 0 {
        return Err(TxError::Conflict);
    }
    Ok(())
}

const fn state_name(state: AlertState) -> &'static str {
    match state {
        AlertState::Open => "open",
        AlertState::Cleared => "cleared",
        AlertState::Retracted => "retracted",
    }
}

const STATES: [AlertState; 3] = [AlertState::Open, AlertState::Cleared, AlertState::Retracted];

/// The origin stored in columns `at..at + 3`: origin, flood destination, flood latch.
fn origin(row: &Row<'_>, at: usize) -> rusqlite::Result<AlertOrigin> {
    let name: String = row.get(at)?;
    match name.as_str() {
        "rule" => Ok(AlertOrigin::Rule),
        "test" => Ok(AlertOrigin::Test),
        "flood_trip" => Ok(AlertOrigin::FloodTrip {
            destination: DestinationId::from_uuid(col::uuid(row, at + 1)?),
            until_acknowledged: row.get(at + 2)?,
        }),
        _ => Err(col::undecodable(at, col::UnknownName(name))),
    }
}

/// Severities at or above `min`, for an `IN` filter.
fn at_least(min: Option<Severity>) -> Vec<String> {
    min.map(|min| {
        Severity::ALL
            .into_iter()
            .filter(|severity| *severity >= min)
            .map(|severity| severity.as_str().to_owned())
            .collect()
    })
    .unwrap_or_default()
}

/// Appends the parts of `filter` that read the alert row `a`, and the severity filter on
/// `severity_column`.
fn filter_alerts(query: &mut Query, filter: &AlertFilter, severity_column: &str) {
    query.any_of(
        "a.rule_id",
        filter
            .rules
            .iter()
            .map(|rule| rule.as_uuid().as_bytes().to_vec()),
    );
    query.any_of(severity_column, at_least(filter.min_severity));
    match filter.acknowledged {
        Some(true) => query.sql(" AND a.acknowledged_at IS NOT NULL"),
        Some(false) => query.sql(" AND a.acknowledged_at IS NULL"),
        None => query,
    };
    match filter.test {
        Some(true) => query.sql(" AND a.origin = 'test'"),
        Some(false) => query.sql(" AND a.origin <> 'test'"),
        None => query,
    };
}

const MATCH_COLUMNS: &str = "a.tenant_id, a.id, a.rule_id, a.rule_version, a.fact_key, \
    a.fact_revision, a.content_hash, a.finality, a.severity, a.state, a.origin, \
    a.flood_destination_id, a.flood_latched, a.last_n, f.rule_version, f.severity, f.at, \
    l.facts_json";

/// An alert with its firing `f` and its latest transition `l`.
const MATCH_FROM: &str = "FROM alerts a JOIN alert_transitions f ON f.alert_id = a.id AND f.n = 1 \
    JOIN alert_transitions l ON l.alert_id = a.id AND l.n = a.last_n";

/// A row of `MATCH_COLUMNS`, its firing's deliveries still to be added.
fn alert_match(row: &Row<'_>) -> rusqlite::Result<AlertMatch> {
    Ok(AlertMatch {
        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
        id: AlertId::from_uuid(col::uuid(row, 1)?),
        rule: RuleId::from_uuid(col::uuid(row, 2)?),
        rule_version: col::rule_version(row, 3)?,
        fact_key: col::parsed(row, 4)?,
        fact_revision: col::int(row, 5)?,
        content_hash: col::hash(row, 6)?,
        finality: col::name_of(row, 7, &FINALITIES, |finality| finality.as_str())?,
        severity: col::parsed(row, 8)?,
        state: col::name_of(row, 9, &STATES, state_name)?,
        origin: origin(row, 10)?,
        last_n: col::nonzero(row, 13)?,
        latest_facts: col::object(row, 17)?,
        firing: Firing {
            rule_version: col::rule_version(row, 14)?,
            severity: col::parsed(row, 15)?,
            at: col::millis(row, 16)?,
            deliveries: Vec::new(),
        },
    })
}

/// Fills in the firing delivery rows of `matches`, a chunk of alerts at a time.
fn with_firings(
    tx: &Transaction<'_>,
    mut matches: Vec<AlertMatch>,
) -> rusqlite::Result<Vec<AlertMatch>> {
    let mut rows: HashMap<Uuid, Vec<FiringDelivery>> = HashMap::new();
    for chunk in matches.chunks(CHUNK) {
        let mut query = Query::new(&format!(
            "SELECT d.alert_id, d.destination_id, {STATUS_COLUMNS}, g.closes_at
                 FROM deliveries d LEFT JOIN digests g ON g.id = d.digest_id
                 WHERE d.transition_n = 1"
        ));
        query.any_of(
            "d.alert_id",
            chunk
                .iter()
                .map(|alert| alert.id.as_uuid().as_bytes().to_vec()),
        );
        query.sql(" ORDER BY d.alert_id, d.destination_id");
        for (alert, delivery) in query.rows(tx, |row| {
            let status = outbox::status(row, 2)?;
            let digest = match (col::opt_uuid(row, 4)?, col::opt_millis(row, 6)?) {
                (Some(id), Some(closes_at)) => Some(DigestWindow {
                    id: DigestId::from_uuid(id),
                    closes_at,
                }),
                _ => None,
            };
            Ok((
                col::uuid(row, 0)?,
                FiringDelivery {
                    destination: DestinationId::from_uuid(col::uuid(row, 1)?),
                    status,
                    digest,
                },
            ))
        })? {
            rows.entry(alert).or_default().push(delivery);
        }
    }
    for alert in &mut matches {
        alert.firing.deliveries = rows.remove(&alert.id.as_uuid()).unwrap_or_default();
    }
    Ok(matches)
}

fn alerts_for_facts(tx: &Transaction<'_>, keys: &[FactKey]) -> rusqlite::Result<Vec<AlertMatch>> {
    // A key twice would otherwise find its alerts twice when the copies land in two chunks.
    let mut keys: Vec<&FactKey> = keys.iter().collect();
    keys.sort_unstable();
    keys.dedup();
    let mut matches = Vec::new();
    for chunk in keys.chunks(CHUNK) {
        let mut query = Query::new(&format!("SELECT {MATCH_COLUMNS} {MATCH_FROM} WHERE 1"));
        query.any_of(
            "a.fact_key",
            chunk.iter().map(|key| key.as_str().to_owned()),
        );
        query.sql(" ORDER BY a.fact_key, a.tenant_id, a.rule_id");
        matches.extend(query.rows(tx, alert_match)?);
    }
    with_firings(tx, matches)
}

const SUMMARY_COLUMNS: &str = "a.tenant_id, a.id, a.rule_id, a.rule_version, a.fact_key, \
    a.severity, a.state, a.finality, a.origin, a.flood_destination_id, a.flood_latched, \
    a.created_at, a.acknowledged_at, a.last_n, l.kind, l.at, a.last_seq";

const SUMMARY_FROM: &str =
    "FROM alerts a JOIN alert_transitions l ON l.alert_id = a.id AND l.n = a.last_n";

fn summary(row: &Row<'_>) -> rusqlite::Result<AlertSummary> {
    Ok(AlertSummary {
        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
        id: AlertId::from_uuid(col::uuid(row, 1)?),
        rule: RuleId::from_uuid(col::uuid(row, 2)?),
        rule_version: col::rule_version(row, 3)?,
        fact_key: col::parsed(row, 4)?,
        severity: col::parsed(row, 5)?,
        state: col::name_of(row, 6, &STATES, state_name)?,
        finality: col::name_of(row, 7, &FINALITIES, |finality| finality.as_str())?,
        origin: origin(row, 8)?,
        created_at: col::millis(row, 11)?,
        acknowledged_at: col::opt_millis(row, 12)?,
        last_n: col::nonzero(row, 13)?,
        last_kind: col::name_of(row, 14, &TransitionKind::ALL, col::transition_kind_name)?,
        last_at: col::millis(row, 15)?,
        last_seq: col::seq(row, 16)?,
    })
}

const TRANSITION_ROW: &str = "SELECT t.tenant_id, t.seq, a.fact_key, ";
const TRANSITION_FROM: &str = " FROM alert_transitions t JOIN alerts a ON a.id = t.alert_id";

fn transition_row(row: &Row<'_>) -> rusqlite::Result<TransitionRow> {
    Ok(TransitionRow {
        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
        seq: col::seq(row, 1)?,
        fact_key: col::parsed(row, 2)?,
        transition: col::transition(row, 3)?,
    })
}

fn transitions_after(
    tx: &Transaction<'_>,
    tenant: TenantId,
    after: Seq,
    filter: &AlertFilter,
    limit: NonZeroU32,
) -> rusqlite::Result<Vec<TransitionRow>> {
    let mut query = Query::new(&format!(
        "{TRANSITION_ROW}{TRANSITION_COLUMNS}{TRANSITION_FROM} WHERE t.tenant_id = "
    ));
    query
        .bind(tenant_key(tenant).to_vec())
        .sql(" AND t.seq > ")
        .bind(after.get());
    filter_alerts(&mut query, filter, "t.severity");
    query
        .sql(" ORDER BY t.seq LIMIT ")
        .bind(i64::from(limit.get()));
    query.rows(tx, transition_row)
}

fn recent_alerts(
    tx: &Transaction<'_>,
    tenant: TenantId,
    before: Option<Seq>,
    filter: &AlertFilter,
    limit: NonZeroU32,
) -> rusqlite::Result<Vec<AlertSummary>> {
    let mut query = Query::new(&format!(
        "SELECT {SUMMARY_COLUMNS} {SUMMARY_FROM} WHERE a.tenant_id = "
    ));
    query.bind(tenant_key(tenant).to_vec());
    if let Some(before) = before {
        query.sql(" AND a.last_seq < ").bind(before.get());
    }
    filter_alerts(&mut query, filter, "a.severity");
    query
        .sql(" ORDER BY a.last_seq DESC LIMIT ")
        .bind(i64::from(limit.get()));
    query.rows(tx, summary)
}

/// The tenant's alert `id` with its transitions and delivery rows.
fn detail(
    tx: &Transaction<'_>,
    tenant: TenantId,
    id: AlertId,
) -> rusqlite::Result<Option<AlertDetail>> {
    let tenant = tenant_key(tenant);
    let id = *id.as_uuid().as_bytes();
    let Some(summary) = tx
        .prepare_cached(&format!(
            "SELECT {SUMMARY_COLUMNS} {SUMMARY_FROM} WHERE a.tenant_id = ?1 AND a.id = ?2"
        ))?
        .query_row(params![tenant, id], summary)
        .optional()?
    else {
        return Ok(None);
    };
    let transitions = tx
        .prepare_cached(&format!(
            "{TRANSITION_ROW}{TRANSITION_COLUMNS}{TRANSITION_FROM}
             WHERE t.tenant_id = ?1 AND t.alert_id = ?2 ORDER BY t.n"
        ))?
        .query_map(params![tenant, id], transition_row)?
        .collect::<rusqlite::Result<_>>()?;
    let deliveries = tx
        .prepare_cached(&format!(
            "SELECT d.id, d.transition_id, d.destination_id, {STATUS_COLUMNS},
                     d.attempts, d.external_id, d.created_at, d.last_attempt_at, d.next_attempt_at
                 FROM deliveries d WHERE d.tenant_id = ?1 AND d.alert_id = ?2
                 ORDER BY d.transition_n, d.destination_id"
        ))?
        .query_map(params![tenant, id], |row| {
            Ok(DeliveryRecord {
                id: DeliveryId::from_uuid(col::uuid(row, 0)?),
                transition: TransitionId::from_uuid(col::uuid(row, 1)?),
                destination: DestinationId::from_uuid(col::uuid(row, 2)?),
                status: outbox::status(row, 3)?,
                attempts: col::int(row, 7)?,
                external_id: col::opt_parsed(row, 8)?,
                created_at: col::millis(row, 9)?,
                last_attempt_at: col::opt_millis(row, 10)?,
                next_attempt_at: col::opt_millis(row, 11)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(AlertDetail {
        summary,
        transitions,
        deliveries,
    }))
}

impl AlertStore for SqliteStore {
    async fn alerts_for_facts(&self, keys: &[FactKey]) -> StoreResult<Vec<AlertMatch>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let keys = keys.to_vec();
        self.engine_reader()
            .with(move |tx| alerts_for_facts(tx, &keys))
            .await
    }

    async fn flood_trips_since(&self, since: UtcMillis) -> StoreResult<Vec<FloodTrip>> {
        self.engine_reader()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(
                    "SELECT tenant_id, flood_destination_id, id, created_at, flood_latched,
                         acknowledged_at
                     FROM alerts WHERE origin = 'flood_trip' AND created_at >= ?1
                     ORDER BY created_at, id",
                )?;
                rows.query_map([since.as_millis()], |row| {
                    Ok(FloodTrip {
                        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
                        destination: DestinationId::from_uuid(col::uuid(row, 1)?),
                        alert: AlertId::from_uuid(col::uuid(row, 2)?),
                        at: col::millis(row, 3)?,
                        until_acknowledged: row.get(4)?,
                        acknowledged_at: col::opt_millis(row, 5)?,
                    })
                })?
                .collect()
            })
            .await
    }

    async fn recent_flood_assignments(&self, now: UtcMillis) -> StoreResult<Vec<FloodAssignment>> {
        let (after, limit) = (now.saturating_sub(FLOOD_WINDOW), FLOOD_LIMIT);
        self.engine_reader()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(
                    "SELECT tenant_id, destination_id, at FROM (
                         SELECT tenant_id, destination_id, at, delivery_id, row_number() OVER (
                             PARTITION BY destination_id ORDER BY at DESC, delivery_id DESC
                         ) AS newest
                         FROM flood_assignments WHERE at > ?1 AND at <= ?2)
                     WHERE newest <= ?3
                     ORDER BY at, delivery_id",
                )?;
                rows.query_map(
                    params![
                        after.as_millis(),
                        now.as_millis(),
                        i64::try_from(limit).unwrap_or(i64::MAX)
                    ],
                    |row| {
                        Ok(FloodAssignment {
                            tenant: TenantId::from_uuid(col::uuid(row, 0)?),
                            destination: DestinationId::from_uuid(col::uuid(row, 1)?),
                            at: col::millis(row, 2)?,
                        })
                    },
                )?
                .collect()
            })
            .await
    }

    async fn open_signal_alerts(&self) -> StoreResult<Vec<AlertMatch>> {
        self.engine_reader()
            .with(|tx| {
                let matches = tx
                    .prepare_cached(&format!(
                        "SELECT {MATCH_COLUMNS} {MATCH_FROM}
                         WHERE a.state = 'open' AND substr(a.fact_key, 1, 4) = 'sig:'
                         ORDER BY a.tenant_id, a.fact_key, a.rule_id"
                    ))?
                    .query_map([], alert_match)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                with_firings(tx, matches)
            })
            .await
    }

    async fn transitions_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<TransitionRow>> {
        let filter = filter.clone();
        self.reads()
            .with(move |tx| transitions_after(tx, tenant, after, &filter, limit))
            .await
    }

    async fn recent_alerts(
        &self,
        tenant: TenantId,
        before: Option<Seq>,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<AlertSummary>> {
        let filter = filter.clone();
        self.reads()
            .with(move |tx| recent_alerts(tx, tenant, before, &filter, limit))
            .await
    }

    async fn alert(&self, tenant: TenantId, id: AlertId) -> StoreResult<Option<AlertDetail>> {
        self.reads().with(move |tx| detail(tx, tenant, id)).await
    }

    async fn alert_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> StoreResult<Option<AlertDetail>> {
        let fact = fact.as_str().to_owned();
        self.reads()
            .with(move |tx| {
                let id: Option<[u8; 16]> = tx
                    .prepare_cached(
                        "SELECT id FROM alerts
                         WHERE tenant_id = ?1 AND rule_id = ?2 AND fact_key = ?3",
                    )?
                    .query_row(
                        params![tenant_key(tenant), rule.as_uuid().as_bytes(), fact],
                        |row| row.get(0),
                    )
                    .optional()?;
                match id {
                    Some(id) => detail(tx, tenant, AlertId::from_uuid(Uuid::from_bytes(id))),
                    None => Ok(None),
                }
            })
            .await
    }

    async fn newest_alert_on_fact(
        &self,
        tenant: TenantId,
        fact: &FactKey,
    ) -> StoreResult<Option<AlertId>> {
        let fact = fact.as_str().to_owned();
        self.reads()
            .with(move |tx| {
                let id: Option<[u8; 16]> = tx
                    .prepare_cached(
                        "SELECT id FROM alerts WHERE tenant_id = ?1 AND fact_key = ?2
                         ORDER BY last_seq DESC, id DESC LIMIT 1",
                    )?
                    .query_row(params![tenant_key(tenant), fact], |row| row.get(0))
                    .optional()?;
                Ok(id.map(|id| AlertId::from_uuid(Uuid::from_bytes(id))))
            })
            .await
    }

    async fn acknowledge(&self, tenant: TenantId, id: AlertId, now: UtcMillis) -> StoreResult<()> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let updated = tx
                    .prepare_cached(
                        "UPDATE alerts SET acknowledged_at = coalesce(acknowledged_at, ?1)
                         WHERE id = ?2 AND tenant_id = ?3",
                    )
                    .and_then(|mut statement| {
                        statement.execute(params![
                            now.as_millis(),
                            id.as_uuid().as_bytes(),
                            tenant_key(tenant)
                        ])
                    })
                    .map_err(store_error)?;
                if updated == 0 {
                    return Err(StoreError::NotFound);
                }
                Ok(())
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use polyzing_core::destination::DestinationKind;
    use polyzing_core::entitlements::Limits;
    use polyzing_core::event::alert::alert_id;
    use polyzing_core::render::format::RenderSpec;
    use polyzing_core::rules::catalog::TriggerKind;
    use polyzing_core::rules::policy::{DigestCause, RouteDecision};
    use polyzing_store::alerts::{AlertOrigin, AlertStore, FloodAssignment};
    use polyzing_store::auth::AuditActor;
    use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
    use polyzing_store::contract::alerts::{
        PUSH, T0, deliveries, digested, fact, new_alert, new_transition, nth, transition,
    };
    use polyzing_store::outbox::DeliveryStatus;
    use polyzing_store::rules::{AllowedMentions, DestinationStore, NewDestination, SealedConfig};
    use polyzing_store::tenancy::{TenantSlug, TenantStore};
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;
    use serde_json::json;

    use super::*;

    struct Fixture {
        store: SqliteStore,
        tenant: TenantId,
        rule: RuleId,
        _dir: TempDir,
    }

    impl Fixture {
        async fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let clock = Arc::new(ManualClock::new(T0));
            let store = SqliteStore::open(&dir.path().join("polyzing.db"), clock)
                .await
                .unwrap();
            let tenant = store.ensure_default_tenant(T0).await.unwrap();
            Self {
                store,
                tenant,
                rule: RuleId::new(T0),
                _dir: dir,
            }
        }

        async fn destination(&self, kind: DestinationKind, name: &str) -> DestinationId {
            self.destination_of(self.tenant, kind, name).await
        }

        async fn destination_of(
            &self,
            tenant: TenantId,
            kind: DestinationKind,
            name: &str,
        ) -> DestinationId {
            let destination = NewDestination {
                id: DestinationId::new(T0),
                kind,
                class: kind.default_class(),
                name: name.parse().unwrap(),
                auto_route: false,
                config: SealedConfig {
                    sealed: b"sealed".to_vec(),
                    target: format!("https://hooks.test/{name}"),
                },
                mentions: AllowedMentions::default(),
                digest_every: None,
                digest_max_items: None,
                default_format: None,
                quiet_schedule: None,
            };
            let (id, _) = self
                .store
                .create_destination(
                    tenant,
                    &destination,
                    &Limits::default(),
                    AuditActor::System,
                    T0,
                )
                .await
                .unwrap();
            id
        }

        async fn commit(&self, items: Vec<BatchItem>) {
            let batch = Batch {
                items,
                lane: BatchLane::Facts,
            };
            self.store.commit_batch(batch).await.unwrap();
        }

        /// A new alert fired at `at` whose rows go to `to`, each routed as Human.
        fn alert(&self, at: UtcMillis, to: &[(DestinationId, RouteDecision)]) -> BatchItem {
            let humans: Vec<DestinationId> = to.iter().map(|(id, _)| *id).collect();
            self.alert_with(at, to, |rows| routed(rows, &humans))
        }

        /// A new alert fired at `at` whose rows go to `to`, with render specs from `specs`.
        fn alert_with(
            &self,
            at: UtcMillis,
            to: &[(DestinationId, RouteDecision)],
            specs: impl FnOnce(Vec<NewDelivery>) -> Vec<NewDelivery>,
        ) -> BatchItem {
            let key = fact(at);
            let fired = transition(
                self.tenant,
                self.rule,
                &key,
                nth(1),
                TransitionKind::Fired,
                at,
                Severity::Info,
            );
            let rows = specs(deliveries(&fired, to, at));
            BatchItem::Alert(new_alert(self.tenant, &key, fired, AlertOrigin::Rule, rows))
        }

        fn assigned(&self, destination: DestinationId, at: UtcMillis) -> FloodAssignment {
            FloodAssignment {
                tenant: self.tenant,
                destination,
                at,
            }
        }
    }

    /// `rows` with the render spec the engine resolves for the class it routed each with:
    /// Human for a destination in `humans`, Machine for any other.
    fn routed(rows: Vec<NewDelivery>, humans: &[DestinationId]) -> Vec<NewDelivery> {
        rows.into_iter()
            .map(|row| {
                let class = if humans.contains(&row.destination) {
                    DestinationClass::Human
                } else {
                    DestinationClass::Machine
                };
                let spec = RenderSpec::resolve(TriggerKind::Connector, class, None, None);
                NewDelivery {
                    render_spec: serde_json::to_value(spec).unwrap(),
                    ..row
                }
            })
            .collect()
    }

    fn after(offset: Duration) -> UtcMillis {
        T0.saturating_add(offset)
    }

    #[tokio::test]
    async fn the_newest_alert_on_a_fact_is_found_in_its_tenant_only() {
        let f = Fixture::new().await;
        let key = fact(T0);
        let other = f
            .store
            .create_tenant(&TenantSlug::new("other").unwrap(), T0)
            .await
            .unwrap();
        assert_eq!(
            f.store.newest_alert_on_fact(f.tenant, &key).await.unwrap(),
            None
        );
        let fire = |tenant: TenantId, rule: RuleId, at: UtcMillis| {
            let fired = transition(
                tenant,
                rule,
                &key,
                nth(1),
                TransitionKind::Fired,
                at,
                Severity::Info,
            );
            BatchItem::Alert(new_alert(
                tenant,
                &key,
                fired,
                AlertOrigin::Rule,
                Vec::new(),
            ))
        };
        let first = f.rule;
        let second = RuleId::new(after(Duration::from_secs(1)));
        f.commit(vec![fire(f.tenant, first, T0)]).await;
        f.commit(vec![fire(f.tenant, second, after(Duration::from_secs(1)))])
            .await;
        f.commit(vec![fire(other, first, after(Duration::from_secs(2)))])
            .await;
        assert_eq!(
            f.store.newest_alert_on_fact(f.tenant, &key).await.unwrap(),
            Some(alert_id(f.tenant, second, &key))
        );
        assert_eq!(
            f.store.newest_alert_on_fact(other, &key).await.unwrap(),
            Some(alert_id(other, first, &key))
        );
        let elsewhere = fact(after(Duration::from_secs(9)));
        assert_eq!(
            f.store
                .newest_alert_on_fact(f.tenant, &elsewhere)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn a_correction_moved_into_its_firings_window_still_counts_as_assigned() {
        let f = Fixture::new().await;
        let human = f
            .destination(DestinationKind::DiscordWebhook, "discord")
            .await;
        let machine = f.destination(DestinationKind::Webhook, "webhook").await;
        let window = DigestWindow::closing(human, after(Duration::from_secs(600)));
        let key = fact(T0);
        let fired = transition(
            f.tenant,
            f.rule,
            &key,
            nth(1),
            TransitionKind::Fired,
            T0,
            Severity::Info,
        );
        let to = [
            (human, digested(window, DigestCause::Route)),
            (machine, PUSH),
        ];
        let rows = routed(deliveries(&fired, &to, T0), &[human]);
        f.commit(vec![BatchItem::Alert(new_alert(
            f.tenant,
            &key,
            fired,
            AlertOrigin::Rule,
            rows,
        ))])
        .await;
        assert_eq!(f.store.recent_flood_assignments(T0).await.unwrap(), []);

        // Route policy sent the update now; the outbox holds it back in the firing's window.
        let later = after(Duration::from_secs(10));
        let update = transition(
            f.tenant,
            f.rule,
            &key,
            nth(2),
            TransitionKind::Updated,
            later,
            Severity::Info,
        );
        let rows = routed(
            deliveries(&update, &[(human, PUSH), (machine, PUSH)], later),
            &[human],
        );
        let human_row = rows.first().unwrap().id;
        f.commit(vec![BatchItem::Transition(new_transition(
            f.tenant, update, rows,
        ))])
        .await;
        let detail = f
            .store
            .alert(f.tenant, alert_id(f.tenant, f.rule, &key))
            .await
            .unwrap()
            .unwrap();
        let status = detail
            .deliveries
            .iter()
            .find(|row| row.id == human_row)
            .map(|row| row.status);
        assert!(
            matches!(
                status,
                Some(DeliveryStatus::Digested {
                    cause: DigestCause::Correction,
                    ..
                })
            ),
            "{status:?}"
        );
        assert_eq!(
            f.store.recent_flood_assignments(later).await.unwrap(),
            [f.assigned(human, later)]
        );
    }

    #[tokio::test]
    async fn assignments_are_read_for_one_minute_and_at_most_the_latest_twenty_per_destination() {
        let f = Fixture::new().await;
        let human = f
            .destination(DestinationKind::DiscordWebhook, "discord")
            .await;
        let other = f
            .destination(DestinationKind::DiscordWebhook, "other")
            .await;
        let second = after(Duration::from_secs(1));
        let mut items: Vec<BatchItem> = (0..FLOOD_LIMIT + 5)
            .map(|_| f.alert(T0, &[(human, PUSH)]))
            .collect();
        items.extend((0..3).map(|_| f.alert(second, &[(other, PUSH)])));
        f.commit(items).await;

        let mut expected = vec![f.assigned(human, T0); FLOOD_LIMIT];
        expected.extend([f.assigned(other, second); 3]);
        let last = after(FLOOD_WINDOW).saturating_sub(Duration::from_millis(1));
        assert_eq!(
            f.store.recent_flood_assignments(last).await.unwrap(),
            expected
        );
        assert_eq!(
            f.store
                .recent_flood_assignments(after(FLOOD_WINDOW))
                .await
                .unwrap(),
            [f.assigned(other, second); 3],
            "each entry leaves the window a minute after its own batch"
        );
        assert_eq!(
            f.store
                .recent_flood_assignments(T0.saturating_sub(Duration::from_millis(1)))
                .await
                .unwrap(),
            [],
            "nothing after now"
        );

        // A commit two minutes on deletes what no window can hold any more.
        let much_later = after(FLOOD_WINDOW * 2);
        f.commit(vec![f.alert(much_later, &[(human, PUSH)])]).await;
        assert_eq!(f.store.recent_flood_assignments(second).await.unwrap(), []);
        assert_eq!(
            f.store.recent_flood_assignments(much_later).await.unwrap(),
            [f.assigned(human, much_later)]
        );
    }

    #[tokio::test]
    async fn only_a_destination_of_the_rows_own_tenant_is_recorded() {
        let f = Fixture::new().await;
        let other = f
            .store
            .create_tenant(&TenantSlug::new("other").unwrap(), T0)
            .await
            .unwrap();
        let own = f.destination(DestinationKind::DiscordWebhook, "own").await;
        let deleted = f
            .destination(DestinationKind::DiscordWebhook, "deleted")
            .await;
        let foreign = f
            .destination_of(other, DestinationKind::DiscordWebhook, "foreign")
            .await;
        let never = DestinationId::new(T0);
        // A destination deleted after the engine routed to it is still the tenant's.
        f.store
            .delete_destination(f.tenant, deleted, AuditActor::System, T0)
            .await
            .unwrap();
        let items = [own, deleted, foreign, never]
            .into_iter()
            .map(|destination| f.alert(T0, &[(destination, PUSH)]))
            .collect();
        f.commit(items).await;
        let mut recorded = f.store.recent_flood_assignments(T0).await.unwrap();
        recorded.sort_unstable_by_key(|assigned| assigned.destination);
        let mut expected = vec![f.assigned(own, T0), f.assigned(deleted, T0)];
        expected.sort_unstable_by_key(|assigned| assigned.destination);
        assert_eq!(recorded, expected);
    }

    #[tokio::test]
    async fn a_render_spec_without_a_class_records_nothing() {
        let f = Fixture::new().await;
        let human = f
            .destination(DestinationKind::DiscordWebhook, "discord")
            .await;
        let unclassed = |rows: Vec<NewDelivery>| {
            rows.into_iter()
                .map(|row| NewDelivery {
                    render_spec: json!({"style": "compact", "fields": []}),
                    ..row
                })
                .collect()
        };
        f.commit(vec![f.alert_with(T0, &[(human, PUSH)], unclassed)])
            .await;
        assert_eq!(f.store.recent_flood_assignments(T0).await.unwrap(), []);
    }
}
