//! Alerts and transitions on SQLite: the `alerts` and `alert_transitions` tables of migration
//! 0002 and `AlertStore` on `SqliteStore`.

use std::collections::HashMap;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::alert::{AlertTransition, TransitionKind};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    AlertId, DeliveryId, DestinationId, DigestId, RuleId, Seq, TenantId, TransitionId,
};
use polyzing_core::rules::policy::DigestWindow;
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{
    AlertDetail, AlertFilter, AlertFinalityChange, AlertMatch, AlertOrigin, AlertState, AlertStore,
    AlertSummary, Firing, FiringDelivery, FloodTrip, NewAlert, NewTransition, TransitionRow,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::DeliveryRecord;
use rusqlite::{OptionalExtension, Row, Transaction, params};
use uuid::Uuid;

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, FINALITIES, Query, TRANSITION_COLUMNS};
use crate::outbox;
use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::writer::{SeqAlloc, WriteLane};

/// Inserts a new alert of a batch (`BatchItem::Alert`): the alert row, its `fired` transition
/// with the next `seq`, and its delivery rows through `outbox::insert_deliveries`.
/// `TxError::Conflict` when the alert, transition or a delivery row exists.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure or a firing
/// that is not transition 1 of kind `fired`.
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
    insert_transition_row(tx, alert.tenant, fired, seq)?;
    outbox::insert_deliveries(tx, &alert.deliveries)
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
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure or a
/// transition of kind `fired`.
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
    insert_transition_row(tx, transition.tenant, t, seq)?;
    outbox::insert_deliveries(tx, &transition.deliveries)
}

fn insert_transition_row(
    tx: &Transaction<'_>,
    tenant: TenantId,
    t: &AlertTransition,
    seq: Seq,
) -> Result<(), TxError> {
    let inserted = tx
        .prepare_cached(
            "INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at,
                 rule_version, severity, facts_json, corrects)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) ON CONFLICT DO NOTHING",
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
    a.flood_destination_id, a.flood_latched, a.last_n, f.rule_version, f.severity, f.at";

const MATCH_FROM: &str = "FROM alerts a JOIN alert_transitions f ON f.alert_id = a.id AND f.n = 1";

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
        let mut query = Query::new(
            "SELECT d.alert_id, d.destination_id, d.status, d.reason, d.digest_id, g.closes_at
             FROM deliveries d LEFT JOIN digests g ON g.id = d.digest_id
             WHERE d.transition_n = 1",
        );
        query.any_of(
            "d.alert_id",
            chunk
                .iter()
                .map(|alert| alert.id.as_uuid().as_bytes().to_vec()),
        );
        query.sql(" ORDER BY d.alert_id, d.destination_id");
        for (alert, delivery) in query.rows(tx, |row| {
            let status = outbox::status(row, 2)?;
            let digest = match (col::opt_uuid(row, 4)?, col::opt_millis(row, 5)?) {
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
        .prepare_cached(
            "SELECT d.id, d.transition_id, d.destination_id, d.status, d.reason, d.digest_id,
                 d.attempts, d.external_id, d.created_at, d.last_attempt_at, d.next_attempt_at
             FROM deliveries d WHERE d.tenant_id = ?1 AND d.alert_id = ?2
             ORDER BY d.transition_n, d.destination_id",
        )?
        .query_map(params![tenant, id], |row| {
            Ok(DeliveryRecord {
                id: DeliveryId::from_uuid(col::uuid(row, 0)?),
                transition: TransitionId::from_uuid(col::uuid(row, 1)?),
                destination: DestinationId::from_uuid(col::uuid(row, 2)?),
                status: outbox::status(row, 3)?,
                attempts: col::int(row, 6)?,
                external_id: col::opt_parsed(row, 7)?,
                created_at: col::millis(row, 8)?,
                last_attempt_at: col::opt_millis(row, 9)?,
                next_attempt_at: col::opt_millis(row, 10)?,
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
