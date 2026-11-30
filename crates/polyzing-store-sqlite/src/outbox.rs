//! The delivery outbox on SQLite: the claim of A §7.2, fenced row updates and digest windows
//! (the `deliveries` and `digests` tables of migration 0002, and `DeliveryQueue` on
//! `SqliteStore`).
//!
//! Every fenced update matches the row's tenant, `status = 'leased'` and claim token, so a
//! holder whose lease was reclaimed changes nothing. Claims skip a suspended tenant's rows
//! (A §11).

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::AlertTransition;
use polyzing_core::ids::{DeliveryId, DestinationId, DigestId, MuteId, TenantId, fact_id};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue, DeliveryStatus,
    DigestClose, DigestMember, DueDigest, ExternalId, LeaseOutcome, NewDelivery, SkipReason,
};
use polyzing_store::usage::UtcDay;
use rusqlite::{OptionalExtension, Row, Transaction, named_params, params};

use crate::batch::TxError;
use crate::batch::col::{
    self, DESTINATION_KINDS, DIGEST_CAUSES, NOTIFIES, Query, TRANSITION_COLUMNS,
};
use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::usage::add_flow;
use crate::writer::WriteLane;

/// How many windows a late member may be handed on through before the store gives up: each
/// hand-on needs a window closed after the member's batch read it, so a real chain is short.
const MAX_HAND_ON: usize = 16;

/// Inserts the delivery rows of one transition, opening the digest windows that digested rows
/// join. `TxError::Conflict` when a row with the same `(transition_id, destination_id)` exists.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure, a row whose
/// transition is not committed, or a digested decision without its window.
pub fn insert_deliveries(tx: &Transaction<'_>, deliveries: &[NewDelivery]) -> Result<(), TxError> {
    deliveries
        .iter()
        .try_for_each(|delivery| insert_delivery(tx, delivery))
}

/// What a delivery row takes from its committed transition.
struct Parent {
    tenant: TenantId,
    alert: [u8; 16],
    n: i64,
    seq: i64,
    severity: Severity,
    at: i64,
}

fn insert_delivery(tx: &Transaction<'_>, delivery: &NewDelivery) -> Result<(), TxError> {
    let parent = tx
        .prepare_cached(
            "SELECT tenant_id, alert_id, n, seq, severity, at FROM alert_transitions WHERE id = ?1",
        )?
        .query_row([delivery.transition.as_uuid().as_bytes()], |row| {
            Ok(Parent {
                tenant: TenantId::from_uuid(col::uuid(row, 0)?),
                alert: row.get(1)?,
                n: row.get(2)?,
                seq: row.get(3)?,
                severity: col::parsed(row, 4)?,
                at: row.get(5)?,
            })
        })
        .optional()?
        .ok_or_else(|| col::invalid("a delivery row needs its transition committed first"))?;
    let columns = Outcome::of(&delivery.decision)?;
    let digest = match (delivery.decision.outcome, columns.window) {
        (RouteOutcome::Digested { cause, .. }, Some(window)) => {
            // A correction never overtakes its firing: while the firing's window is still open,
            // even past its close time, the correction joins it there (A §7.7).
            let firing = if cause == DigestCause::Correction {
                open_firing_window(tx, &parent.alert, delivery.destination)?
            } else {
                None
            };
            Some(join_window(
                tx,
                parent.tenant,
                delivery.destination,
                firing.unwrap_or(window),
            )?)
        }
        _ => None,
    };
    let inserted = tx
        .prepare_cached(
            "INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
                 destination_generation, transition_id, alert_id, transition_n, digest_id, seq,
                 priority, status, reason, notify, render_spec, created_at, next_attempt_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT DO NOTHING",
        )?
        .execute(params![
            tenant_key(parent.tenant),
            delivery.id.as_uuid().as_bytes(),
            delivery.destination.as_uuid().as_bytes(),
            col::destination_kind_name(delivery.destination_kind),
            col::signed(delivery.destination_generation)?,
            delivery.transition.as_uuid().as_bytes(),
            parent.alert,
            parent.n,
            digest.map(|digest| *digest.as_uuid().as_bytes()),
            parent.seq,
            col::priority(parent.severity),
            columns.status,
            columns.reason,
            columns.notify,
            col::json_text(&delivery.render_spec)?,
            parent.at,
            (columns.status == "pending").then_some(delivery.due_at.as_millis()),
        ])?;
    if inserted == 0 {
        return Err(TxError::Conflict);
    }
    Ok(())
}

/// The stored columns of a route decision.
struct Outcome {
    status: &'static str,
    reason: Option<String>,
    notify: Option<&'static str>,
    window: Option<DigestWindow>,
}

impl Outcome {
    fn of(decision: &RouteDecision) -> Result<Self, TxError> {
        let plain = |status, reason| Self {
            status,
            reason,
            notify: None,
            window: None,
        };
        Ok(match decision.outcome {
            RouteOutcome::Filtered => plain("filtered", None),
            RouteOutcome::Skipped => plain(
                "skipped",
                Some(SkipReason::DestinationOff.as_str().to_owned()),
            ),
            RouteOutcome::Held(limit) => plain("held", Some(col::limit_name(limit))),
            RouteOutcome::Muted(mute) => plain("muted", Some(mute.to_string())),
            RouteOutcome::QuietSkipped => plain("quiet_skipped", None),
            RouteOutcome::Digested { digest, cause } => {
                let window = decision
                    .digest
                    .filter(|window| window.id == digest)
                    .ok_or_else(|| col::invalid("a digested delivery needs its digest window"))?;
                Self {
                    status: "digested",
                    reason: Some(col::digest_cause_name(cause).to_owned()),
                    notify: None,
                    window: Some(window),
                }
            }
            RouteOutcome::Pending(notify) => Self {
                status: "pending",
                reason: None,
                notify: Some(col::notify_name(notify)),
                window: None,
            },
        })
    }
}

/// The status in columns `at` (status), `at + 1` (reason) and `at + 2` (digest id).
pub(crate) fn status(row: &Row<'_>, at: usize) -> rusqlite::Result<DeliveryStatus> {
    let name: String = row.get(at)?;
    let reason: Option<String> = row.get(at + 1)?;
    let reason_or = |missing: &str| {
        reason
            .clone()
            .ok_or_else(|| col::undecodable(at + 1, col::UnknownName(missing.to_owned())))
    };
    let parse_reason = |missing: &str| -> rusqlite::Result<String> { reason_or(missing) };
    Ok(match name.as_str() {
        "filtered" => DeliveryStatus::Filtered,
        "skipped" => DeliveryStatus::Skipped(
            parse_reason("skip reason")?
                .parse()
                .map_err(|error| col::undecodable(at + 1, error))?,
        ),
        "held" => DeliveryStatus::Held(
            col::limit_from(&parse_reason("limit")?)
                .map_err(|error| col::undecodable(at + 1, error))?,
        ),
        "muted" => DeliveryStatus::Muted(
            parse_reason("mute")?
                .parse::<MuteId>()
                .map_err(|error| col::undecodable(at + 1, error))?,
        ),
        "quiet_skipped" => DeliveryStatus::QuietSkipped,
        "digested" => DeliveryStatus::Digested {
            digest: DigestId::from_uuid(col::uuid(row, at + 2)?),
            cause: col::name_of(row, at + 1, &DIGEST_CAUSES, col::digest_cause_name)?,
        },
        "pending" => DeliveryStatus::Pending,
        "leased" => DeliveryStatus::Leased,
        "retrying" => DeliveryStatus::Retrying(col::opt_parsed(row, at + 1)?),
        "sent" => DeliveryStatus::Sent,
        "failed" => DeliveryStatus::Failed(col::parsed(row, at + 1)?),
        "expired" => DeliveryStatus::Expired,
        _ => return Err(col::undecodable(at, col::UnknownName(name))),
    })
}

/// The open window the firing (transition 1) of `alert` to `destination` belongs to, if any.
fn open_firing_window(
    tx: &Transaction<'_>,
    alert: &[u8; 16],
    destination: DestinationId,
) -> rusqlite::Result<Option<DigestWindow>> {
    tx.prepare_cached(
        "SELECT g.id, g.closes_at FROM deliveries d JOIN digests g ON g.id = d.digest_id
         WHERE d.alert_id = ?1 AND d.destination_id = ?2 AND d.transition_n = 1
           AND d.status = 'digested' AND g.closed_at IS NULL",
    )?
    .query_row(params![alert, destination.as_uuid().as_bytes()], |row| {
        Ok(DigestWindow {
            id: DigestId::from_uuid(col::uuid(row, 0)?),
            closes_at: col::millis(row, 1)?,
        })
    })
    .optional()
}

/// The window that takes the late members of `window` once it has closed: due at the same
/// time, so the closer sends it on its next pass, right after the digest it follows.
fn next_window(window: DigestWindow) -> DigestWindow {
    DigestWindow {
        id: fact_id(&format!("{}|next", window.id)),
        closes_at: window.closes_at,
    }
}

/// Opens `window` for the tenant's `destination` unless it exists, and returns the open window a
/// new member joins: `window` itself, or the window it handed on to once it closed.
fn join_window(
    tx: &Transaction<'_>,
    tenant: TenantId,
    destination: DestinationId,
    window: DigestWindow,
) -> Result<DigestId, TxError> {
    let mut window = window;
    for _ in 0..MAX_HAND_ON {
        tx.prepare_cached(
            "INSERT INTO digests (tenant_id, id, destination_id, closes_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (id) DO NOTHING",
        )?
        .execute(params![
            tenant_key(tenant),
            window.id.as_uuid().as_bytes(),
            destination.as_uuid().as_bytes(),
            window.closes_at.as_millis()
        ])?;
        let (owner, target, closed): ([u8; 16], [u8; 16], bool) = tx
            .prepare_cached(
                "SELECT tenant_id, destination_id, closed_at IS NOT NULL FROM digests WHERE id = ?1",
            )?
            .query_row([window.id.as_uuid().as_bytes()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if owner != tenant_key(tenant) || &target != destination.as_uuid().as_bytes() {
            return Err(TxError::Conflict);
        }
        if !closed {
            return Ok(window.id);
        }
        window = next_window(window);
    }
    Err(col::invalid(
        "a digest member was handed on through too many closed windows",
    ))
}

/// The columns `load` selects: the row, then [`TRANSITION_COLUMNS`] (null for a digest row).
fn claimed_columns() -> String {
    format!(
        "SELECT d.tenant_id, d.id, d.destination_id, d.destination_generation, d.render_spec,
             d.notify, d.attempts, d.created_at, d.lease_until, d.digest_id, d.transition_id,
             {TRANSITION_COLUMNS}
         FROM deliveries d LEFT JOIN alert_transitions t ON t.id = d.transition_id
             LEFT JOIN alerts a ON a.id = t.alert_id"
    )
}

/// A claimed row before its content is attached.
struct Head {
    tenant: TenantId,
    id: DeliveryId,
    destination: DestinationId,
    destination_generation: Option<u64>,
    render_spec: serde_json::Value,
    notify: Notify,
    attempts: u32,
    created_at: UtcMillis,
    lease_until: UtcMillis,
    transition: Option<AlertTransition>,
    digest: Option<DigestId>,
}

impl Head {
    fn with(self, content: DeliveryContent) -> ClaimedDelivery {
        ClaimedDelivery {
            tenant: self.tenant,
            id: self.id,
            destination: self.destination,
            destination_generation: self.destination_generation,
            render_spec: self.render_spec,
            notify: self.notify,
            attempts: self.attempts,
            created_at: self.created_at,
            lease_until: self.lease_until,
            content,
        }
    }
}

/// The claimed rows `ids`, by priority then `seq`, with their content.
fn load_claimed(tx: &Transaction<'_>, ids: &[[u8; 16]]) -> rusqlite::Result<Vec<ClaimedDelivery>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut query = Query::new(&claimed_columns());
    query
        .sql(" WHERE 1")
        .any_of("d.id", ids.iter().map(|id| id.to_vec()));
    query.sql(" ORDER BY d.priority, d.seq, d.id");
    let heads = query.rows(tx, |row| {
        let transition = match col::opt_uuid(row, 10)? {
            Some(_) => Some(col::transition(row, 11)?),
            None => None,
        };
        let digest = col::opt_uuid(row, 9)?.map(DigestId::from_uuid);
        Ok(Head {
            tenant: TenantId::from_uuid(col::uuid(row, 0)?),
            id: DeliveryId::from_uuid(col::uuid(row, 1)?),
            destination: DestinationId::from_uuid(col::uuid(row, 2)?),
            destination_generation: col::opt_int(row, 3)?,
            render_spec: col::json(row, 4)?,
            notify: col::name_of(row, 5, &NOTIFIES, col::notify_name)?,
            attempts: col::int(row, 6)?,
            created_at: col::millis(row, 7)?,
            lease_until: col::millis(row, 8)?,
            transition,
            digest,
        })
    })?;
    heads
        .into_iter()
        .map(|mut head| {
            let content = match (head.transition.take(), head.digest) {
                (Some(transition), _) => DeliveryContent::Transition(transition),
                (None, Some(digest)) => DeliveryContent::Digest {
                    digest,
                    members: members(tx, head.tenant, digest)?,
                },
                (None, None) => {
                    return Err(col::undecodable(
                        10,
                        col::UnknownName("no content".to_owned()),
                    ));
                }
            };
            Ok(head.with(content))
        })
        .collect()
}

/// The members of the tenant's window `digest`, in commit order.
fn members(
    tx: &Transaction<'_>,
    tenant: TenantId,
    digest: DigestId,
) -> rusqlite::Result<Vec<DigestMember>> {
    let mut rows = tx.prepare_cached(&format!(
        "SELECT d.id, d.seq, a.fact_key, {TRANSITION_COLUMNS}
         FROM deliveries d JOIN alert_transitions t ON t.id = d.transition_id
             JOIN alerts a ON a.id = t.alert_id
         WHERE d.tenant_id = ?1 AND d.digest_id = ?2 AND d.status = 'digested'
         ORDER BY d.seq, d.id"
    ))?;
    rows.query_map(
        params![tenant_key(tenant), digest.as_uuid().as_bytes()],
        |row| {
            Ok(DigestMember {
                delivery: DeliveryId::from_uuid(col::uuid(row, 0)?),
                seq: col::seq(row, 1)?,
                fact_key: col::parsed(row, 2)?,
                transition: col::transition(row, 3)?,
            })
        },
    )?
    .collect()
}

/// Rows due by `:now` or with an expired lease, without an unfinished earlier transition of the
/// same alert to the same destination, of an active tenant (A §7.2, §11).
const CLAIMABLE: &str = "d.tenant_id = :tenant AND d.destination_id = :destination
    AND ((d.status IN ('pending', 'retrying') AND d.next_attempt_at <= :now)
         OR (d.status = 'leased' AND d.lease_until <= :now))
    AND NOT EXISTS (SELECT 1 FROM deliveries p
                    WHERE p.alert_id = d.alert_id AND p.destination_id = d.destination_id
                      AND p.transition_n < d.transition_n
                      AND p.status IN ('pending', 'retrying', 'leased'))
    AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = :tenant AND t.status = 'active')";

fn claim(
    tx: &Transaction<'_>,
    tenant: TenantId,
    destination: DestinationId,
    token: &ClaimToken,
    now: UtcMillis,
    until: UtcMillis,
    max: NonZeroU32,
) -> rusqlite::Result<Vec<ClaimedDelivery>> {
    let ids: Vec<[u8; 16]> = tx
        .prepare_cached(&format!(
            "UPDATE deliveries SET status = 'leased', claim_token = :token, lease_until = :until,
                 next_attempt_at = NULL
             WHERE id IN (SELECT d.id FROM deliveries d WHERE {CLAIMABLE}
                          ORDER BY d.priority, d.seq, d.id LIMIT :max)
             RETURNING id"
        ))?
        .query_map(
            named_params! {
                ":tenant": tenant_key(tenant),
                ":destination": destination.as_uuid().as_bytes(),
                ":now": now.as_millis(),
                ":token": token.as_bytes(),
                ":until": until.as_millis(),
                ":max": max.get(),
            },
            |row| row.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    load_claimed(tx, &ids)
}

/// One fenced update: `set` applies to the tenant's row `delivery` only while `token` holds its
/// lease (and `extra` holds). Returns the row's destination kind when it applied.
fn fenced(
    tx: &Transaction<'_>,
    set: &str,
    extra: &str,
    tenant: TenantId,
    delivery: DeliveryId,
    token: &ClaimToken,
    values: &[(&str, &dyn rusqlite::ToSql)],
) -> rusqlite::Result<Option<DestinationKind>> {
    let sql = format!(
        "UPDATE deliveries SET {set}
         WHERE id = :id AND tenant_id = :tenant AND status = 'leased' AND claim_token = :token{extra}
         RETURNING destination_kind"
    );
    let id = delivery.as_uuid();
    let tenant = tenant_key(tenant);
    let mut params: Vec<(&str, &dyn rusqlite::ToSql)> = vec![
        (":id", id.as_bytes()),
        (":tenant", &tenant),
        (":token", token.as_bytes()),
    ];
    params.extend_from_slice(values);
    tx.prepare_cached(&sql)?
        .query_row(params.as_slice(), |row| {
            col::name_of(row, 0, &DESTINATION_KINDS, col::destination_kind_name)
        })
        .optional()
}

/// The fenced update's outcome, counting `metric` for the tenant on the day of `now` when it
/// applied.
fn counted(
    tx: &Transaction<'_>,
    applied: Option<DestinationKind>,
    tenant: TenantId,
    metric: Option<UsageMetric>,
    now: UtcMillis,
) -> rusqlite::Result<LeaseOutcome> {
    if applied.is_none() {
        return Ok(LeaseOutcome::Lost);
    }
    if let Some(metric) = metric {
        add_flow(tx, tenant, metric, UtcDay::of(now), 1)?;
    }
    Ok(LeaseOutcome::Applied)
}

/// The statement releasing a lease, shared by every final or retry update.
const RELEASE: &str = "claim_token = NULL, lease_until = NULL";

/// Closes the tenant's window `digest` as the closer decided (`DeliveryQueue::close_digest`).
fn close_digest(
    tx: &Transaction<'_>,
    tenant: TenantId,
    digest: DigestId,
    decision: &DigestClose,
    now: UtcMillis,
) -> StoreResult<Option<DeliveryId>> {
    let window: Option<(DestinationId, UtcMillis, bool)> = tx
        .prepare_cached(
            "SELECT destination_id, closes_at, closed_at IS NOT NULL FROM digests
             WHERE id = ?1 AND tenant_id = ?2",
        )
        .and_then(|mut statement| {
            statement
                .query_row(
                    params![digest.as_uuid().as_bytes(), tenant_key(tenant)],
                    |row| {
                        Ok((
                            DestinationId::from_uuid(col::uuid(row, 0)?),
                            col::millis(row, 1)?,
                            row.get(2)?,
                        ))
                    },
                )
                .optional()
        })
        .map_err(store_error)?;
    let (destination, closes_at, closed) = window.ok_or(StoreError::NotFound)?;
    if closed {
        return Ok(None);
    }
    let read: HashSet<DeliveryId> = decision.members.iter().copied().collect();
    let current = members(tx, tenant, digest).map_err(store_error)?;
    let late: Vec<DeliveryId> = current
        .iter()
        .map(|member| member.delivery)
        .filter(|delivery| !read.contains(delivery))
        .collect();
    for (delivery, outcome) in &decision.excluded {
        exclude(tx, tenant, digest, *delivery, *outcome, &read)?;
    }
    if !late.is_empty() {
        let window = DigestWindow {
            id: digest,
            closes_at,
        };
        let next = join_window(tx, tenant, destination, next_window(window)).map_err(tx_error)?;
        for delivery in &late {
            tx.prepare_cached(
                "UPDATE deliveries SET digest_id = ?1 WHERE id = ?2 AND tenant_id = ?3",
            )
            .and_then(|mut statement| {
                statement.execute(params![
                    next.as_uuid().as_bytes(),
                    delivery.as_uuid().as_bytes(),
                    tenant_key(tenant)
                ])
            })
            .map_err(store_error)?;
        }
    }
    let kept = members(tx, tenant, digest).map_err(store_error)?;
    let id = if kept.is_empty() {
        None
    } else {
        let id: DeliveryId = fact_id(&digest.to_string());
        let inserted = tx
            .prepare_cached(
                "INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
                     destination_generation, digest_id, seq, priority, status, notify, render_spec,
                     created_at, next_attempt_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, max(seq), min(priority), 'pending', ?7, ?8, ?9, ?9
                 FROM deliveries WHERE tenant_id = ?1 AND digest_id = ?6 AND status = 'digested'
                 ON CONFLICT DO NOTHING",
            )
            .and_then(|mut statement| {
                statement.execute(params![
                    tenant_key(tenant),
                    id.as_uuid().as_bytes(),
                    destination.as_uuid().as_bytes(),
                    col::destination_kind_name(decision.destination_kind),
                    col::signed(decision.destination_generation)?,
                    digest.as_uuid().as_bytes(),
                    col::notify_name(decision.notify),
                    col::json_text(&decision.render_spec)?,
                    now.as_millis(),
                ])
            })
            .map_err(store_error)?;
        if inserted == 0 {
            return Err(StoreError::Conflict);
        }
        Some(id)
    };
    tx.prepare_cached("UPDATE digests SET closed_at = ?1, delivery_id = ?2 WHERE id = ?3")
        .and_then(|mut statement| {
            statement.execute(params![
                now.as_millis(),
                id.map(|id| *id.as_uuid().as_bytes()),
                digest.as_uuid().as_bytes()
            ])
        })
        .map_err(store_error)?;
    Ok(id)
}

/// Takes the read member `delivery` out of window `digest` with a final `outcome`.
fn exclude(
    tx: &Transaction<'_>,
    tenant: TenantId,
    digest: DigestId,
    delivery: DeliveryId,
    outcome: RouteOutcome,
    read: &HashSet<DeliveryId>,
) -> StoreResult<()> {
    let final_outcome = !matches!(
        outcome,
        RouteOutcome::Digested { .. } | RouteOutcome::Pending(_)
    );
    if !final_outcome {
        return Err(StoreError::Backend(
            "an excluded digest member needs a final outcome".into(),
        ));
    }
    if !read.contains(&delivery) {
        return Ok(());
    }
    let decision = RouteDecision {
        outcome,
        digest: None,
    };
    let columns = Outcome::of(&decision).map_err(tx_error)?;
    tx.prepare_cached(
        "UPDATE deliveries SET status = ?1, reason = ?2, digest_id = NULL
         WHERE id = ?3 AND tenant_id = ?4 AND digest_id = ?5 AND status = 'digested'",
    )
    .and_then(|mut statement| {
        statement.execute(params![
            columns.status,
            columns.reason,
            delivery.as_uuid().as_bytes(),
            tenant_key(tenant),
            digest.as_uuid().as_bytes()
        ])
    })
    .map_err(store_error)?;
    Ok(())
}

fn tx_error(error: TxError) -> StoreError {
    match error {
        TxError::Conflict => StoreError::Conflict,
        TxError::Sqlite(error) => store_error(error),
    }
}

impl SqliteStore {
    /// Runs one fenced update on the control lane.
    async fn fence<F>(&self, update: F) -> StoreResult<LeaseOutcome>
    where
        F: FnOnce(&Transaction<'_>) -> rusqlite::Result<LeaseOutcome> + Send + 'static,
    {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                update(tx).map_err(store_error)
            })
            .await
    }
}

impl DeliveryQueue for SqliteStore {
    async fn claim(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        token: &ClaimToken,
        now: UtcMillis,
        lease: Duration,
        max: NonZeroU32,
    ) -> StoreResult<Vec<ClaimedDelivery>> {
        let token = token.clone();
        let until = now.saturating_add(lease);
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                claim(tx, tenant, destination, &token, now, until, max).map_err(store_error)
            })
            .await
    }

    async fn mark_sent(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        self.fence(move |tx| {
            let now_ms = now.as_millis();
            let applied = fenced(
                tx,
                "attempts = attempts + 1, last_attempt_at = :now",
                " AND lease_until > :now",
                tenant,
                delivery,
                &token,
                &[(":now", &now_ms)],
            )?;
            let metric =
                (applied == Some(DestinationKind::Webhook)).then_some(UsageMetric::WebhookAttempts);
            counted(tx, applied, tenant, metric, now)
        })
        .await
    }

    async fn complete(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        external: Option<&ExternalId>,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        let external = external.map(|external| external.as_str().to_owned());
        self.fence(move |tx| {
            let applied = fenced(
                tx,
                &format!("status = 'sent', external_id = :external, reason = NULL, {RELEASE}"),
                "",
                tenant,
                delivery,
                &token,
                &[(":external", &external)],
            )?;
            counted(tx, applied, tenant, Some(UsageMetric::DeliveriesOk), now)
        })
        .await
    }

    async fn retry_at(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        at: UtcMillis,
        error: &DeliveryError,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        let error = error.to_string();
        self.fence(move |tx| {
            let at = at.as_millis();
            let applied = fenced(
                tx,
                &format!("status = 'retrying', next_attempt_at = :at, reason = :error, {RELEASE}"),
                "",
                tenant,
                delivery,
                &token,
                &[(":at", &at), (":error", &error)],
            )?;
            Ok(if applied.is_some() {
                LeaseOutcome::Applied
            } else {
                LeaseOutcome::Lost
            })
        })
        .await
    }

    async fn fail(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        error: &DeliveryError,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        let error = error.to_string();
        self.fence(move |tx| {
            let applied = fenced(
                tx,
                &format!("status = 'failed', reason = :error, {RELEASE}"),
                "",
                tenant,
                delivery,
                &token,
                &[(":error", &error)],
            )?;
            counted(
                tx,
                applied,
                tenant,
                Some(UsageMetric::DeliveriesFailed),
                now,
            )
        })
        .await
    }

    async fn expire(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        self.fence(move |tx| {
            let applied = fenced(
                tx,
                &format!("status = 'expired', reason = NULL, {RELEASE}"),
                "",
                tenant,
                delivery,
                &token,
                &[],
            )?;
            counted(
                tx,
                applied,
                tenant,
                Some(UsageMetric::DeliveriesFailed),
                now,
            )
        })
        .await
    }

    async fn skip(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        reason: &SkipReason,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        let reason = reason.as_str();
        self.fence(move |tx| {
            let applied = fenced(
                tx,
                &format!("status = 'skipped', reason = :reason, {RELEASE}"),
                "",
                tenant,
                delivery,
                &token,
                &[(":reason", &reason)],
            )?;
            counted(tx, applied, tenant, None, now)
        })
        .await
    }

    async fn renew(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        until: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        let token = token.clone();
        self.fence(move |tx| {
            let until = until.as_millis();
            let applied = fenced(
                tx,
                "lease_until = :until",
                "",
                tenant,
                delivery,
                &token,
                &[(":until", &until)],
            )?;
            Ok(if applied.is_some() {
                LeaseOutcome::Applied
            } else {
                LeaseOutcome::Lost
            })
        })
        .await
    }

    async fn next_due(
        &self,
        tenant: TenantId,
        destination: DestinationId,
    ) -> StoreResult<Option<UtcMillis>> {
        self.reads()
            .with(move |tx| {
                // The claim predicate at the end of time: every row that is claimable at some
                // point without another commit, and the earliest point it is.
                tx.prepare_cached(&format!(
                    "SELECT min(CASE WHEN d.status = 'leased' THEN d.lease_until
                                     ELSE d.next_attempt_at END)
                     FROM deliveries d WHERE {CLAIMABLE}"
                ))?
                .query_row(
                    named_params! {
                        ":tenant": tenant_key(tenant),
                        ":destination": destination.as_uuid().as_bytes(),
                        ":now": i64::MAX,
                    },
                    |row| col::opt_millis(row, 0),
                )
            })
            .await
    }

    async fn release_all_leases(&self, now: UtcMillis) -> StoreResult<u64> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let released = tx
                    .prepare_cached(&format!(
                        "UPDATE deliveries SET status = 'retrying', next_attempt_at = ?1, {RELEASE}
                         WHERE status = 'leased'"
                    ))
                    .and_then(|mut statement| statement.execute([now.as_millis()]))
                    .map_err(store_error)?;
                u64::try_from(released).map_err(|error| StoreError::Backend(error.into()))
            })
            .await
    }

    async fn due_digests(&self, now: UtcMillis) -> StoreResult<Vec<DueDigest>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(
                    "SELECT tenant_id, destination_id, id, closes_at FROM digests
                     WHERE closed_at IS NULL AND closes_at <= ?1 ORDER BY closes_at, id",
                )?;
                rows.query_map([now.as_millis()], |row| {
                    Ok(DueDigest {
                        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
                        destination: DestinationId::from_uuid(col::uuid(row, 1)?),
                        digest: DigestId::from_uuid(col::uuid(row, 2)?),
                        closes_at: col::millis(row, 3)?,
                    })
                })?
                .collect()
            })
            .await
    }

    async fn digest_members(
        &self,
        tenant: TenantId,
        digest: DigestId,
    ) -> StoreResult<Vec<DigestMember>> {
        self.reads()
            .with(move |tx| members(tx, tenant, digest))
            .await
    }

    async fn close_digest(
        &self,
        tenant: TenantId,
        digest: DigestId,
        decision: &DigestClose,
        now: UtcMillis,
    ) -> StoreResult<Option<DeliveryId>> {
        let decision = decision.clone();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                close_digest(tx, tenant, digest, &decision, now)
            })
            .await
    }

    async fn requeue_skipped(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        now: UtcMillis,
    ) -> StoreResult<u64> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                // A replay sends to the destination as it is now, so the row forgets the
                // generation it was skipped for.
                let requeued = tx
                    .prepare_cached(
                        "UPDATE deliveries SET status = 'pending', next_attempt_at = ?1,
                             reason = NULL, destination_generation = NULL
                         WHERE tenant_id = ?2 AND destination_id = ?3 AND status = 'skipped'
                           AND reason = 'destination_changed'",
                    )
                    .and_then(|mut statement| {
                        statement.execute(params![
                            now.as_millis(),
                            tenant_key(tenant),
                            destination.as_uuid().as_bytes()
                        ])
                    })
                    .map_err(store_error)?;
                u64::try_from(requeued).map_err(|error| StoreError::Backend(error.into()))
            })
            .await
    }
}
