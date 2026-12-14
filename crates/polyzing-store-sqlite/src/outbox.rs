//! The delivery outbox on SQLite: the claim of A §7.2, fenced row updates, the store-decided
//! disable of A §7.3 and digest windows (the `deliveries` and `digests` tables of migration 0002,
//! `deliveries.replayed_at`, `deliveries.claim_sent_at`, `delivery_failure_streaks` and
//! `deleted_destinations` of migration 0009, `destinations.activation_epoch`,
//! `deliveries.claim_sent_epoch` and `delivery_failure_streaks.latest` of migration 0011,
//! `system_notices` of migration 0012, and `DeliveryQueue` on `SqliteStore`).
//!
//! Every fenced update matches the row's tenant, `status = 'leased'` and claim token, so a
//! holder whose lease was reclaimed changes nothing. Claims skip a suspended tenant's rows
//! (A §11). `mark_sent` is where a request is authorized: in the writer, against the
//! destination as it stands. An attempt's outcome, its failure streak and the disable it may
//! cause commit in one writer transaction.
//!
//! What delivery reports is a row of `system_notices` committed with its cause: the disable's
//! `system.destination_disabled`, and the expiry reports `expire` counts rows into. Migration
//! 0012's trigger retires a notice when its event is stored, in that insert's transaction (the
//! engine's `commit_batch`), so the engine raises each notice once.

use std::collections::HashSet;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::AlertTransition;
use polyzing_core::ids::{
    AlertId, DeliveryId, DestinationId, DigestId, EventId, MuteId, TenantId, fact_id,
};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{
    AttemptCommit, ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue,
    DeliveryStatus, DigestClose, DigestMember, DisableCause, DueDigest, EXPIRY_REPORT_EVERY,
    EXPIRY_REPORT_GATHER, ExternalId, FailDisposition, FailureStreak, LeaseOutcome, NewDelivery,
    NoticeKind, SkipReason, SystemNotice, WEBHOOK_FAILURE_LIMIT,
};
use polyzing_store::usage::UtcDay;
use rusqlite::{OptionalExtension, Row, Transaction, named_params, params};
use tokio::sync::watch;

use crate::batch::TxError;
use crate::batch::col::{
    self, DESTINATION_KINDS, DIGEST_CAUSES, NOTIFIES, Query, TRANSITION_COLUMNS,
};
use crate::store::{SqliteStore, store_error};
use crate::tenancy::{bump_config_revision, tenant_key};
use crate::usage::add_flow;
use crate::writer::WriteLane;

/// Changes to delivery rows that make them due without committing a new `seq` (a closed
/// digest, a replay, released leases), so the writer's high-water mark does not move for them.
/// Delivery actors wait on [`QueueChanges::subscribe`] beside the high-water mark and the due
/// times of `next_due`; the value only counts changes. Published after COMMIT. Cheap to clone.
#[derive(Clone, Debug)]
pub struct QueueChanges(Arc<watch::Sender<u64>>);

impl QueueChanges {
    /// A signal with no change yet.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }

    /// A receiver that sees every later change; the current value counts as seen.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }

    /// Records a change, waking every receiver.
    pub(crate) fn publish(&self) {
        self.0
            .send_modify(|changes| *changes = changes.wrapping_add(1));
    }
}

impl Default for QueueChanges {
    fn default() -> Self {
        Self::new()
    }
}

/// How many closed windows a late member may be handed on through before the store gives up:
/// each hand-on needs a window that closed after the member's batch chose it, so a real chain is
/// short.
const MAX_HAND_ON: usize = 16;

/// Inserts the delivery rows of one transition, opening the digest windows that digested rows
/// join. `TxError::Conflict` when a row with the same `(transition_id, destination_id)` exists.
///
/// A digested or sendable (`Pending`) row of a later transition (n > 1) joins the open window
/// that holds an earlier transition of its alert at the same destination, the sendable one as a
/// `Correction` member, so a correction never leaves ahead of the state it corrects and no
/// window's members straddle an unfinished row of their alert, which would leave the digest and
/// that row waiting for each other (A §7.7). A row for a window that has closed joins the next
/// window the closer recorded for it.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure, rows of more
/// than one transition, a row whose transition is not committed, or a digested decision without
/// its window.
pub fn insert_deliveries(tx: &Transaction<'_>, deliveries: &[NewDelivery]) -> Result<(), TxError> {
    if let Some(first) = deliveries.first()
        && deliveries
            .iter()
            .any(|row| row.transition != first.transition)
    {
        return Err(col::invalid(
            "delivery rows of one call belong to one transition",
        ));
    }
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
    let mut columns = Outcome::of(&delivery.decision)?;
    // The engine routed this batch before it saw the destination's deletion: the row is
    // skipped, so nothing is queued or digested for the destination and no window opens again.
    let deleted = destination_deleted(tx, parent.tenant, delivery.destination)?;
    if deleted {
        columns = Outcome::destination_off();
    }
    // A later transition never overtakes an earlier one of its alert, and no window's members
    // straddle an unfinished row of their alert (the digest would wait for the row and the row
    // for the digest): while a window holding an earlier transition is still open, even past its
    // close time, a digested or sendable row of a later one joins that window.
    let earlier = match delivery.decision.outcome {
        RouteOutcome::Digested { .. } | RouteOutcome::Pending(_) if parent.n > 1 && !deleted => {
            open_earlier_window(tx, &parent.alert, delivery.destination, parent.n)?
        }
        _ => None,
    };
    if let (RouteOutcome::Pending(_), Some(window)) = (delivery.decision.outcome, earlier) {
        columns = Outcome::correction(window);
    }
    let digest = match columns.window {
        Some(window) => Some(join_window(
            tx,
            parent.tenant,
            delivery.destination,
            earlier.unwrap_or(window),
        )?),
        None => None,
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
    /// A row of a deleted destination: `skipped(destination_off)`.
    fn destination_off() -> Self {
        Self {
            status: "skipped",
            reason: Some(SkipReason::DestinationOff.as_str().to_owned()),
            notify: None,
            window: None,
        }
    }

    /// A member of `window` that follows an earlier transition of its alert there.
    fn correction(window: DigestWindow) -> Self {
        Self {
            status: "digested",
            reason: Some(col::digest_cause_name(DigestCause::Correction).to_owned()),
            notify: None,
            window: Some(window),
        }
    }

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

/// Whether the tenant deleted `destination` (`finalize_deleted_destination`).
fn destination_deleted(
    tx: &Transaction<'_>,
    tenant: TenantId,
    destination: DestinationId,
) -> rusqlite::Result<bool> {
    tx.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM deleted_destinations
                        WHERE tenant_id = ?1 AND destination_id = ?2)",
    )?
    .query_row(
        params![tenant_key(tenant), destination.as_uuid().as_bytes()],
        |row| row.get(0),
    )
}

/// The columns [`status`] decodes, in order, aliased `d` for `deliveries`.
pub(crate) const STATUS_COLUMNS: &str = "d.status, d.reason, d.digest_id, d.skipped_generation";

/// The status in the [`STATUS_COLUMNS`] starting at column `at`.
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
        "skipped" => DeliveryStatus::Skipped(match parse_reason("skip reason")?.as_str() {
            "destination_off" => SkipReason::DestinationOff,
            "destination_changed" => SkipReason::DestinationChanged {
                current: col::int(row, at + 3)?,
            },
            other => return Err(col::undecodable(at + 1, col::UnknownName(other.to_owned()))),
        }),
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

/// The open window holding the latest transition of `alert` below `n` digested for
/// `destination`, if any.
fn open_earlier_window(
    tx: &Transaction<'_>,
    alert: &[u8; 16],
    destination: DestinationId,
    n: i64,
) -> rusqlite::Result<Option<DigestWindow>> {
    tx.prepare_cached(
        "SELECT g.id, g.closes_at FROM deliveries d JOIN digests g ON g.id = d.digest_id
         WHERE d.alert_id = ?1 AND d.destination_id = ?2 AND d.transition_n < ?3
           AND d.status = 'digested' AND g.closed_at IS NULL
         ORDER BY d.transition_n DESC LIMIT 1",
    )?
    .query_row(params![alert, destination.as_uuid().as_bytes(), n], |row| {
        Ok(DigestWindow {
            id: DigestId::from_uuid(col::uuid(row, 0)?),
            closes_at: col::millis(row, 1)?,
        })
    })
    .optional()
}

/// Opens `window` for the tenant's `destination` unless it exists, and returns the open window a
/// new member joins: `window` itself, or, once it has closed, the next window its close recorded
/// (and so on, should that one have closed too).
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
        let (owner, target, next): ([u8; 16], [u8; 16], Option<DigestWindow>) = tx
            .prepare_cached(
                "SELECT tenant_id, destination_id, next_id, next_closes_at FROM digests WHERE id = ?1",
            )?
            .query_row([window.id.as_uuid().as_bytes()], |row| {
                let next = match (col::opt_uuid(row, 2)?, col::opt_millis(row, 3)?) {
                    (Some(id), Some(closes_at)) => Some(DigestWindow {
                        id: DigestId::from_uuid(id),
                        closes_at,
                    }),
                    _ => None,
                };
                Ok((row.get(0)?, row.get(1)?, next))
            })?;
        if owner != tenant_key(tenant) || &target != destination.as_uuid().as_bytes() {
            return Err(TxError::Conflict);
        }
        match next {
            // Only a closed window has a next one.
            Some(next) => window = next,
            None => return Ok(window.id),
        }
    }
    Err(col::invalid(
        "a digest member was handed on through too many closed windows",
    ))
}

/// The columns `load_claimed` selects: the row, then [`TRANSITION_COLUMNS`] (null for a digest
/// row), then the committed event's payload and when the row was last queued.
fn claimed_columns() -> String {
    format!(
        "SELECT d.tenant_id, d.id, d.destination_id, d.destination_generation, d.render_spec,
             d.notify, d.attempts, d.created_at, d.lease_until, d.digest_id, d.transition_id,
             {TRANSITION_COLUMNS}, coalesce(e.payload_json, pe.payload_json),
             coalesce(d.replayed_at, d.created_at)
         FROM deliveries d LEFT JOIN alert_transitions t ON t.id = d.transition_id
             LEFT JOIN alerts a ON a.id = t.alert_id
             LEFT JOIN events e ON e.id = t.event_id
             LEFT JOIN public_events pe ON pe.id = t.event_id"
    )
}

/// A claimed row before its content is attached.
struct Head {
    tenant: TenantId,
    id: DeliveryId,
    destination: DestinationId,
    destination_generation: u64,
    render_spec: serde_json::Value,
    notify: Notify,
    attempts: u32,
    created_at: UtcMillis,
    queued_at: UtcMillis,
    lease_until: UtcMillis,
    event: Option<serde_json::Value>,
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
            queued_at: self.queued_at,
            lease_until: self.lease_until,
            event: self.event,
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
            destination_generation: col::int(row, 3)?,
            render_spec: col::json(row, 4)?,
            notify: col::name_of(row, 5, &NOTIFIES, col::notify_name)?,
            attempts: col::int(row, 6)?,
            created_at: col::millis(row, 7)?,
            lease_until: col::millis(row, 8)?,
            event: row
                .get::<_, Option<String>>(21)?
                .map(|text| {
                    serde_json::from_str(&text).map_err(|error| col::undecodable(21, error))
                })
                .transpose()?,
            queued_at: col::millis(row, 22)?,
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

/// Rows due by `:now` or with an expired lease, of an active tenant (A §7.2, §11), that depend on
/// no unfinished (pending, retrying or leased) row of the same tenant and destination. A row
/// carries an alert's transition n when it is that transition's own row, or a digest row whose
/// window holds it. A row depends on every other row that carries an earlier transition of an
/// alert it carries, and a digest row also on every earlier (lower `seq`) digest row; so neither a
/// correction nor a later digest overtakes what it follows, whatever its priority.
///
/// A claim looks only at unfinished rows, at the claimed digest's members, and at the earlier
/// transitions its rows' alerts have unfinished or digested, so its cost never grows with the
/// destination's finished rows or with how many windows are unfinished. Migration 0018's partial
/// indexes hold only those rows; each `status IN (...)` repeats an index's WHERE term word for
/// word, which SQLite needs to use a partial index. `INDEXED BY` names each dependency check's
/// index, so a plan through another index fails to prepare; it fixes neither the search range nor
/// the join order, which this module's plan and VM-step tests guard.
///
/// The bounds rely on the digest closer (`polyzing-delivery` `digest.rs`) keeping only the latest
/// transition of each alert in a closed window and marking the members it supersedes `Filtered`,
/// so a closed window holds at most one `digested` member per alert. Without that, one alert with
/// N members in a closed window would make the member checks below walk N earlier members each.
///
/// - A transition waits for an earlier transition of its alert that is unfinished
///   (`deliveries_unsent_alert`), or digested into a window whose digest row is unfinished
///   (`deliveries_digested_alert`, then the window's row without an alert, `g`, by key). The
///   unfinished check comes first, so a correction queued behind another stops there and never
///   walks its alert's digested history, which members of sent windows keep. That walk runs
///   only while the destination has an unfinished digest row other than the candidate (`u`, one
///   search of `deliveries_unsent_digests`): any `g` it could find is one, as the closer writes
///   a window's digest row at its members' tenant and destination. SQLite makes `u` the walk's
///   outermost loop and leaves it after one pass, so the history costs nothing while no other
///   digest row is unfinished, and is walked once, not once per such row, while one is. A first
///   transition (`transition_n = 1`) waits for nothing, so each check returns before it
///   searches: a constant term like `d.transition_n > 1` is tested once, ahead of the
///   subquery's loops.
/// - A digest row waits for an earlier unfinished digest row (`q`, one search by `seq`), and for
///   each member that is a later transition, as a transition does, except that its own window
///   does not hold it back; so its members walk their alerts' digested history only while `u`
///   finds another unfinished digest row. Each member walks only its own alert's earlier
///   transitions, which stay few because the closer leaves one member per alert in a closed
///   window (above).
const CLAIMABLE: &str = "d.tenant_id = :tenant AND d.destination_id = :destination
    AND d.status IN ('pending', 'retrying', 'leased')
    AND ((d.status IN ('pending', 'retrying') AND d.next_attempt_at <= :now)
         OR (d.status = 'leased' AND d.lease_until <= :now))
    AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = :tenant AND t.status = 'active')
    AND NOT EXISTS (SELECT 1 FROM deliveries p INDEXED BY deliveries_unsent_alert
                    WHERE d.transition_n > 1
                      AND p.alert_id = d.alert_id AND p.destination_id = d.destination_id
                      AND p.transition_n < d.transition_n
                      AND p.status IN ('pending', 'retrying', 'leased'))
    AND NOT EXISTS (SELECT 1 FROM deliveries m INDEXED BY deliveries_digested_alert
                        JOIN deliveries g INDEXED BY deliveries_digest
                        ON g.digest_id = m.digest_id AND g.alert_id IS NULL
                           AND g.status IN ('pending', 'retrying', 'leased')
                    WHERE d.transition_n > 1
                      AND EXISTS (SELECT 1 FROM deliveries u INDEXED BY deliveries_unsent_digests
                                  WHERE u.transition_id IS NULL
                                    AND u.tenant_id = d.tenant_id
                                    AND u.destination_id = d.destination_id
                                    AND u.id <> d.id
                                    AND u.status IN ('pending', 'retrying', 'leased'))
                      AND m.alert_id = d.alert_id AND m.destination_id = d.destination_id
                      AND m.transition_n < d.transition_n AND m.status = 'digested')
    AND NOT EXISTS (SELECT 1 FROM deliveries q INDEXED BY deliveries_unsent_digests
                    WHERE d.transition_id IS NULL AND q.transition_id IS NULL
                      AND q.tenant_id = d.tenant_id AND q.destination_id = d.destination_id
                      AND q.seq < d.seq AND q.id <> d.id
                      AND q.status IN ('pending', 'retrying', 'leased'))
    AND NOT EXISTS (SELECT 1 FROM deliveries m INDEXED BY deliveries_digest
                        JOIN deliveries p INDEXED BY deliveries_unsent_alert
                        ON p.alert_id = m.alert_id AND p.destination_id = m.destination_id
                           AND p.transition_n < m.transition_n
                           AND p.status IN ('pending', 'retrying', 'leased')
                    WHERE d.transition_id IS NULL AND m.digest_id = d.digest_id
                      AND m.status = 'digested' AND m.transition_n > 1)
    AND NOT EXISTS (SELECT 1 FROM deliveries m INDEXED BY deliveries_digest
                        JOIN deliveries o INDEXED BY deliveries_digested_alert
                        ON o.alert_id = m.alert_id AND o.destination_id = m.destination_id
                           AND o.transition_n < m.transition_n AND o.status = 'digested'
                           AND o.digest_id <> m.digest_id
                        JOIN deliveries g INDEXED BY deliveries_digest
                        ON g.digest_id = o.digest_id AND g.alert_id IS NULL
                           AND g.status IN ('pending', 'retrying', 'leased')
                    WHERE d.transition_id IS NULL
                      AND EXISTS (SELECT 1 FROM deliveries u INDEXED BY deliveries_unsent_digests
                                  WHERE u.transition_id IS NULL
                                    AND u.tenant_id = d.tenant_id
                                    AND u.destination_id = d.destination_id
                                    AND u.id <> d.id
                                    AND u.status IN ('pending', 'retrying', 'leased'))
                      AND m.digest_id = d.digest_id
                      AND m.status = 'digested' AND m.transition_n > 1)";

/// Leases up to `:max` [`CLAIMABLE`] rows to `:token` until `:until`, in claim order, returning
/// their ids.
fn claim_sql() -> String {
    format!(
        "UPDATE deliveries SET status = 'leased', claim_token = :token, lease_until = :until,
             next_attempt_at = NULL, claim_sent_at = NULL, claim_sent_epoch = NULL
         WHERE id IN (SELECT d.id FROM deliveries d WHERE {CLAIMABLE}
                      ORDER BY d.priority, d.seq, d.id LIMIT :max)
         RETURNING id"
    )
}

/// The earliest time a [`CLAIMABLE`] row becomes due, with `:now` bound to the end of time.
fn next_due_sql() -> String {
    format!(
        "SELECT min(CASE WHEN d.status = 'leased' THEN d.lease_until ELSE d.next_attempt_at END)
         FROM deliveries d WHERE {CLAIMABLE}"
    )
}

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
        .prepare_cached(&claim_sql())?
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

/// A row a fenced update applied to, as the update left it.
struct Fenced {
    kind: DestinationKind,
    destination: [u8; 16],
    generation: i64,
    /// When `mark_sent` last authorized a request under the row's current claim, and the
    /// destination's activation epoch it captured then, if it did.
    sent: Option<(i64, i64)>,
}

/// One fenced update: `set` applies to the tenant's row `delivery` only while `token` holds its
/// lease (and `extra` holds). Returns the row when it applied.
fn fenced(
    tx: &Transaction<'_>,
    set: &str,
    extra: &str,
    tenant: TenantId,
    delivery: DeliveryId,
    token: &ClaimToken,
    values: &[(&str, &dyn rusqlite::ToSql)],
) -> rusqlite::Result<Option<Fenced>> {
    let sql = format!(
        "UPDATE deliveries SET {set}
         WHERE id = :id AND tenant_id = :tenant AND status = 'leased' AND claim_token = :token{extra}
         RETURNING destination_kind, destination_id, destination_generation, claim_sent_at,
             claim_sent_epoch"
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
            let sent_at: Option<i64> = row.get(3)?;
            let epoch: Option<i64> = row.get(4)?;
            Ok(Fenced {
                kind: col::name_of(row, 0, &DESTINATION_KINDS, col::destination_kind_name)?,
                destination: row.get(1)?,
                generation: row.get(2)?,
                sent: sent_at.zip(epoch),
            })
        })
        .optional()
}

/// The fenced update's outcome, counting `metric` for the tenant on the day of `now` when it
/// applied.
fn counted(
    tx: &Transaction<'_>,
    applied: Option<&Fenced>,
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

/// Skips the tenant's row `delivery` for `reason` while `token` holds its lease, releasing it.
fn skip_row(
    tx: &Transaction<'_>,
    tenant: TenantId,
    delivery: DeliveryId,
    token: &ClaimToken,
    reason: SkipReason,
) -> rusqlite::Result<Option<Fenced>> {
    let seen = match reason {
        SkipReason::DestinationOff => None,
        SkipReason::DestinationChanged { current } => Some(col::signed(current)?),
    };
    fenced(
        tx,
        &format!("status = 'skipped', reason = :reason, skipped_generation = :seen, {RELEASE}"),
        "",
        tenant,
        delivery,
        token,
        &[(":reason", &reason.as_str()), (":seen", &seen)],
    )
}

/// A leased row a request is about to be authorized for, and its destination as it stands.
struct SendCheck {
    /// The `config_generation` the row may be sent to.
    generation: u64,
    /// The tenant's destination of the row: whether it is active, its `config_generation` and
    /// its activation epoch; `None` once it was deleted.
    destination: Option<(bool, u64, i64)>,
}

impl SendCheck {
    /// The destination's activation epoch the request is authorized under, or why it may not go
    /// out: its destination is off or gone, or its target changed since the row was committed
    /// (A §7.1).
    const fn authorized(&self) -> Result<i64, SkipReason> {
        match self.destination {
            Some((true, current, epoch)) if current == self.generation => Ok(epoch),
            Some((true, current, _)) => Err(SkipReason::DestinationChanged { current }),
            Some((false, _, _)) | None => Err(SkipReason::DestinationOff),
        }
    }
}

/// The tenant's row `delivery` while `token` holds a lease on it that is still live at `now`.
fn send_check(
    tx: &Transaction<'_>,
    tenant: TenantId,
    delivery: DeliveryId,
    token: &ClaimToken,
    now: UtcMillis,
) -> rusqlite::Result<Option<SendCheck>> {
    tx.prepare_cached(
        "SELECT d.destination_generation, c.status = 'active', c.config_generation,
             c.activation_epoch
         FROM deliveries d LEFT JOIN destinations c
             ON c.tenant_id = d.tenant_id AND c.id = d.destination_id
         WHERE d.id = ?1 AND d.tenant_id = ?2 AND d.status = 'leased' AND d.claim_token = ?3
           AND d.lease_until > ?4",
    )?
    .query_row(
        params![
            delivery.as_uuid().as_bytes(),
            tenant_key(tenant),
            token.as_bytes(),
            now.as_millis()
        ],
        |row| {
            let active: Option<bool> = row.get(1)?;
            let current: Option<u64> = col::opt_int(row, 2)?;
            let epoch: Option<i64> = row.get(3)?;
            Ok(SendCheck {
                generation: col::int(row, 0)?,
                destination: active
                    .zip(current)
                    .zip(epoch)
                    .map(|((active, current), epoch)| (active, current, epoch)),
            })
        },
    )
    .optional()
}

/// What a request authorized under the claim being finalized came to, for its destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    Accepted,
    Failed(DeliveryError),
    /// The receiver refused the destination itself.
    Refused(DeliveryError),
}

impl Attempt {
    /// A failed attempt, unless it reached no receiver and says nothing about the destination.
    fn failed(error: DeliveryError, disposition: FailDisposition) -> Option<Self> {
        match (error, disposition) {
            (DeliveryError::Render | DeliveryError::Lookup, _) => None,
            (error, FailDisposition::Final) => Some(Self::Failed(error)),
            (error, FailDisposition::Refused) => Some(Self::Refused(error)),
        }
    }
}

/// Records what the request of the row a fenced update applied to came to, for the row's
/// destination, and disables the destination when it must (A §7.3), in the update's transaction.
///
/// Only a request `mark_sent` authorized under the claim being finalized counts, so a reclaimed
/// row's outcome without a new `mark_sent` changes nothing, and only while the destination is at
/// the row's `config_generation` and the activation the request was authorized under: the outcome
/// of a request authorized before an edit or a re-enable changes nothing, and neither does one for
/// a destination that no longer exists. A webhook's accepted attempt resets its streak and a failed
/// one extends it. An active destination is disabled when the receiver refused it, or when a
/// webhook's streak reaches [`WEBHOOK_FAILURE_LIMIT`] by the send times of its failures.
fn record_attempt(
    tx: &Transaction<'_>,
    tenant: TenantId,
    row: &Fenced,
    attempt: Option<Attempt>,
    now: UtcMillis,
) -> Result<AttemptCommit, TxError> {
    let (Some(attempt), Some((sent_at, epoch))) = (attempt, row.sent) else {
        return Ok(AttemptCommit::Applied);
    };
    let active: Option<bool> = tx
        .prepare_cached(
            "SELECT status = 'active' FROM destinations
             WHERE tenant_id = ?1 AND id = ?2 AND config_generation = ?3 AND activation_epoch = ?4",
        )?
        .query_row(
            params![tenant_key(tenant), row.destination, row.generation, epoch],
            |found| found.get(0),
        )
        .optional()?;
    let Some(active) = active else {
        return Ok(AttemptCommit::Applied);
    };
    let webhook = row.kind == DestinationKind::Webhook;
    let cause = match attempt {
        Attempt::Accepted => {
            if webhook {
                reset_streak(tx, tenant, row)?;
            }
            None
        }
        Attempt::Failed(error) => {
            let streak = if webhook {
                extend_streak(tx, tenant, row, sent_at)?
            } else {
                None
            };
            streak
                .filter(|(streak, latest)| WEBHOOK_FAILURE_LIMIT.reached(*streak, *latest))
                .map(|(streak, _)| DisableCause {
                    error,
                    failures: Some(streak.failures),
                })
        }
        Attempt::Refused(error) => {
            if webhook {
                extend_streak(tx, tenant, row, sent_at)?;
            }
            Some(DisableCause {
                error,
                failures: None,
            })
        }
    };
    match cause {
        Some(cause) if active => disable(tx, tenant, row, cause, now),
        _ => Ok(AttemptCommit::Applied),
    }
}

/// Starts the streak of the row's webhook destination over after an accepted attempt.
fn reset_streak(tx: &Transaction<'_>, tenant: TenantId, row: &Fenced) -> rusqlite::Result<()> {
    tx.prepare_cached(
        "INSERT INTO delivery_failure_streaks (tenant_id, destination_id, generation, failures,
             since, latest)
         VALUES (?1, ?2, ?3, 0, NULL, NULL)
         ON CONFLICT (tenant_id, destination_id) DO UPDATE SET
             failures = 0, since = NULL, latest = NULL, generation = excluded.generation
         WHERE excluded.generation >= generation",
    )?
    .execute(params![tenant_key(tenant), row.destination, row.generation])?;
    Ok(())
}

/// Adds a failed attempt sent at `sent_at` to the streak of the row's webhook destination, which
/// the first outcome at a newer generation starts over. The streak runs from its earliest failed
/// send to its latest, whatever order their outcomes are recorded in. Returns it with when its
/// latest failed attempt was sent.
fn extend_streak(
    tx: &Transaction<'_>,
    tenant: TenantId,
    row: &Fenced,
    sent_at: i64,
) -> rusqlite::Result<Option<(FailureStreak, UtcMillis)>> {
    let streak: Option<(u32, UtcMillis, UtcMillis)> = tx
        .prepare_cached(
            "INSERT INTO delivery_failure_streaks (tenant_id, destination_id, generation, failures,
                 since, latest)
             VALUES (?1, ?2, ?3, 1, ?4, ?4)
             ON CONFLICT (tenant_id, destination_id) DO UPDATE SET
                 failures = CASE WHEN excluded.generation > generation OR failures = 0 THEN 1
                                 ELSE min(failures + 1, 4294967295) END,
                 since = CASE WHEN excluded.generation > generation OR failures = 0
                              THEN excluded.since ELSE min(since, excluded.since) END,
                 latest = CASE WHEN excluded.generation > generation OR failures = 0
                               THEN excluded.latest
                               ELSE max(coalesce(latest, since), excluded.latest) END,
                 generation = excluded.generation
             WHERE excluded.generation >= generation
             RETURNING failures, since, latest",
        )?
        .query_row(
            params![tenant_key(tenant), row.destination, row.generation, sent_at],
            |found| {
                Ok((
                    col::int(found, 0)?,
                    col::millis(found, 1)?,
                    col::millis(found, 2)?,
                ))
            },
        )
        .optional()?;
    Ok(streak.and_then(|(failures, since, latest)| {
        let failures = NonZeroU32::new(failures)?;
        Some((FailureStreak { since, failures }, latest))
    }))
}

/// Turns the row's destination off after `cause` while it is active, bumps the tenant's config
/// revision so the engine activates rules without it, and enqueues its
/// `system.destination_disabled` notice (A §7.3). In the transaction of the outcome that caused
/// it, so the outcome, the disable, the revision and the notice commit together or not at all, and
/// only the outcome that turns the destination off answers `Disabled`.
fn disable(
    tx: &Transaction<'_>,
    tenant: TenantId,
    row: &Fenced,
    cause: DisableCause,
    now: UtcMillis,
) -> Result<AttemptCommit, TxError> {
    let destination = row.destination;
    let turned_off = tx
        .prepare_cached(
            "UPDATE destinations SET status = 'disabled', status_reason = ?3, updated_at = ?4
             WHERE tenant_id = ?1 AND id = ?2 AND status = 'active'",
        )?
        .execute(params![
            tenant_key(tenant),
            destination,
            format!("Disabled after {cause}"),
            now.as_millis()
        ])?;
    if turned_off == 0 {
        return Ok(AttemptCommit::Applied);
    }
    let revision = bump_config_revision(tx, tenant)?;
    tx.prepare_cached(
        "INSERT INTO system_notices (tenant_id, event_id, destination_id, destination_kind, kind,
             due_at, error, failures)
         VALUES (?1, ?2, ?3, ?4, 'destination_disabled', ?5, ?6, ?7)",
    )?
    .execute(params![
        tenant_key(tenant),
        EventId::new(now).as_uuid().as_bytes(),
        destination,
        col::destination_kind_name(row.kind),
        now.as_millis(),
        cause.error.to_string(),
        cause.failures.map(NonZeroU32::get),
    ])?;
    Ok(AttemptCommit::Disabled { revision, cause })
}

/// Counts an expired row into its destination's expiry report (A §7.3): into the latest report
/// until `due_system_notices` has read and sealed it, else into a new one due
/// [`EXPIRY_REPORT_GATHER`] after `now`, or [`EXPIRY_REPORT_EVERY`] after the latest report when
/// that is later, keeping `max_delivery_delay`. The seal is read in this writer transaction, so a
/// report counts exactly the expiries committed before it was read. A new report replaces the
/// raised ones before it, which only timed it.
fn count_expiry(
    tx: &Transaction<'_>,
    tenant: TenantId,
    row: &Fenced,
    max_delivery_delay: Duration,
    now: UtcMillis,
) -> rusqlite::Result<()> {
    let tenant = tenant_key(tenant);
    let latest: Option<([u8; 16], UtcMillis, bool)> = tx
        .prepare_cached(
            "SELECT event_id, due_at, sealed OR raised FROM system_notices
             WHERE tenant_id = ?1 AND destination_id = ?2 AND kind = 'deliveries_expired'
             ORDER BY due_at DESC LIMIT 1",
        )?
        .query_row(params![tenant, row.destination], |found| {
            Ok((found.get(0)?, col::millis(found, 1)?, found.get(2)?))
        })
        .optional()?;
    if let Some((event, _, false)) = latest {
        tx.prepare_cached(
            "UPDATE system_notices SET expired = expired + 1 WHERE tenant_id = ?1 AND event_id = ?2",
        )?
        .execute(params![tenant, event])?;
        return Ok(());
    }
    let gathered = now.saturating_add(EXPIRY_REPORT_GATHER);
    let due_at = latest.map_or(gathered, |(_, due_at, _)| {
        gathered.max(due_at.saturating_add(EXPIRY_REPORT_EVERY))
    });
    tx.prepare_cached(
        "DELETE FROM system_notices WHERE tenant_id = ?1 AND destination_id = ?2
             AND kind = 'deliveries_expired' AND raised = 1",
    )?
    .execute(params![tenant, row.destination])?;
    let delay = i64::try_from(max_delivery_delay.as_millis())
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    tx.prepare_cached(
        "INSERT INTO system_notices (tenant_id, event_id, destination_id, destination_kind, kind,
             due_at, expired, max_delivery_delay_ms)
         VALUES (?1, ?2, ?3, ?4, 'deliveries_expired', ?5, 1, ?6)",
    )?
    .execute(params![
        tenant,
        EventId::new(now).as_uuid().as_bytes(),
        row.destination,
        col::destination_kind_name(row.kind),
        due_at.as_millis(),
        delay,
    ])?;
    Ok(())
}

/// The statement releasing a lease, shared by every final or retry update.
const RELEASE: &str = "claim_token = NULL, lease_until = NULL";

/// Finalizes what the tenant's `destination` still had queued, in the transaction that deletes it
/// (A §7.1): its unfinished rows (pending, leased or retrying, a closed window's digest row
/// included) and the members of its open digest windows become `skipped(destination_off)`, its
/// open windows are removed, so no close of one makes a new row, and its failure streak is
/// forgotten. Closed windows and their members stay as they were. The deletion is recorded, so a
/// batch the engine routed before it saw it commits its rows for the destination as
/// `skipped(destination_off)` and a replay requeues nothing.
///
/// Every outstanding lease on its rows is invalidated: a holder's fenced writes return `Lost`, so
/// it starts no new request; a request already in flight cannot be recalled.
///
/// Its system notices not raised yet stay to be raised, its expiry report still to come due at
/// once; a raised report, which only timed the next one, goes.
///
/// # Errors
///
/// Any SQLite failure.
pub(crate) fn finalize_deleted_destination(
    tx: &Transaction<'_>,
    tenant: TenantId,
    destination: DestinationId,
    now: UtcMillis,
) -> rusqlite::Result<()> {
    let tenant = tenant_key(tenant);
    let destination = *destination.as_uuid().as_bytes();
    let off = SkipReason::DestinationOff.as_str();
    tx.prepare_cached(
        "INSERT INTO deleted_destinations (tenant_id, destination_id, deleted_at)
         VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
    )?
    .execute(params![tenant, destination, now.as_millis()])?;
    tx.prepare_cached(&format!(
        "UPDATE deliveries SET status = 'skipped', reason = ?3, next_attempt_at = NULL, {RELEASE}
         WHERE tenant_id = ?1 AND destination_id = ?2
           AND status IN ('pending', 'leased', 'retrying')"
    ))?
    .execute(params![tenant, destination, off])?;
    tx.prepare_cached(
        "UPDATE deliveries SET status = 'skipped', reason = ?3, digest_id = NULL
         WHERE tenant_id = ?1 AND destination_id = ?2 AND status = 'digested'
           AND digest_id IN (SELECT id FROM digests
                             WHERE tenant_id = ?1 AND destination_id = ?2 AND closed_at IS NULL)",
    )?
    .execute(params![tenant, destination, off])?;
    tx.prepare_cached(
        "DELETE FROM digests WHERE tenant_id = ?1 AND destination_id = ?2 AND closed_at IS NULL",
    )?
    .execute(params![tenant, destination])?;
    tx.prepare_cached(
        "DELETE FROM delivery_failure_streaks WHERE tenant_id = ?1 AND destination_id = ?2",
    )?
    .execute(params![tenant, destination])?;
    // Its raised report only timed the next one, and a report still to come is due at once.
    tx.prepare_cached(
        "DELETE FROM system_notices WHERE tenant_id = ?1 AND destination_id = ?2 AND raised = 1",
    )?
    .execute(params![tenant, destination])?;
    tx.prepare_cached(
        "UPDATE system_notices SET due_at = min(due_at, ?3)
         WHERE tenant_id = ?1 AND destination_id = ?2",
    )?
    .execute(params![tenant, destination, now.as_millis()])?;
    Ok(())
}

/// Closes the tenant's window `digest` as the closer decided (`DeliveryQueue::close_digest`).
///
/// Carry late members over, then apply exclusions unrelated to the destination. Skip the
/// remaining stale members as `destination_changed`, unless their rule has stopped or been
/// deleted. Apply the remaining destination exclusions; eligible members go into one delivery.
/// `StoreError::Conflict`, writing nothing, when a member joined after the read for an alert the
/// read held: the read state is stale.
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
    let next = decision.next;
    if next != DigestWindow::closing(destination, next.closes_at) || next.closes_at <= closes_at {
        return Err(StoreError::Backend(
            "the next window must be the destination's, closing after this one".into(),
        ));
    }
    let read: HashSet<DeliveryId> = decision.members.iter().copied().collect();
    let current = members(tx, tenant, digest).map_err(store_error)?;
    let read_alerts: HashSet<AlertId> = current
        .iter()
        .filter(|member| read.contains(&member.delivery))
        .map(|member| member.transition.alert_id)
        .collect();
    let mut late = Vec::new();
    for member in current
        .iter()
        .filter(|member| !read.contains(&member.delivery))
    {
        if read_alerts.contains(&member.transition.alert_id) {
            // A later transition of an alert the closer read joined since: its decision is stale.
            return Err(StoreError::Conflict);
        }
        late.push(member.delivery);
    }
    if !late.is_empty() {
        let next = join_window(tx, tenant, destination, next).map_err(tx_error)?;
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
    for (delivery, outcome) in &decision.excluded {
        if *outcome != RouteOutcome::Skipped {
            exclude(tx, tenant, digest, *delivery, *outcome, &read)?;
        }
    }
    let generation = col::signed(decision.destination_generation).map_err(store_error)?;
    // Stopped rules retain their committed deliveries, but a stale digest must not make them
    // eligible to send to a new target. Preserve any more specific exclusion already recorded.
    tx.prepare_cached(
        "UPDATE deliveries SET status = 'filtered', reason = NULL, digest_id = NULL
         WHERE tenant_id = ?2 AND digest_id = ?3 AND status = 'digested'
           AND destination_generation <> ?1
           AND EXISTS (
               SELECT 1 FROM alerts a JOIN rules r ON r.tenant_id = a.tenant_id AND r.id = a.rule_id
               WHERE a.tenant_id = ?2 AND a.id = deliveries.alert_id
                 AND (r.deleted_at IS NOT NULL OR r.status <> 'active')
           )",
    )
    .and_then(|mut statement| {
        statement.execute(params![
            generation,
            tenant_key(tenant),
            digest.as_uuid().as_bytes()
        ])
    })
    .map_err(store_error)?;
    tx.prepare_cached(
        "UPDATE deliveries SET status = 'skipped', reason = 'destination_changed',
             skipped_generation = ?1, digest_id = NULL
         WHERE tenant_id = ?2 AND digest_id = ?3 AND status = 'digested'
           AND destination_generation <> ?1",
    )
    .and_then(|mut statement| {
        statement.execute(params![
            generation,
            tenant_key(tenant),
            digest.as_uuid().as_bytes()
        ])
    })
    .map_err(store_error)?;
    for (delivery, outcome) in &decision.excluded {
        if *outcome == RouteOutcome::Skipped {
            exclude(tx, tenant, digest, *delivery, *outcome, &read)?;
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
                    generation,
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
    tx.prepare_cached(
        "UPDATE digests SET closed_at = ?1, delivery_id = ?2, next_id = ?3, next_closes_at = ?4
         WHERE id = ?5",
    )
    .and_then(|mut statement| {
        statement.execute(params![
            now.as_millis(),
            id.map(|id| *id.as_uuid().as_bytes()),
            next.id.as_uuid().as_bytes(),
            next.closes_at.as_millis(),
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

/// Re-queues the destination's `skipped(destination_changed)` rows as due at `now`, pinned to
/// the destination's `config_generation` as it stands in this transaction, and only while the
/// destination is active: a replay sends to the config it was asked for, and an edit after it
/// skips the rows again at send. `max_delivery_delay` counts from `now` for them
/// (`replayed_at`). Inactive destinations and digests that now target a Machine destination
/// stay skipped.
fn requeue_skipped(
    tx: &Transaction<'_>,
    tenant: TenantId,
    destination: DestinationId,
    now: UtcMillis,
) -> rusqlite::Result<u64> {
    let requeued = tx
        .prepare_cached(
            "UPDATE deliveries SET status = 'pending', next_attempt_at = ?1, replayed_at = ?1,
                 reason = NULL, skipped_generation = NULL, notify = coalesce(notify, 'push'),
                 destination_generation = (
                     SELECT config_generation FROM destinations WHERE tenant_id = ?2 AND id = ?3)
             WHERE tenant_id = ?2 AND destination_id = ?3 AND status = 'skipped'
               AND reason = 'destination_changed'
               AND EXISTS (SELECT 1 FROM destinations
                           WHERE tenant_id = ?2 AND id = ?3 AND status = 'active'
                             AND (deliveries.transition_id IS NOT NULL OR class <> 'machine'))
               AND NOT EXISTS (SELECT 1 FROM deleted_destinations
                               WHERE tenant_id = ?2 AND destination_id = ?3)",
        )?
        .execute(params![
            now.as_millis(),
            tenant_key(tenant),
            destination.as_uuid().as_bytes()
        ])?;
    u64::try_from(requeued)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

/// The columns [`notice`] decodes, in order.
const NOTICE_COLUMNS: &str = "tenant_id, event_id, destination_id, destination_kind, due_at, kind,
    expired, error, failures, max_delivery_delay_ms";

/// The notice in the [`NOTICE_COLUMNS`] of `row`.
fn notice(row: &Row<'_>) -> rusqlite::Result<SystemNotice> {
    let kind: String = row.get(5)?;
    let kind = match kind.as_str() {
        "deliveries_expired" => {
            let expired: u64 = col::int(row, 6)?;
            NoticeKind::DeliveriesExpired {
                expired: NonZeroU64::new(expired)
                    .ok_or(rusqlite::Error::IntegralValueOutOfRange(6, 0))?,
                max_delivery_delay: Duration::from_millis(col::int(row, 9)?),
            }
        }
        "destination_disabled" => NoticeKind::DestinationDisabled(DisableCause {
            error: col::parsed(row, 7)?,
            failures: col::opt_int::<u32>(row, 8)?.and_then(NonZeroU32::new),
        }),
        _ => return Err(col::undecodable(5, col::UnknownName(kind))),
    };
    Ok(SystemNotice {
        tenant: TenantId::from_uuid(col::uuid(row, 0)?),
        event: EventId::from_uuid(col::uuid(row, 1)?),
        destination: DestinationId::from_uuid(col::uuid(row, 2)?),
        destination_kind: col::name_of(row, 3, &DESTINATION_KINDS, col::destination_kind_name)?,
        at: col::millis(row, 4)?,
        kind,
    })
}

/// The tenant's notices due by `now` and not raised, at most `limit`, by due time then event
/// id, sealed as they are read: an expiry committed after this transaction counts into the next
/// report (`count_expiry`), so what the engine raises is what it read.
fn seal_due_notices(
    tx: &Transaction<'_>,
    tenant: TenantId,
    now: UtcMillis,
    limit: NonZeroU32,
) -> rusqlite::Result<Vec<SystemNotice>> {
    let mut rows = tx.prepare_cached(&format!(
        "UPDATE system_notices SET sealed = 1
         WHERE tenant_id = ?1 AND event_id IN (SELECT event_id FROM system_notices
                            WHERE tenant_id = ?1 AND raised = 0 AND due_at <= ?2
                            ORDER BY due_at, event_id LIMIT ?3)
         RETURNING {NOTICE_COLUMNS}"
    ))?;
    let mut sealed = rows
        .query_map(
            params![tenant_key(tenant), now.as_millis(), limit.get()],
            notice,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // RETURNING follows no order.
    sealed.sort_by_key(|notice| (notice.at, notice.event));
    Ok(sealed)
}

fn tx_error(error: TxError) -> StoreError {
    match error {
        TxError::Conflict => StoreError::Conflict,
        TxError::Sqlite(error) => store_error(error),
    }
}

impl SqliteStore {
    /// The tenant's system notices not raised yet, due or not, by due time then event id, as they
    /// stand: an inspection that seals nothing, unlike `DeliveryQueue::due_system_notices`.
    ///
    /// # Errors
    ///
    /// The read pool's error.
    pub async fn unraised_system_notices(
        &self,
        tenant: TenantId,
    ) -> StoreResult<Vec<SystemNotice>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(&format!(
                    "SELECT {NOTICE_COLUMNS} FROM system_notices
                     WHERE tenant_id = ?1 AND raised = 0 ORDER BY due_at, event_id"
                ))?;
                rows.query_map([tenant_key(tenant)], notice)?.collect()
            })
            .await
    }

    /// Runs one fenced update on the control lane, with everything it decides in its transaction.
    async fn fence<T, F>(&self, update: F) -> StoreResult<T>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, TxError> + Send + 'static,
        T: Send + 'static,
    {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                update(tx).map_err(tx_error)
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
            let Some(check) = send_check(tx, tenant, delivery, &token, now)? else {
                return Ok(LeaseOutcome::Lost);
            };
            let epoch = match check.authorized() {
                Ok(epoch) => epoch,
                Err(reason) => {
                    skip_row(tx, tenant, delivery, &token, reason)?;
                    return Ok(LeaseOutcome::Lost);
                }
            };
            let now_ms = now.as_millis();
            let applied = fenced(
                tx,
                "attempts = attempts + 1, last_attempt_at = :now, claim_sent_at = :now,
                 claim_sent_epoch = :epoch",
                " AND lease_until > :now",
                tenant,
                delivery,
                &token,
                &[(":now", &now_ms), (":epoch", &epoch)],
            )?;
            let webhook = applied
                .as_ref()
                .is_some_and(|row| row.kind == DestinationKind::Webhook);
            let metric = webhook.then_some(UsageMetric::WebhookAttempts);
            Ok(counted(tx, applied.as_ref(), tenant, metric, now)?)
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
    ) -> StoreResult<AttemptCommit> {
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
            let Some(row) = applied else {
                return Ok(AttemptCommit::Lost);
            };
            add_flow(tx, tenant, UsageMetric::DeliveriesOk, UtcDay::of(now), 1)?;
            record_attempt(tx, tenant, &row, Some(Attempt::Accepted), now)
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
        now: UtcMillis,
    ) -> StoreResult<AttemptCommit> {
        let token = token.clone();
        let attempt = Attempt::failed(*error, FailDisposition::Final);
        let refund = *error == DeliveryError::Lookup;
        let error = error.to_string();
        self.fence(move |tx| {
            let at = at.as_millis();
            let applied = fenced(
                tx,
                &format!(
                    "status = 'retrying', next_attempt_at = :at, reason = :error,
                          attempts = attempts - (:refund AND claim_sent_at IS NOT NULL), {RELEASE}"
                ),
                "",
                tenant,
                delivery,
                &token,
                &[(":at", &at), (":error", &error), (":refund", &refund)],
            )?;
            let Some(row) = applied else {
                return Ok(AttemptCommit::Lost);
            };
            record_attempt(tx, tenant, &row, attempt, now)
        })
        .await
    }

    async fn fail(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        error: &DeliveryError,
        disposition: FailDisposition,
        now: UtcMillis,
    ) -> StoreResult<AttemptCommit> {
        let token = token.clone();
        let attempt = Attempt::failed(*error, disposition);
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
            let Some(row) = applied else {
                return Ok(AttemptCommit::Lost);
            };
            add_flow(
                tx,
                tenant,
                UsageMetric::DeliveriesFailed,
                UtcDay::of(now),
                1,
            )?;
            record_attempt(tx, tenant, &row, attempt, now)
        })
        .await
    }

    async fn expire(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        max_delivery_delay: Duration,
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
            if let Some(row) = &applied {
                count_expiry(tx, tenant, row, max_delivery_delay, now)?;
            }
            Ok(counted(
                tx,
                applied.as_ref(),
                tenant,
                Some(UsageMetric::DeliveriesFailed),
                now,
            )?)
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
        let reason = *reason;
        self.fence(move |tx| {
            let applied = skip_row(tx, tenant, delivery, &token, reason)?;
            Ok(counted(tx, applied.as_ref(), tenant, None, now)?)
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
                tx.prepare_cached(&next_due_sql())?.query_row(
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
        let released = self
            .writer()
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
            .await?;
        if released > 0 {
            self.queue_changes().publish();
        }
        Ok(released)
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
        let sent = self
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                close_digest(tx, tenant, digest, &decision, now)
            })
            .await?;
        if sent.is_some() {
            self.queue_changes().publish();
        }
        Ok(sent)
    }

    async fn requeue_skipped(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        now: UtcMillis,
    ) -> StoreResult<u64> {
        let requeued = self
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                requeue_skipped(tx, tenant, destination, now).map_err(store_error)
            })
            .await?;
        if requeued > 0 {
            self.queue_changes().publish();
        }
        Ok(requeued)
    }

    async fn due_system_notices(
        &self,
        tenant: TenantId,
        now: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<SystemNotice>> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                seal_due_notices(tx, tenant, now, limit).map_err(store_error)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, StatementStatus};

    use super::*;
    use crate::migrate::{MIGRATIONS, Migration, migrate};

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
    const TENANT: u128 = 1;
    const DESTINATION: u128 = 2;
    const HISTORY_DIGEST: u128 = 3;
    const MAX: u32 = 32;

    /// Rows that are done with: a destination's sent history and the other rows no claim takes.
    const FINISHED: [&str; 3] = ["sent", "expired", "filtered"];

    const fn key(n: u128) -> [u8; 16] {
        n.to_be_bytes()
    }

    /// A delivery row with only what the schema requires. Synthetic: its alert, transition and
    /// digest ids point at no rows, so the history can be built without the engine.
    struct Synthetic {
        id: u128,
        destination: u128,
        seq: i64,
        status: &'static str,
        /// `(alert, n)` for a transition row; `None` for a digest row.
        transition: Option<(u128, i64)>,
        digest: Option<u128>,
    }

    impl Synthetic {
        fn insert(&self, tx: &Transaction<'_>) -> rusqlite::Result<()> {
            let due = matches!(self.status, "pending" | "retrying").then_some(0_i64);
            let leased = self.status == "leased";
            tx.prepare_cached(
                "INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
                     destination_generation, transition_id, alert_id, transition_n, digest_id,
                     seq, priority, status, render_spec, created_at, next_attempt_at,
                     lease_until, claim_token)
                 VALUES (?1, ?2, ?3, 'webhook', 0, ?4, ?5, ?6, ?7, ?8, 1, ?9, '{}', 0, ?10,
                     ?11, ?12)",
            )?
            .execute(params![
                key(TENANT),
                key(self.id),
                key(self.destination),
                self.transition.map(|_| key(self.id)),
                self.transition.map(|(alert, _)| key(alert)),
                self.transition.map(|(_, n)| n),
                self.digest.map(key),
                self.seq,
                self.status,
                due,
                leased.then_some(0_i64),
                leased.then_some(key(u128::MAX)),
            ])?;
            Ok(())
        }
    }

    /// A migrated in-memory database with an active tenant, `history` finished rows at
    /// `DESTINATION`, and then its unfinished rows: four
    /// claimable transition rows, a claimable digest row, a retrying row, an expired lease, and a
    /// correction that waits for an earlier pending transition of its alert.
    fn outbox_with_history(history: u32) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        fill(&mut conn, history);
        conn
    }

    /// Adds the rows [`outbox_with_history`] describes to a migrated database.
    fn fill(conn: &mut Connection, history: u32) {
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 1_000_u128;
        let mut seq = 0_i64;
        let mut add = |destination, status, transition: bool, digest: Option<u128>| {
            next += 1;
            seq += 1;
            Synthetic {
                id: next,
                destination,
                seq,
                status,
                transition: transition.then_some((next, 1)),
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        for row in 0..history {
            let status = FINISHED[usize::try_from(row).unwrap() % FINISHED.len()];
            // Every fourth finished row is a sent digest row.
            let digest = row % 4 == 0;
            add(
                DESTINATION,
                if digest { "sent" } else { status },
                !digest,
                digest.then_some(HISTORY_DIGEST),
            );
        }
        for status in [
            "pending", "pending", "pending", "pending", "retrying", "leased",
        ] {
            add(DESTINATION, status, true, None);
        }
        add(DESTINATION, "pending", false, Some(HISTORY_DIGEST + 1));
        drop(add);
        // A pending first transition and its pending correction: only the first is claimable.
        for (id, n) in [(1, 1), (2, 2)] {
            seq += 1;
            Synthetic {
                id,
                destination: DESTINATION,
                seq,
                status: "pending",
                transition: Some((500, n)),
                digest: None,
            }
            .insert(&tx)
            .unwrap();
        }
        tx.commit().unwrap();
    }

    /// A migrated in-memory database with an active tenant and, at `DESTINATION`, two alerts,
    /// each with `sent` sent transitions and then `digested` members of a sent window. Then the
    /// next transition of the first alert is queued, and the next of the second is a member of a
    /// window whose digest row is queued: two claimable rows, whose dependency checks look at the
    /// earlier digested transitions of their alerts but never at the sent ones.
    fn outbox_with_alert_history(sent: i64, digested: i64) -> Connection {
        const ALERTS: [u128; 2] = [100, 200];
        const SENT_WINDOW: u128 = 300;
        const QUEUED_WINDOW: u128 = 301;
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 10_000_u128;
        let mut add = |status, transition: Option<(u128, i64)>, digest: Option<u128>| {
            next += 1;
            Synthetic {
                id: next,
                destination: DESTINATION,
                seq: i64::try_from(next).unwrap(),
                status,
                transition,
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        add("sent", None, Some(SENT_WINDOW));
        for alert in ALERTS {
            for n in 1..=sent {
                add("sent", Some((alert, n)), None);
            }
            for n in sent + 1..=sent + digested {
                add("digested", Some((alert, n)), Some(SENT_WINDOW));
            }
        }
        let history = sent + digested;
        add("pending", Some((ALERTS[0], history + 1)), None);
        add(
            "digested",
            Some((ALERTS[1], history + 1)),
            Some(QUEUED_WINDOW),
        );
        add("pending", None, Some(QUEUED_WINDOW));
        drop(add);
        tx.commit().unwrap();
        conn
    }

    /// A migrated in-memory database with an active tenant and, at `DESTINATION`, two closed
    /// windows of `members` digested rows each, every member the first transition of an alert of
    /// its own, whose digest rows are unfinished, and a queued transition of another alert. The
    /// first window's digest row is due when `digest_due`; otherwise it is leased, like the second
    /// one's, until long after the claim. The second waits for the first, being later.
    fn outbox_with_windows(members: u32, digest_due: bool) -> Connection {
        const WINDOWS: [u128; 2] = [400, 401];
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 10_000_u128;
        let mut add = |status, transition: Option<(u128, i64)>, digest: Option<u128>| {
            next += 1;
            Synthetic {
                id: next,
                destination: DESTINATION,
                seq: i64::try_from(next).unwrap(),
                status,
                transition,
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        for (window, alerts) in WINDOWS.into_iter().zip([1_000_000_u128, 2_000_000]) {
            for alert in alerts..alerts + u128::from(members) {
                add("digested", Some((alert, 1)), Some(window));
            }
        }
        add("pending", Some((3_000_000, 1)), None);
        add(
            if digest_due { "pending" } else { "leased" },
            None,
            Some(WINDOWS[0]),
        );
        add("leased", None, Some(WINDOWS[1]));
        drop(add);
        tx.execute(
            "UPDATE deliveries SET lease_until = 3600000 WHERE status = 'leased'",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        conn
    }

    /// Pending first transitions in [`outbox_with_backlog`], more than one claim takes.
    const DUE: u32 = 50;

    /// A migrated in-memory database with an active tenant and, at `DESTINATION`, `windows`
    /// closed windows of two members each, then `transitions` retrying rows due only long after
    /// the claim, then [`DUE`] due pending rows. The windows' digest rows are due when
    /// `digests_due`, and otherwise leased until long after the claim; their ids fall as their
    /// `seq` rises, as ids derived through SHA-256 may. Every transition row is the first of an
    /// alert of its own, so only the digest rows wait, each for the ones before it.
    fn outbox_with_backlog(transitions: u32, windows: u32, digests_due: bool) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 10_000_u128;
        let mut add = |status, transition: bool, digest: Option<u128>| {
            next += 1;
            Synthetic {
                id: next,
                destination: DESTINATION,
                seq: i64::try_from(next).unwrap(),
                status,
                transition: transition.then_some((next, 1)),
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        for window in 0..u128::from(windows) {
            let window = 1_000_000 - window;
            add("digested", true, Some(window));
            add("digested", true, Some(window));
            add(
                if digests_due { "pending" } else { "leased" },
                false,
                Some(window),
            );
        }
        for _ in 0..transitions {
            add("retrying", true, None);
        }
        for _ in 0..DUE {
            add("pending", true, None);
        }
        drop(add);
        tx.execute_batch(
            "UPDATE deliveries SET lease_until = 3600000 WHERE status = 'leased';
             UPDATE deliveries SET next_attempt_at = 3600000 WHERE status = 'retrying';",
        )
        .unwrap();
        tx.commit().unwrap();
        conn
    }

    /// A migrated in-memory database with an active tenant and, at `DESTINATION`, `windows`
    /// closed windows of two members each, whose digest rows are leased until long after now, and
    /// `corrections` alerts whose first transition was sent and whose second is retrying, due
    /// only then: corrections, each asking whether its alert waits on an unfinished window.
    fn outbox_with_corrections(corrections: u32, windows: u32) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 10_000_u128;
        let mut add = |status, transition: Option<(u128, i64)>, digest: Option<u128>| {
            next += 1;
            Synthetic {
                id: next,
                destination: DESTINATION,
                seq: i64::try_from(next).unwrap(),
                status,
                transition,
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        for window in 0..u128::from(windows) {
            let window = 1_000_000 - window;
            add("digested", Some((window * 10, 1)), Some(window));
            add("digested", Some((window * 10 + 1, 1)), Some(window));
            add("leased", None, Some(window));
        }
        for alert in 0..u128::from(corrections) {
            let alert = 100_000_000 + alert;
            add("sent", Some((alert, 1)), None);
            add("retrying", Some((alert, 2)), None);
        }
        drop(add);
        tx.execute_batch(
            "UPDATE deliveries SET lease_until = 3600000 WHERE status = 'leased';
             UPDATE deliveries SET next_attempt_at = 3600000 WHERE status = 'retrying';",
        )
        .unwrap();
        tx.commit().unwrap();
        conn
    }

    /// A migrated in-memory database with an active tenant and, at `DESTINATION`, `alerts`
    /// alerts, each with `digested` transitions digested into a sent window and then a chain of
    /// `chained` due transitions, each but the first waiting for the one before it.
    fn outbox_with_chains(alerts: u32, digested: i64, chained: i64) -> Connection {
        const SENT_WINDOW: u128 = 300;
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 10_000_u128;
        let mut add = |status, transition: Option<(u128, i64)>, digest: Option<u128>| {
            next += 1;
            Synthetic {
                id: next,
                destination: DESTINATION,
                seq: i64::try_from(next).unwrap(),
                status,
                transition,
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        add("sent", None, Some(SENT_WINDOW));
        for alert in 0..u128::from(alerts) {
            let alert = 100_000_000 + alert;
            for n in 1..=digested {
                add("digested", Some((alert, n)), Some(SENT_WINDOW));
            }
            for n in digested + 1..=digested + chained {
                add("pending", Some((alert, n)), None);
            }
        }
        drop(add);
        tx.commit().unwrap();
        conn
    }

    /// The row [`outbox_with_sent_windows`] leaves to claim behind its alert's digested history.
    #[derive(Clone, Copy, Debug)]
    enum Claimable {
        /// The alert's next transition, queued.
        Correction,
        /// The digest row of a queued window whose only member is the alert's next transition.
        Digest,
    }

    /// A migrated in-memory database with an active tenant and, at `DESTINATION`, an alert with
    /// `digested` transitions, every one the only member of a window of its own whose digest row
    /// was sent, then `claimable`, the one claimable row. After it come `others` windows of one
    /// first transition each, whose digest rows are leased until long after now: unfinished digest
    /// rows the claim does not take, none of which holds the claimable row back.
    fn outbox_with_sent_windows(claimable: Claimable, digested: i64, others: u32) -> Connection {
        const ALERT: u128 = 100;
        const QUEUED_WINDOW: u128 = 301;
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        // The synthetic rows reference no alerts, transitions or digests.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        let mut next = 10_000_u128;
        let mut add = |status, transition: Option<(u128, i64)>, digest: Option<u128>| {
            next += 1;
            Synthetic {
                id: next,
                destination: DESTINATION,
                seq: i64::try_from(next).unwrap(),
                status,
                transition,
                digest,
            }
            .insert(&tx)
            .unwrap();
        };
        for n in 1..=digested {
            let window = 1_000_000 + u128::try_from(n).unwrap();
            add("digested", Some((ALERT, n)), Some(window));
            add("sent", None, Some(window));
        }
        let following = Some((ALERT, digested + 1));
        match claimable {
            Claimable::Correction => add("pending", following, None),
            Claimable::Digest => {
                add("digested", following, Some(QUEUED_WINDOW));
                add("pending", None, Some(QUEUED_WINDOW));
            }
        }
        for other in 0..u128::from(others) {
            let window = 2_000_000 + other;
            add("digested", Some((window, 1)), Some(window));
            add("leased", None, Some(window));
        }
        drop(add);
        tx.execute(
            "UPDATE deliveries SET lease_until = 3600000 WHERE status = 'leased'",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        conn
    }

    /// One digest row per entry of `seqs`, each of its own window with one member of an alert of
    /// its own, all due: the rows a claim takes.
    fn claimed_digests(seqs: &[i64]) -> usize {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS, T0).unwrap();
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
            [key(TENANT)],
        )
        .unwrap();
        for (window, seq) in (0_u128..).zip(seqs) {
            let member = Synthetic {
                id: 100 + window,
                destination: DESTINATION,
                seq: seq - 1,
                status: "digested",
                transition: Some((1_000 + window, 1)),
                digest: Some(500 + window),
            };
            member.insert(&tx).unwrap();
            Synthetic {
                id: 200 + window,
                seq: *seq,
                status: "pending",
                transition: None,
                ..member
            }
            .insert(&tx)
            .unwrap();
        }
        tx.commit().unwrap();
        claim_cost(&mut conn).0
    }

    /// The SQLite VM steps of `next_due` at `DESTINATION`, which must find a due time.
    fn next_due_cost(conn: &Connection) -> i32 {
        let mut next_due = conn.prepare(&next_due_sql()).unwrap();
        let due = next_due
            .query_row(
                named_params! {
                    ":tenant": key(TENANT),
                    ":destination": key(DESTINATION),
                    ":now": i64::MAX,
                },
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap();
        assert!(due.is_some());
        next_due.get_status(StatementStatus::VmStep)
    }

    /// The rows one claim at `DESTINATION` leases, and the SQLite VM steps it took.
    fn claim_cost(conn: &mut Connection) -> (usize, i32) {
        let tx = conn.transaction().unwrap();
        let mut claim = tx.prepare(&claim_sql()).unwrap();
        let leased = claim
            .query_map(
                named_params! {
                    ":tenant": key(TENANT),
                    ":destination": key(DESTINATION),
                    ":now": 1_i64,
                    ":token": key(7),
                    ":until": 60_000_i64,
                    ":max": MAX,
                },
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .len();
        let steps = claim.get_status(StatementStatus::VmStep);
        drop(claim);
        tx.rollback().unwrap();
        (leased, steps)
    }

    /// The details of `sql`'s query plan, one line per step.
    fn plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut explain = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let mut rows = explain.raw_query();
        let mut details = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            details.push(row.get::<_, String>(3).unwrap());
        }
        details
    }

    /// What a plan must search each outbox alias by: the destination's rows (`d`) among its
    /// unfinished rows, an alert's earlier unfinished transitions (`p`) or digested ones (`m`,
    /// `o`), a window's digest row by key (`g`), earlier unfinished digest rows by `seq` (`q`),
    /// and the claimed digest's members (`m`).
    const SEARCHES: [(&str, &[&str]); 6] = [
        (
            "d",
            &[
                "deliveries_unsent (tenant_id=? AND destination_id=?)",
                "deliveries_claim (tenant_id=? AND destination_id=? AND status=?)",
            ],
        ),
        (
            "p",
            &["deliveries_unsent_alert (alert_id=? AND destination_id=? AND transition_n<?)"],
        ),
        ("g", &["deliveries_digest (digest_id=? AND alert_id=?)"]),
        (
            "q",
            &["deliveries_unsent_digests (tenant_id=? AND destination_id=? AND seq<?)"],
        ),
        (
            "m",
            &[
                "deliveries_digested_alert (alert_id=? AND destination_id=? AND transition_n<?)",
                "deliveries_digest (digest_id=?)",
            ],
        ),
        (
            "o",
            &["deliveries_digested_alert (alert_id=? AND destination_id=? AND transition_n<?)"],
        ),
    ];

    /// Asserts the plan searches every outbox alias of [`CLAIMABLE`], each only by one of its
    /// [`SEARCHES`], and scans no table.
    fn assert_walks_unsent_rows_only(details: &[String]) {
        let shown = details.join("\n");
        for (alias, allowed) in SEARCHES {
            let prefix = format!("SEARCH {alias} USING INDEX ");
            let covering = format!("SEARCH {alias} USING COVERING INDEX ");
            let searches: Vec<&str> = details
                .iter()
                .filter_map(|line| {
                    line.strip_prefix(&prefix)
                        .or_else(|| line.strip_prefix(&covering))
                })
                .collect();
            assert!(
                !searches.is_empty(),
                "{alias} is not searched by index:\n{shown}"
            );
            for search in &searches {
                assert!(
                    allowed.contains(search),
                    "{alias} is searched by {search}:\n{shown}"
                );
            }
        }
        assert!(
            !details.iter().any(|line| line.starts_with("SCAN ")),
            "the plan scans a table:\n{shown}"
        );
    }

    #[test]
    fn the_claim_walks_only_unfinished_rows() {
        let conn = outbox_with_history(0);
        let details = plan(&conn, &claim_sql());
        assert_walks_unsent_rows_only(&details);
        assert!(
            details
                .iter()
                .any(|line| line.starts_with("SEARCH d USING INDEX deliveries_unsent (")),
            "the claim does not take its rows in deliveries_unsent's order:\n{}",
            details.join("\n")
        );
        assert!(
            !details.iter().any(|line| line.contains("TEMP B-TREE")),
            "the claim sorts its candidates:\n{}",
            details.join("\n")
        );
    }

    #[test]
    fn next_due_walks_only_unfinished_rows() {
        let conn = outbox_with_history(0);
        assert_walks_unsent_rows_only(&plan(&conn, &next_due_sql()));
    }

    #[test]
    fn a_claim_costs_the_same_after_100k_sent_rows() {
        let (fresh_leased, fresh_steps) = claim_cost(&mut outbox_with_history(0));
        let (leased, steps) = claim_cost(&mut outbox_with_history(100_000));
        // Four transition rows, the digest row, the retrying row, the expired lease and the first
        // of the two pending transitions of one alert.
        assert_eq!(fresh_leased, 8);
        assert_eq!(leased, fresh_leased);
        assert!(
            (0..=fresh_steps + fresh_steps / 2).contains(&steps),
            "{steps} VM steps after 100,000 finished rows, {fresh_steps} with none"
        );
    }

    #[test]
    fn a_claim_grows_only_with_the_digested_transitions_of_its_alerts() {
        // Small enough that SQLite's 32-bit step counter cannot wrap even on a walk that grows
        // with the square of the history.
        let claim = |sent, digested| {
            let (leased, steps) = claim_cost(&mut outbox_with_alert_history(sent, digested));
            assert_eq!(leased, 2);
            steps
        };
        let (fresh, sent) = (claim(0, 0), claim(2_000, 0));
        assert!(
            (0..=fresh + fresh / 2).contains(&sent),
            "{sent} VM steps after 2,000 sent transitions of each alert, {fresh} with none"
        );
        assert_linear(
            claim(0, 1_000),
            claim(0, 2_000),
            "digested transitions of each alert",
        );
    }

    /// Asserts `larger`, the steps at twice the size of `smaller`'s, grew at most linearly (a
    /// walk that grows with the square of the size would about quadruple).
    fn assert_linear(smaller: i32, larger: i32, what: &str) {
        assert!(
            (0..=smaller * 2).contains(&larger),
            "{what}: {larger} VM steps at 2,000, {smaller} at 1,000"
        );
    }

    #[test]
    fn a_claim_of_a_digest_grows_at_most_linearly_with_the_windows() {
        let (smaller_leased, smaller) = claim_cost(&mut outbox_with_windows(1_000, true));
        let (larger_leased, larger) = claim_cost(&mut outbox_with_windows(2_000, true));
        // The first window's digest row and the transition.
        assert_eq!((smaller_leased, larger_leased), (2, 2));
        assert_linear(smaller, larger, "a claim");
    }

    #[test]
    fn a_claim_of_a_transition_costs_the_same_beside_large_windows() {
        let (fresh_leased, fresh) = claim_cost(&mut outbox_with_windows(0, false));
        let (leased, steps) = claim_cost(&mut outbox_with_windows(2_000, false));
        assert_eq!((fresh_leased, leased), (1, 1));
        assert!(
            (0..=fresh + fresh / 2).contains(&steps),
            "{steps} VM steps beside windows of 2,000 members, {fresh} beside empty ones"
        );
    }

    #[test]
    fn next_due_grows_at_most_linearly_with_the_windows() {
        let smaller = next_due_cost(&outbox_with_windows(1_000, false));
        let larger = next_due_cost(&outbox_with_windows(2_000, false));
        assert_linear(smaller, larger, "next_due");
    }

    /// The costs at `(transitions, windows)` of 100 or 5,000 transitions and 2 or 200 windows.
    fn backlog_costs(cost: impl Fn(u32, u32) -> i32) -> [[i32; 2]; 2] {
        [100, 5_000].map(|transitions| [2, 200].map(|windows| cost(transitions, windows)))
    }

    /// Asserts the cost of many transitions beside many windows is about the sum of what each
    /// adds alone, not their product.
    fn assert_additive([[few, windows], [transitions, both]]: [[i32; 2]; 2], what: &str) {
        assert!(
            (0..=(windows + transitions) + (windows + transitions) / 10).contains(&both),
            "{what}: {both} VM steps for 5,000 transitions beside 200 windows, {transitions} beside \
             2 windows, {windows} for 100 transitions beside 200 windows, {few} for 100 beside 2"
        );
    }

    #[test]
    fn next_due_costs_the_sum_of_transitions_and_windows() {
        let costs = backlog_costs(|transitions, windows| {
            next_due_cost(&outbox_with_backlog(transitions, windows, false))
        });
        assert_additive(costs, "next_due");
    }

    #[test]
    fn a_claim_costs_the_sum_of_transitions_and_windows() {
        let costs = backlog_costs(|transitions, windows| {
            let (leased, steps) = claim_cost(&mut outbox_with_backlog(transitions, windows, false));
            assert_eq!(leased, usize::try_from(MAX).unwrap());
            steps
        });
        assert_additive(costs, "a claim");
        // The windows' digest rows are not due, so each costs the claim a step past it, never
        // a search per candidate.
        for [narrow, wide] in costs {
            assert!(
                (0..=narrow + 198 * 20).contains(&wide),
                "a claim: {wide} VM steps beside 200 windows, {narrow} beside 2"
            );
        }
    }

    #[test]
    fn the_earlier_digest_check_grows_linearly_with_unfinished_digests() {
        let next_due =
            [20, 400].map(|windows| next_due_cost(&outbox_with_backlog(0, windows, false)));
        let claim = [20, 400].map(|windows| {
            let (leased, steps) = claim_cost(&mut outbox_with_backlog(0, windows, true));
            // The first digest row, and transitions up to the claim's limit.
            assert_eq!(leased, usize::try_from(MAX).unwrap());
            steps
        });
        for (what, [smaller, larger]) in [("next_due", next_due), ("a claim", claim)] {
            // Twenty times the digest rows: about twenty times the steps if linear, four hundred
            // if every digest row searched the ones before it.
            assert!(
                (0..=smaller * 21).contains(&larger),
                "{what}: {larger} VM steps beside 400 unfinished digest rows, {smaller} beside 20"
            );
        }
    }

    #[test]
    fn next_due_grows_linearly_with_corrections_and_not_with_windows() {
        let cost =
            |corrections, windows| next_due_cost(&outbox_with_corrections(corrections, windows));
        let (few, many, narrow) = (cost(2_000, 288), cost(20_000, 288), cost(20_000, 2));
        assert!(
            (0..=few * 10 + few / 2).contains(&many),
            "{many} VM steps for 20,000 corrections beside 288 windows, {few} for 2,000"
        );
        assert!(
            (0..=narrow + narrow / 10).contains(&many),
            "{many} VM steps for 20,000 corrections beside 288 windows, {narrow} beside 2"
        );
    }

    #[test]
    fn a_digest_waits_for_another_unfinished_window_holding_an_earlier_transition() {
        const ALERT: u128 = 100;
        const EARLIER: u128 = 500;
        const LATER: u128 = 501;
        // The earlier window's digest row has the later seq, so the wait on earlier digest rows
        // does not hold the later one back: only the check on its members' alerts does.
        let claimed = |earlier_status| {
            let mut conn = Connection::open_in_memory().unwrap();
            migrate(&mut conn, MIGRATIONS, T0).unwrap();
            conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
                [key(TENANT)],
            )
            .unwrap();
            for (id, seq, status, transition, digest) in [
                (1, 10, "digested", Some((ALERT, 1)), EARLIER),
                (2, 11, "digested", Some((ALERT, 2)), LATER),
                (3, 12, "pending", None, LATER),
                (4, 20, earlier_status, None, EARLIER),
            ] {
                Synthetic {
                    id,
                    destination: DESTINATION,
                    seq,
                    status,
                    transition,
                    digest: Some(digest),
                }
                .insert(&tx)
                .unwrap();
            }
            tx.execute(
                "UPDATE deliveries SET lease_until = 3600000 WHERE status = 'leased'",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
            claim_cost(&mut conn).0
        };
        assert_eq!(claimed("leased"), 0, "the earlier window is unfinished");
        assert_eq!(claimed("sent"), 1, "the earlier window is sent");
    }

    /// The VM steps of a claim and of `next_due` in [`outbox_with_sent_windows`].
    fn sent_windows_costs(claimable: Claimable, digested: i64, others: u32) -> [i32; 2] {
        let mut conn = outbox_with_sent_windows(claimable, digested, others);
        let next_due = next_due_cost(&conn);
        let (leased, claim) = claim_cost(&mut conn);
        assert_eq!(
            leased, 1,
            "{claimable:?} behind {digested}, beside {others}"
        );
        [claim, next_due]
    }

    #[test]
    fn the_digested_history_is_not_walked_while_no_other_digest_row_is_unfinished() {
        for claimable in [Claimable::Correction, Claimable::Digest] {
            // One digested transition, so the claimable row is a later transition there too.
            let [fresh, smaller, larger] =
                [1, 1_000, 2_000].map(|digested| sent_windows_costs(claimable, digested, 0));
            for (what, at) in [("a claim", 0), ("next_due", 1)] {
                assert!(
                    (0..=fresh[at] + fresh[at] / 10).contains(&larger[at]),
                    "{what} of a {claimable:?}: {} VM steps behind 2,000 digested transitions, \
                     {} behind 1,000, {} behind one",
                    larger[at],
                    smaller[at],
                    fresh[at]
                );
            }
        }
    }

    #[test]
    fn the_digested_history_costs_the_sum_beside_other_unfinished_digest_rows() {
        for claimable in [Claimable::Correction, Claimable::Digest] {
            let [smaller, larger] =
                [1_000, 2_000].map(|digested| sent_windows_costs(claimable, digested, 1));
            let [rows, both] =
                [0, 1_000].map(|digested| sent_windows_costs(claimable, digested, 50));
            for (what, at) in [("a claim", 0), ("next_due", 1)] {
                assert_linear(smaller[at], larger[at], what);
                // The history is walked once, not once per other unfinished digest row.
                let sum = smaller[at] + rows[at];
                assert!(
                    (0..=sum + sum / 10).contains(&both[at]),
                    "{what} of a {claimable:?}: {} VM steps behind 1,000 digested transitions \
                     beside 50 unfinished digest rows, {} beside one, {} behind none",
                    both[at],
                    smaller[at],
                    rows[at]
                );
            }
        }
    }

    #[test]
    fn a_correction_waits_for_its_alerts_window_when_that_digest_row_is_the_only_unfinished_one() {
        const ALERT: u128 = 100;
        const WINDOW: u128 = 500;
        let claimed = |window_status| {
            let mut conn = Connection::open_in_memory().unwrap();
            migrate(&mut conn, MIGRATIONS, T0).unwrap();
            conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO tenants (id, slug, status, created_at) VALUES (?1, 'a', 'active', 0)",
                [key(TENANT)],
            )
            .unwrap();
            for (id, seq, status, transition, digest) in [
                (1, 10, "digested", Some((ALERT, 1)), Some(WINDOW)),
                (2, 11, window_status, None, Some(WINDOW)),
                (3, 12, "pending", Some((ALERT, 2)), None),
            ] {
                Synthetic {
                    id,
                    destination: DESTINATION,
                    seq,
                    status,
                    transition,
                    digest,
                }
                .insert(&tx)
                .unwrap();
            }
            tx.execute(
                "UPDATE deliveries SET lease_until = 3600000 WHERE status = 'leased'",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
            claim_cost(&mut conn).0
        };
        assert_eq!(
            claimed("leased"),
            0,
            "the window's digest row is unfinished"
        );
        assert_eq!(claimed("sent"), 1, "the window's digest row is sent");
    }

    #[test]
    fn the_digested_history_checks_first_probe_the_unfinished_digest_rows() {
        let conn = outbox_with_history(0);
        for (what, sql) in [("the claim", claim_sql()), ("next_due", next_due_sql())] {
            let details = plan(&conn, &sql);
            // The probe opens its subquery, ahead of the member walk.
            let probes = details
                .windows(2)
                .filter(|pair| {
                    pair[0].starts_with("CORRELATED SCALAR SUBQUERY ")
                        && pair[1]
                            == "SEARCH u EXISTS USING INDEX deliveries_unsent_digests \
                                (tenant_id=? AND destination_id=?)"
                })
                .count();
            assert_eq!(
                probes,
                2,
                "{what} does not probe deliveries_unsent_digests once per digested history \
                 check:\n{}",
                details.join("\n")
            );
        }
    }

    #[test]
    fn chained_corrections_do_not_walk_their_alerts_digested_history() {
        // Only each chain's first transition walks its alert's digested history; the rest find
        // the unfinished transition before them first.
        let next_due =
            |digested, chained| next_due_cost(&outbox_with_chains(30, digested, chained));
        let claim =
            |digested, chained| claim_cost(&mut outbox_with_chains(30, digested, chained)).1;
        for (what, cost) in [
            ("next_due", &next_due as &dyn Fn(i64, i64) -> i32),
            ("a claim", &claim),
        ] {
            let (chains, history, both) = (cost(0, 240), cost(480, 1), cost(480, 240));
            assert!(
                (0..=(chains + history) + (chains + history) / 10).contains(&both),
                "{what}: {both} VM steps for chains of 240 behind 480 digested transitions, \
                 {chains} with no history, {history} for chains of 1"
            );
        }
    }

    /// `conn` with one more window at `DESTINATION`, of one first transition of an alert of its
    /// own, whose digest row is leased until long after the claim: an unfinished digest row that
    /// holds nothing back but lets the digested-history checks walk.
    fn with_unrelated_leased_digest(mut conn: Connection) -> Connection {
        const WINDOW: u128 = 900_000_000;
        let tx = conn.transaction().unwrap();
        for (id, transition) in [(WINDOW + 1, Some((WINDOW, 1))), (WINDOW + 2, None)] {
            Synthetic {
                id,
                destination: DESTINATION,
                seq: i64::try_from(id).unwrap(),
                status: if transition.is_some() {
                    "digested"
                } else {
                    "leased"
                },
                transition,
                digest: Some(WINDOW),
            }
            .insert(&tx)
            .unwrap();
        }
        tx.execute(
            "UPDATE deliveries SET lease_until = 3600000 WHERE id = ?1",
            [key(WINDOW + 2)],
        )
        .unwrap();
        tx.commit().unwrap();
        conn
    }

    #[test]
    fn chained_corrections_do_not_walk_their_alerts_digested_history_beside_an_unfinished_digest() {
        // As above, with the history walks running: only each chain's first transition walks.
        let chains = |digested, chained| {
            with_unrelated_leased_digest(outbox_with_chains(30, digested, chained))
        };
        let next_due = |digested, chained| next_due_cost(&chains(digested, chained));
        let claim = |digested, chained| claim_cost(&mut chains(digested, chained)).1;
        for (what, cost) in [
            ("next_due", &next_due as &dyn Fn(i64, i64) -> i32),
            ("a claim", &claim),
        ] {
            let (chains, history, both) = (cost(0, 240), cost(480, 1), cost(480, 240));
            assert!(
                (0..=(chains + history) + (chains + history) / 10).contains(&both),
                "{what}: {both} VM steps for chains of 240 behind 480 digested transitions \
                 beside a leased digest row, {chains} with no history, {history} for chains of 1"
            );
        }
    }

    #[test]
    fn a_digest_row_waits_for_an_earlier_unfinished_digest_row_only() {
        assert_eq!(claimed_digests(&[10, 20]), 1, "the later digest row waits");
        assert_eq!(
            claimed_digests(&[10, 10]),
            2,
            "digest rows of one seq wait for neither"
        );
    }

    #[test]
    fn first_transitions_skip_every_dependency_search() {
        // The bundled SQLite (3.54.1) counts 247,628 steps for the first and 14,249 for the
        // second. With any one `transition_n > 1` guard removed, the checks it guards search an
        // index instead: 282,986 or more for the first, 21,249 for the second.
        let transitions = next_due_cost(&outbox_with_backlog(5_000, 2, false));
        assert!(
            (0..=262_000).contains(&transitions),
            "{transitions} VM steps for 5,050 first transitions"
        );
        let members = next_due_cost(&outbox_with_windows(1_000, false));
        assert!(
            (0..=17_500).contains(&members),
            "{members} VM steps for two digest rows of 1,000 first transitions each"
        );
    }

    #[test]
    fn migration_0018_indexes_the_unfinished_rows_of_a_database_at_the_previous_version() {
        let previous: Vec<Migration> = MIGRATIONS
            .iter()
            .copied()
            .filter(|migration| migration.version < 18)
            .collect();
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &previous, T0).unwrap();
        fill(&mut conn, 40);

        let through_18: Vec<Migration> = MIGRATIONS
            .iter()
            .copied()
            .filter(|migration| migration.version <= 18)
            .collect();
        assert_eq!(migrate(&mut conn, &through_18, T0).unwrap(), [18]);
        let indexed: i64 = conn
            .query_row(
                "SELECT count(*) FROM deliveries INDEXED BY deliveries_unsent
                 WHERE tenant_id = ?1 AND destination_id = ?2
                   AND status IN ('pending', 'retrying', 'leased')",
                params![key(TENANT), key(DESTINATION)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            indexed, 9,
            "the rows written before the migration are indexed"
        );
        assert_eq!(claim_cost(&mut conn).0, 8);
    }
}
