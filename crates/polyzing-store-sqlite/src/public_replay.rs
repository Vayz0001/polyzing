//! Stored public rows a tenant may read (A §6.8, U48): dry runs and explain, read on the web's
//! read connections under their 2 s time limit.
//!
//! `public_events` is global: a row is stored because some tenant follows a wallet in it, or
//! because some alert references it. Current list membership cannot prove that a tenant was
//! interested when a row was stored (`list_members` keeps no history), and a fact may have
//! several stored contents (migration 0016). So a tenant reads a row only when one of its own
//! alert transitions names that exact row by id. A suppression names only its fact, not the
//! row, so it never grants a read. This is fail-safe: a tenant never learns from these reads
//! what another tenant follows, at the price of seeing only public events its own rules already
//! recorded.
//!
//! Only the fact types whose stored payload carries every field the evaluator reads are
//! replayed: trade legs and listed markets. The `position_changed` payload leaves out the fill
//! and costs, and `market_lifecycle` leaves out the tags, so replaying them would decide rules
//! on fields that read as unknown. A recorded decision needs no replay, so
//! [`SqliteStore::public_record`] answers for any fact type.
//!
//! A window's rows come in the order the engine decided them for the tenant: by the `seq` of
//! the tenant's first transition naming each row. The writer assigns `seq` in commit order and
//! the engine decides a batch's items in order, so that is the order the tenant's rules met the
//! rows. Never the row's own rowid: a row is stored once for every tenant, so an alert of another
//! tenant can have stored it long before this tenant's rules met it (a fact retracted and seen
//! again with the same content names its first row). Never `observed_at` either, a source's
//! timestamp that a later-observed event can carry while reaching the engine first, nor the
//! event id, which is random within a millisecond. Window reads start from the tenant's own
//! transitions, so other tenants' rows never cost them time.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{EventId, RuleId, TenantId, TransitionId};
use polyzing_core::seams::PublicRecord;
use polyzing_store::error::StoreResult;
use polyzing_store::events::StoredPublicEvent;
use rusqlite::{OptionalExtension, Row, params};

use crate::batch::col;
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;

/// The columns [`stored`] reads, from `public_events p`.
const COLUMNS: &str = "p.id, p.fact_key, p.revision, p.kind, p.occurred_at, p.observed_at, \
                       p.payload_json, p.content_hash";

/// The fact types that replay.
const REPLAYABLE: &str = "p.kind IN ('trade_leg', 'market_listed')";

/// The condition that the tenant (`?1`) recorded the row `p`, for a scan: driven from the
/// tenant's own transitions.
const NAMED: &str = "p.id IN (SELECT t.event_id FROM alert_transitions t \
                             WHERE t.tenant_id = ?1 AND t.event_id IS NOT NULL)";

/// The condition that the tenant (`?1`) recorded the row `p`, for rows found by key: one
/// lookup of the row's transitions.
const RECORDED: &str = "EXISTS (SELECT 1 FROM alert_transitions t \
                                WHERE t.event_id = p.id AND t.tenant_id = ?1)";

/// Each row the tenant (`?1`) recorded, as `first(event_id, seq)`: the `seq` of the tenant's
/// first transition naming it.
const FIRST_NAMED: &str = "(SELECT t.event_id, MIN(t.seq) AS seq FROM alert_transitions t \
                            WHERE t.tenant_id = ?1 AND t.event_id IS NOT NULL \
                            GROUP BY t.event_id) first";

/// The order the engine decided the tenant's rows in; `seq` is unique, the rowid only makes the
/// order total on its face.
const DECISION_ORDER: &str = "first.seq, p.rowid";

/// A window's public rows as one tenant may read them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicReplayRows {
    /// The rows, in the order the engine decided them for the tenant (see the module docs).
    pub rows: Vec<StoredPublicEvent>,
    /// More rows of the window were left out at the limit.
    pub truncated: bool,
    /// Every fact type among the tenant's rows of the whole window, page or not, once each.
    pub kinds: Vec<String>,
}

impl SqliteStore {
    /// The rows `tenant` recorded (see the module docs) that occurred in `[from, to)`, at most
    /// `limit`, and the fact types of all of them.
    ///
    /// # Errors
    ///
    /// `StoreError::TimedOut` past the read connections' time limit, and any other store error.
    pub async fn public_replay_rows(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<PublicReplayRows> {
        self.reads()
            .with(move |tx| {
                let window = params![
                    tenant_key(tenant),
                    from.as_millis(),
                    to.as_millis(),
                    i64::from(limit.get()) + 1
                ];
                let mut rows = tx
                    .prepare_cached(&format!(
                        "SELECT {COLUMNS} FROM {FIRST_NAMED}
                         JOIN public_events p ON p.id = first.event_id
                         WHERE {REPLAYABLE} AND p.occurred_at >= ?2 AND p.occurred_at < ?3
                         ORDER BY {DECISION_ORDER} LIMIT ?4"
                    ))?
                    .query_map(window, stored)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let cap = usize::try_from(limit.get()).unwrap_or(usize::MAX);
                let truncated = rows.len() > cap;
                rows.truncate(cap);
                let kinds = tx
                    .prepare_cached(&format!(
                        "SELECT DISTINCT p.kind FROM public_events p
                         WHERE {NAMED} AND {REPLAYABLE}
                           AND p.occurred_at >= ?2 AND p.occurred_at < ?3"
                    ))?
                    .query_map(
                        params![tenant_key(tenant), from.as_millis(), to.as_millis()],
                        |row| row.get(0),
                    )?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                Ok(PublicReplayRows {
                    rows,
                    truncated,
                    kinds,
                })
            })
            .await
    }

    /// The row `id` when `tenant` recorded it (see the module docs), else `None`.
    ///
    /// # Errors
    ///
    /// `StoreError::TimedOut` past the read connections' time limit, and any other store error.
    pub async fn public_event_recorded(
        &self,
        tenant: TenantId,
        id: EventId,
    ) -> StoreResult<Option<StoredPublicEvent>> {
        self.reads()
            .with(move |tx| {
                tx.prepare_cached(&format!(
                    "SELECT {COLUMNS} FROM public_events p
                     WHERE p.id = ?2 AND {REPLAYABLE} AND {RECORDED}"
                ))?
                .query_row(params![tenant_key(tenant), id.as_uuid().as_bytes()], stored)
                .optional()
            })
            .await
    }

    /// The fact of the row `id` and the transitions of `rule`'s alert that name that row, when
    /// `tenant` recorded it (see the module docs), whatever its fact type; else `None`.
    ///
    /// # Errors
    ///
    /// `StoreError::TimedOut` past the read connections' time limit, and any other store error.
    pub async fn public_record(
        &self,
        tenant: TenantId,
        rule: RuleId,
        id: EventId,
    ) -> StoreResult<Option<PublicRecord>> {
        self.reads()
            .with(move |tx| {
                let tenant = tenant_key(tenant);
                let id = id.as_uuid().as_bytes().to_vec();
                let Some(fact_key) = tx
                    .prepare_cached(&format!(
                        "SELECT p.fact_key FROM public_events p WHERE p.id = ?2 AND {RECORDED}"
                    ))?
                    .query_row(params![tenant, id], |row| col::parsed(row, 0))
                    .optional()?
                else {
                    return Ok(None);
                };
                let transitions = tx
                    .prepare_cached(
                        "SELECT t.id FROM alert_transitions t JOIN alerts a ON a.id = t.alert_id
                         WHERE t.event_id = ?2 AND t.tenant_id = ?1 AND a.rule_id = ?3
                         ORDER BY t.n",
                    )?
                    .query_map(params![tenant, id, rule.as_uuid().as_bytes()], |row| {
                        Ok(TransitionId::from_uuid(col::uuid(row, 0)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(Some(PublicRecord {
                    fact_key,
                    transitions,
                }))
            })
            .await
    }
}

/// A row of [`COLUMNS`].
fn stored(row: &Row<'_>) -> rusqlite::Result<StoredPublicEvent> {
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
}
