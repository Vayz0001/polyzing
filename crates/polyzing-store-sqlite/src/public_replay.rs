//! Stored public rows for dry runs (A §6.8, U48): the public facts of a window that the tenant's
//! own interest selects, read on the web's read connections under their 2 s time limit.
//!
//! `public_events` is global: a row is stored because some tenant follows a wallet in it, or
//! because some alert references it. A tenant sees a row only when its own wallet lists follow
//! the leg's wallet, or one of its own alerts references the fact, so it never learns what
//! another tenant follows. Only the fact types whose stored payload carries every field the
//! evaluator reads are replayed: trade legs and listed markets. The `position_changed` payload
//! leaves out the fill and costs, and `market_lifecycle` leaves out the tags, so replaying them
//! would decide those rules on fields that read as unknown.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{EventId, TenantId};
use polyzing_store::error::StoreResult;
use polyzing_store::events::StoredPublicEvent;
use rusqlite::params;

use crate::batch::col;
use crate::store::SqliteStore;
use crate::tenancy::tenant_key;

/// A window's public rows as one tenant may see them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicReplayRows {
    /// The rows, oldest first by `occurred_at`, then id.
    pub rows: Vec<StoredPublicEvent>,
    /// More rows of the window were left out at the limit.
    pub truncated: bool,
    /// The tenant follows at least one wallet, so the legs of its followed wallets are stored.
    pub follows_wallets: bool,
}

impl SqliteStore {
    /// The stored `trade_leg` and `market_listed` rows that occurred in `[from, to)` and that
    /// `tenant`'s own wallet lists or alerts select, at most `limit` (see the module docs).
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
                let key = tenant_key(tenant);
                // Facts reach the engine at or after they occur, so the observed_at index bounds
                // the scan from below.
                let mut statement = tx.prepare_cached(
                    "SELECT p.id, p.fact_key, p.revision, p.kind, p.occurred_at, p.observed_at,
                         p.payload_json, p.content_hash
                     FROM public_events p
                     WHERE p.observed_at >= ?2 AND p.occurred_at >= ?2 AND p.occurred_at < ?3
                       AND p.kind IN ('trade_leg', 'market_listed')
                       AND (
                         EXISTS (SELECT 1 FROM alerts a
                                 WHERE a.tenant_id = ?1 AND a.fact_key = p.fact_key)
                         OR (p.kind = 'trade_leg' AND EXISTS (
                           SELECT 1 FROM list_members m
                           JOIN lists l ON l.tenant_id = m.tenant_id AND l.id = m.list_id
                           WHERE m.tenant_id = ?1 AND l.kind = 'wallets'
                             AND m.item = json_extract(p.payload_json, '$.payload.wallet')))
                       )
                     ORDER BY p.occurred_at, p.id
                     LIMIT ?4",
                )?;
                let mut rows = statement
                    .query_map(
                        params![
                            key,
                            from.as_millis(),
                            to.as_millis(),
                            i64::from(limit.get()) + 1
                        ],
                        |row| {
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
                        },
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let cap = usize::try_from(limit.get()).unwrap_or(usize::MAX);
                let truncated = rows.len() > cap;
                rows.truncate(cap);
                let follows_wallets: bool = tx
                    .prepare_cached(
                        "SELECT EXISTS (SELECT 1 FROM list_members m
                             JOIN lists l ON l.tenant_id = m.tenant_id AND l.id = m.list_id
                             WHERE m.tenant_id = ?1 AND l.kind = 'wallets')",
                    )?
                    .query_row(params![key], |row| row.get(0))?;
                Ok(PublicReplayRows {
                    rows,
                    truncated,
                    follows_wallets,
                })
            })
            .await
    }
}
