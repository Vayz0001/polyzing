//! The market catalogue, token map and source cursors on SQLite (migration 0005): `MarketStore`
//! and `SourceCursors` on `SqliteStore`, and `write_source_cursor`, the transaction function
//! `commit_batch` calls. Every row is global: nothing here reads or writes a tenant.
//!
//! Frozen by U2C: the signature of `write_source_cursor`.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::kinds::MarketStageKind;
use polyzing_core::ids::{BlockNumber, ConditionId, ProtocolVersion, TokenId, Wallet};
use polyzing_core::seams::{
    ChainFilter, CursorKey, GammaOrder, MarketHit, MarketQuery, MarketSlug, OutcomeHit,
    SourceCursor, TradeFeed,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::markets::{CatalogueMarket, MarketStore, SourceCursors, TokenEntry};
use rusqlite::{Row, Transaction, params};
use serde_json::{Value, json};

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, Query, UnknownName};
use crate::store::{SqliteStore, store_error};
use crate::writer::WriteLane;

const MARKET_COLUMNS: &str = "condition_id, question, slug, outcomes_json, tags_json, end_date, \
     protocol, closed, updated_at";
const TOKEN_COLUMNS: &str =
    "token_id, condition_id, outcome, outcome_index, protocol, question, slug";
const CURSOR_COLUMNS: &str = "cursor_key, block, at, stage, revision";

const STAGES: [MarketStageKind; 4] = [
    MarketStageKind::Closed,
    MarketStageKind::ResolutionProposed,
    MarketStageKind::ResolutionDisputed,
    MarketStageKind::Resolved,
];

/// Replaces the stored value of `cursor`'s key for a batch's `BatchItem::SourceCursor`, in the
/// transaction of the facts it covers. Never `TxError::Conflict`.
///
/// # Errors
///
/// [`TxError::Sqlite`] for any SQLite failure, or a block number past `i64::MAX`.
pub fn write_source_cursor(tx: &Transaction<'_>, cursor: &SourceCursor) -> Result<(), TxError> {
    upsert_cursor(tx, cursor)?;
    Ok(())
}

fn upsert_cursor(tx: &Transaction<'_>, cursor: &SourceCursor) -> rusqlite::Result<()> {
    let key = cursor_key(cursor.key());
    let (block, at, stage, revision) = match *cursor {
        SourceCursor::CoveredFrom { from, .. } => {
            (Some(col::signed(from.get())?), None, None, None)
        }
        SourceCursor::ReconciledThrough { through, .. }
        | SourceCursor::WalletReconciledThrough { through, .. } => {
            (None, Some(through.as_millis()), None, None)
        }
        SourceCursor::GammaWatermark { newest, .. } => (None, Some(newest.as_millis()), None, None),
        SourceCursor::ResolutionStage {
            stage, revision, ..
        } => (None, None, Some(stage.as_str()), Some(revision)),
    };
    tx.prepare_cached(&format!(
        "INSERT INTO source_cursors ({CURSOR_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (cursor_key) DO UPDATE SET block = excluded.block, at = excluded.at,
             stage = excluded.stage, revision = excluded.revision"
    ))?
    .execute(params![key, block, at, stage, revision])?;
    Ok(())
}

/// The stored key of a cursor: `<kind>:<subject>`.
fn cursor_key(key: CursorKey) -> String {
    match key {
        CursorKey::CoveredFrom(ChainFilter::Trades) => "covered_from:trades".to_owned(),
        CursorKey::CoveredFrom(ChainFilter::Resolutions) => "covered_from:resolutions".to_owned(),
        CursorKey::CoveredFrom(ChainFilter::Wallet(wallet)) => {
            format!("covered_from:wallet:{wallet}")
        }
        CursorKey::ReconciledThrough(feed) => format!("reconciled_through:{}", feed_name(feed)),
        CursorKey::WalletReconciledThrough(wallet, feed) => {
            format!("reconciled_through:wallet:{wallet}:{}", feed_name(feed))
        }
        CursorKey::GammaWatermark(order) => format!("gamma_watermark:{}", order_name(order)),
        CursorKey::ResolutionStage(condition) => format!("resolution_stage:{condition}"),
    }
}

const fn feed_name(feed: TradeFeed) -> &'static str {
    match feed {
        TradeFeed::Taker => "taker",
        TradeFeed::Full => "full",
    }
}

const fn order_name(order: GammaOrder) -> &'static str {
    match order {
        GammaOrder::UpdatedAt => "updated_at",
        GammaOrder::CreatedAt => "created_at",
        GammaOrder::ClosedTime => "closed_time",
    }
}

/// The cursor key stored as `text`.
fn parse_cursor_key(text: &str) -> Option<CursorKey> {
    let (kind, subject) = text.split_once(':')?;
    let key = match (kind, subject) {
        ("covered_from", "trades") => CursorKey::CoveredFrom(ChainFilter::Trades),
        ("covered_from", "resolutions") => CursorKey::CoveredFrom(ChainFilter::Resolutions),
        ("covered_from", wallet) => {
            let wallet: Wallet = wallet.strip_prefix("wallet:")?.parse().ok()?;
            CursorKey::CoveredFrom(ChainFilter::Wallet(wallet))
        }
        ("reconciled_through", "taker") => CursorKey::ReconciledThrough(TradeFeed::Taker),
        ("reconciled_through", "full") => CursorKey::ReconciledThrough(TradeFeed::Full),
        ("reconciled_through", subject) => {
            let (wallet, feed) = subject.strip_prefix("wallet:")?.split_once(':')?;
            let feed = match feed {
                "taker" => TradeFeed::Taker,
                "full" => TradeFeed::Full,
                _ => return None,
            };
            CursorKey::WalletReconciledThrough(wallet.parse().ok()?, feed)
        }
        ("gamma_watermark", "updated_at") => CursorKey::GammaWatermark(GammaOrder::UpdatedAt),
        ("gamma_watermark", "created_at") => CursorKey::GammaWatermark(GammaOrder::CreatedAt),
        ("gamma_watermark", "closed_time") => CursorKey::GammaWatermark(GammaOrder::ClosedTime),
        ("resolution_stage", condition) => CursorKey::ResolutionStage(condition.parse().ok()?),
        _ => return None,
    };
    Some(key)
}

/// A row of `CURSOR_COLUMNS`.
fn source_cursor(row: &Row<'_>) -> rusqlite::Result<SourceCursor> {
    let text: String = row.get(0)?;
    let key = parse_cursor_key(&text).ok_or_else(|| col::undecodable(0, UnknownName(text)))?;
    Ok(match key {
        CursorKey::CoveredFrom(filter) => SourceCursor::CoveredFrom {
            filter,
            from: BlockNumber::new(col::int(row, 1)?),
        },
        CursorKey::ReconciledThrough(feed) => SourceCursor::ReconciledThrough {
            feed,
            through: col::millis(row, 2)?,
        },
        CursorKey::WalletReconciledThrough(wallet, feed) => SourceCursor::WalletReconciledThrough {
            wallet,
            feed,
            through: col::millis(row, 2)?,
        },
        CursorKey::GammaWatermark(order) => SourceCursor::GammaWatermark {
            order,
            newest: col::millis(row, 2)?,
        },
        CursorKey::ResolutionStage(condition) => SourceCursor::ResolutionStage {
            condition,
            stage: col::name_of(row, 3, &STAGES, MarketStageKind::as_str)?,
            revision: col::int(row, 4)?,
        },
    })
}

const fn protocol_name(protocol: ProtocolVersion) -> &'static str {
    match protocol {
        ProtocolVersion::CtfV1 => "ctf_v1",
        ProtocolVersion::PmV2 => "pm_v2",
    }
}

fn protocol(row: &Row<'_>, idx: usize) -> rusqlite::Result<ProtocolVersion> {
    col::name_of(
        row,
        idx,
        &[ProtocolVersion::CtfV1, ProtocolVersion::PmV2],
        protocol_name,
    )
}

fn condition(row: &Row<'_>, idx: usize) -> rusqlite::Result<ConditionId> {
    Ok(ConditionId::from_bytes(row.get(idx)?))
}

fn token(row: &Row<'_>, idx: usize) -> rusqlite::Result<TokenId> {
    Ok(TokenId::from_be_bytes(row.get(idx)?))
}

fn outcomes_json(outcomes: &[OutcomeHit]) -> rusqlite::Result<String> {
    let outcomes: Vec<Value> = outcomes
        .iter()
        .map(|outcome| json!({"label": outcome.label, "token": outcome.token.to_string()}))
        .collect();
    col::json_text(&outcomes)
}

/// The outcomes stored in column `idx` as `[{"label", "token"}]`.
fn outcomes(row: &Row<'_>, idx: usize) -> rusqlite::Result<Vec<OutcomeHit>> {
    let bad = || col::undecodable(idx, UnknownName("an outcome list".to_owned()));
    let Value::Array(items) = col::json(row, idx)? else {
        return Err(bad());
    };
    items
        .iter()
        .map(|item| {
            let label = item.get("label").and_then(Value::as_str).ok_or_else(bad)?;
            let token = item
                .get("token")
                .and_then(Value::as_str)
                .and_then(|token| token.parse().ok())
                .ok_or_else(bad)?;
            Ok(OutcomeHit {
                label: label.to_owned(),
                token,
            })
        })
        .collect()
}

fn slug(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<MarketSlug>> {
    row.get::<_, Option<String>>(idx)?
        .map(|text| MarketSlug::new(&text).map_err(|error| col::undecodable(idx, error)))
        .transpose()
}

/// A row of `MARKET_COLUMNS`.
fn market(row: &Row<'_>) -> rusqlite::Result<CatalogueMarket> {
    let tags_json: String = row.get(4)?;
    Ok(CatalogueMarket {
        condition_id: condition(row, 0)?,
        question: row.get(1)?,
        slug: slug(row, 2)?,
        outcomes: outcomes(row, 3)?,
        tags: serde_json::from_str(&tags_json).map_err(|error| col::undecodable(4, error))?,
        end_date: col::opt_millis(row, 5)?,
        protocol: protocol(row, 6)?,
        closed: row.get(7)?,
        updated_at: col::millis(row, 8)?,
    })
}

/// A row of `TOKEN_COLUMNS`.
fn token_entry(row: &Row<'_>) -> rusqlite::Result<TokenEntry> {
    Ok(TokenEntry {
        token: token(row, 0)?,
        condition_id: condition(row, 1)?,
        outcome: row.get(2)?,
        outcome_index: col::opt_int(row, 3)?,
        protocol: protocol(row, 4)?,
        question: row.get(5)?,
        slug: slug(row, 6)?,
    })
}

/// Inserts `entry` unless its token is stored: tokens are immutable, so the first entry stays.
fn insert_token(tx: &Transaction<'_>, entry: &TokenEntry) -> rusqlite::Result<()> {
    tx.prepare_cached(&format!(
        "INSERT INTO tokens ({TOKEN_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (token_id) DO NOTHING"
    ))?
    .execute(params![
        entry.token.as_be_bytes(),
        entry.condition_id.as_bytes(),
        entry.outcome,
        entry.outcome_index,
        protocol_name(entry.protocol),
        entry.question,
        entry.slug.as_ref().map(MarketSlug::as_str),
    ])?;
    Ok(())
}

fn upsert_market(
    tx: &Transaction<'_>,
    market: &CatalogueMarket,
    now: UtcMillis,
) -> rusqlite::Result<()> {
    tx.prepare_cached(&format!(
        "INSERT INTO markets ({MARKET_COLUMNS}, synced_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT (condition_id) DO UPDATE SET question = excluded.question,
             slug = excluded.slug, outcomes_json = excluded.outcomes_json,
             tags_json = excluded.tags_json, end_date = excluded.end_date,
             protocol = excluded.protocol, closed = excluded.closed,
             updated_at = excluded.updated_at, synced_at = excluded.synced_at"
    ))?
    .execute(params![
        market.condition_id.as_bytes(),
        market.question,
        market.slug.as_ref().map(MarketSlug::as_str),
        outcomes_json(&market.outcomes)?,
        col::json_text(&market.tags)?,
        market.end_date.map(UtcMillis::as_millis),
        protocol_name(market.protocol),
        market.closed,
        market.updated_at.as_millis(),
        now.as_millis(),
    ])?;
    for entry in market.token_entries() {
        insert_token(tx, &entry)?;
    }
    Ok(())
}

/// Rows of `columns` from `table` whose `key` is among `keys`, a chunk per statement; each key
/// once however often it is asked for.
fn by_keys<K, T>(
    tx: &Transaction<'_>,
    select: &str,
    key: &str,
    mut keys: Vec<K>,
    map: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Vec<T>>
where
    K: Ord + Clone + Into<rusqlite::types::Value>,
{
    keys.sort_unstable();
    keys.dedup();
    let mut found = Vec::new();
    for chunk in keys.chunks(CHUNK) {
        let mut query = Query::new(select);
        query.any_of(key, chunk.iter().cloned());
        found.extend(query.rows(tx, map)?);
    }
    Ok(found)
}

/// `text` as a LIKE pattern matching itself, with `\\` as the escape character.
fn like_escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Converts a writer job's SQLite error.
fn job_error(error: rusqlite::Error) -> StoreError {
    store_error(error)
}

impl MarketStore for SqliteStore {
    async fn upsert_markets(
        &self,
        markets: Vec<CatalogueMarket>,
        now: UtcMillis,
    ) -> StoreResult<()> {
        if markets.is_empty() {
            return Ok(());
        }
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                markets
                    .iter()
                    .try_for_each(|market| upsert_market(tx, market, now))
                    .map_err(job_error)
            })
            .await
    }

    async fn markets(&self, conditions: &[ConditionId]) -> StoreResult<Vec<CatalogueMarket>> {
        if conditions.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<Vec<u8>> = conditions.iter().map(|id| id.as_bytes().to_vec()).collect();
        self.reads()
            .with(move |tx| {
                by_keys(
                    tx,
                    &format!("SELECT {MARKET_COLUMNS} FROM markets WHERE 1"),
                    "condition_id",
                    keys,
                    market,
                )
            })
            .await
    }

    async fn put_tokens(&self, entries: Vec<TokenEntry>) -> StoreResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                entries
                    .iter()
                    .try_for_each(|entry| insert_token(tx, entry))
                    .map_err(job_error)
            })
            .await
    }

    async fn tokens(&self, tokens: &[TokenId]) -> StoreResult<Vec<TokenEntry>> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<Vec<u8>> = tokens.iter().map(|id| id.as_be_bytes().to_vec()).collect();
        self.reads()
            .with(move |tx| {
                by_keys(
                    tx,
                    &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE 1"),
                    "token_id",
                    keys,
                    token_entry,
                )
            })
            .await
    }

    async fn search_markets(
        &self,
        query: &MarketQuery,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<MarketHit>> {
        let text = query.as_str().to_owned();
        let pattern = like_escaped(&text);
        self.reads()
            .with(move |tx| {
                // Best first: the exact slug or question, then a question or slug that starts
                // with the text, then one that contains it; open markets before closed ones and
                // the most recently changed first among equals.
                let mut rows = tx.prepare_cached(&format!(
                    "SELECT {MARKET_COLUMNS} FROM markets
                     WHERE question LIKE ?3 ESCAPE '\\' OR slug LIKE ?3 ESCAPE '\\'
                     ORDER BY CASE
                         WHEN slug = lower(?1) OR question = ?1 COLLATE NOCASE THEN 0
                         WHEN question LIKE ?2 ESCAPE '\\' THEN 1
                         WHEN slug LIKE ?2 ESCAPE '\\' THEN 2
                         ELSE 3 END,
                         closed, updated_at DESC, condition_id
                     LIMIT ?4"
                ))?;
                rows.query_map(
                    params![
                        text,
                        format!("{pattern}%"),
                        format!("%{pattern}%"),
                        limit.get()
                    ],
                    |row| market(row).map(|market| market.hit()),
                )?
                .collect()
            })
            .await
    }

    async fn market_by_slug(&self, slug: &MarketSlug) -> StoreResult<Option<MarketHit>> {
        let slug = slug.as_str().to_owned();
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(&format!(
                    "SELECT {MARKET_COLUMNS} FROM markets WHERE slug = ?1
                     ORDER BY closed, updated_at DESC, condition_id LIMIT 1"
                ))?;
                let mut found = rows.query_map([slug], market)?;
                found
                    .next()
                    .transpose()
                    .map(|market| market.map(|market| market.hit()))
            })
            .await
    }
}

impl SourceCursors for SqliteStore {
    async fn source_cursors(&self, keys: &[CursorKey]) -> StoreResult<Vec<SourceCursor>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<String> = keys.iter().copied().map(cursor_key).collect();
        self.reads()
            .with(move |tx| {
                by_keys(
                    tx,
                    &format!("SELECT {CURSOR_COLUMNS} FROM source_cursors WHERE 1"),
                    "cursor_key",
                    keys,
                    source_cursor,
                )
            })
            .await
    }

    async fn set_coverage(&self, coverage: Vec<(ChainFilter, BlockNumber)>) -> StoreResult<()> {
        if coverage.is_empty() {
            return Ok(());
        }
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                coverage
                    .iter()
                    .try_for_each(|&(filter, from)| {
                        upsert_cursor(tx, &SourceCursor::CoveredFrom { filter, from })
                    })
                    .map_err(job_error)
            })
            .await
    }

    async fn delete_source_cursors(&self, keys: Vec<CursorKey>) -> StoreResult<u64> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut keys: Vec<String> = keys.into_iter().map(cursor_key).collect();
        keys.sort_unstable();
        keys.dedup();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let mut deleted = 0_u64;
                for key in &keys {
                    let rows = tx
                        .prepare_cached("DELETE FROM source_cursors WHERE cursor_key = ?1")
                        .and_then(|mut statement| statement.execute([key]))
                        .map_err(job_error)?;
                    deleted = deleted.saturating_add(u64::try_from(rows).unwrap_or(u64::MAX));
                }
                Ok(deleted)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cursor_key_round_trips_through_its_stored_text() {
        let wallet: Wallet = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let condition: ConditionId =
            "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .parse()
                .unwrap();
        let keys = [
            CursorKey::CoveredFrom(ChainFilter::Trades),
            CursorKey::CoveredFrom(ChainFilter::Resolutions),
            CursorKey::CoveredFrom(ChainFilter::Wallet(wallet)),
            CursorKey::ReconciledThrough(TradeFeed::Taker),
            CursorKey::ReconciledThrough(TradeFeed::Full),
            CursorKey::WalletReconciledThrough(wallet, TradeFeed::Taker),
            CursorKey::WalletReconciledThrough(wallet, TradeFeed::Full),
            CursorKey::GammaWatermark(GammaOrder::UpdatedAt),
            CursorKey::GammaWatermark(GammaOrder::CreatedAt),
            CursorKey::GammaWatermark(GammaOrder::ClosedTime),
            CursorKey::ResolutionStage(condition),
        ];
        for key in keys {
            assert_eq!(parse_cursor_key(&cursor_key(key)), Some(key));
        }
        for text in [
            "",
            "covered_from",
            "covered_from:wallet:0x12",
            "reconciled_through:wallet:0x1111111111111111111111111111111111111111",
            "reconciled_through:wallet:0x1111111111111111111111111111111111111111:maker",
            "reconciled_through:wallet:0x12:full",
            "gamma_watermark:x",
        ] {
            assert_eq!(parse_cursor_key(text), None, "{text}");
        }
    }

    #[test]
    fn like_patterns_match_wildcards_as_text() {
        assert_eq!(like_escaped("50%_a\\b"), "50\\%\\_a\\\\b");
        assert_eq!(like_escaped("plain"), "plain");
    }
}
