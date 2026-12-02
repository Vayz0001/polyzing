//! The chain cursor, gaps and fills on SQLite (migration 0006): `ChainStore` on `SqliteStore`
//! and `write_chain_cursor`, the transaction function `commit_batch` calls. Every row is global:
//! nothing here reads or writes a tenant.
//!
//! Frozen by U2C: the signature of `write_chain_cursor`.

use std::num::NonZeroU32;
use std::str::FromStr;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::kinds::{Role, side_name};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::seams::{ChainBlock, ChainFilter};
use polyzing_store::chain::{ChainStore, Fill, FillState, Gap, GapReason};
use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::{Row, Transaction, params};

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, Invalid, Query, UnknownName};
use crate::store::{SqliteStore, store_error};
use crate::writer::WriteLane;

const GAP_COLUMNS: &str = "filter, from_block, through_block, reason, recorded_at";
const FILL_COLUMNS: &str = "tx, wallet, token, side, role, revision, protocol, exchange, block, \
     block_hash, occurred_at, shares, notional, price, fill_count, condition_id, state";

/// Advances `chain_cursor` to `through_block` with its hash and time, for a batch's
/// `BatchItem::FinalityCommit` after its positions. The cursor never moves back: a block at or
/// below the stored one leaves it. Never `TxError::Conflict`.
///
/// # Errors
///
/// [`TxError::Sqlite`] for any SQLite failure, or a block number past `i64::MAX`.
pub fn write_chain_cursor(tx: &Transaction<'_>, through_block: &ChainBlock) -> Result<(), TxError> {
    tx.prepare_cached(
        "INSERT INTO chain_cursor (id, block, hash, time) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT (id) DO UPDATE SET block = excluded.block, hash = excluded.hash,
             time = excluded.time
         WHERE excluded.block > chain_cursor.block",
    )?
    .execute(params![
        col::signed(through_block.number.get())?,
        through_block.hash.as_bytes(),
        through_block.time.as_millis()
    ])?;
    Ok(())
}

/// The stored name of a filter: `trades`, `resolutions` or `wallet:0x...`.
fn filter_name(filter: ChainFilter) -> String {
    match filter {
        ChainFilter::Trades => "trades".to_owned(),
        ChainFilter::Resolutions => "resolutions".to_owned(),
        ChainFilter::Wallet(wallet) => format!("wallet:{wallet}"),
    }
}

fn parse_filter(text: &str) -> Option<ChainFilter> {
    match text {
        "trades" => Some(ChainFilter::Trades),
        "resolutions" => Some(ChainFilter::Resolutions),
        _ => text
            .strip_prefix("wallet:")
            .and_then(|wallet| Wallet::from_str(wallet).ok())
            .map(ChainFilter::Wallet),
    }
}

const fn protocol_name(protocol: ProtocolVersion) -> &'static str {
    match protocol {
        ProtocolVersion::CtfV1 => "ctf_v1",
        ProtocolVersion::PmV2 => "pm_v2",
    }
}

const fn side_of(side: Side) -> &'static str {
    side_name(side)
}

const fn role_name(role: Role) -> &'static str {
    role.as_str()
}

fn gap(row: &Row<'_>) -> rusqlite::Result<Gap> {
    let filter: String = row.get(0)?;
    Ok(Gap {
        filter: parse_filter(&filter).ok_or_else(|| col::undecodable(0, UnknownName(filter)))?,
        from: BlockNumber::new(col::int(row, 1)?),
        through: BlockNumber::new(col::int(row, 2)?),
        reason: col::name_of(row, 3, &GapReason::ALL, GapReason::as_str)?,
        recorded_at: col::millis(row, 4)?,
    })
}

/// A non-negative micro-unit amount of `T` in column `idx`.
fn amount<T>(row: &Row<'_>, idx: usize, make: fn(i64) -> Option<T>) -> rusqlite::Result<T> {
    let micros: i64 = row.get(idx)?;
    make(micros).ok_or_else(|| col::undecodable(idx, Invalid("an amount out of range")))
}

fn fill(row: &Row<'_>) -> rusqlite::Result<Fill> {
    let price: u32 = col::int(row, 13)?;
    Ok(Fill {
        tx: TxHash::from_bytes(row.get(0)?),
        wallet: Wallet::from_bytes(row.get(1)?),
        token: TokenId::from_be_bytes(row.get(2)?),
        side: col::name_of(row, 3, &[Side::Buy, Side::Sell], side_of)?,
        role: col::name_of(row, 4, &[Role::Taker, Role::Maker], role_name)?,
        revision: col::int(row, 5)?,
        protocol: col::name_of(
            row,
            6,
            &[ProtocolVersion::CtfV1, ProtocolVersion::PmV2],
            protocol_name,
        )?,
        exchange: Wallet::from_bytes(row.get(7)?),
        block: BlockNumber::new(col::int(row, 8)?),
        block_hash: BlockHash::from_bytes(row.get(9)?),
        occurred_at: col::millis(row, 10)?,
        shares: amount(row, 11, Shares::from_micros)?,
        notional: amount(row, 12, Usdc::from_micros)?,
        price: Price::from_micros(price)
            .ok_or_else(|| col::undecodable(13, Invalid("a price above 1")))?,
        fill_count: col::int(row, 14)?,
        condition_id: row
            .get::<_, Option<[u8; 32]>>(15)?
            .map(ConditionId::from_bytes),
        state: col::name_of(row, 16, &FillState::ALL, FillState::as_str)?,
    })
}

fn insert_gap(tx: &Transaction<'_>, gap: &Gap) -> rusqlite::Result<()> {
    tx.prepare_cached(&format!(
        "INSERT INTO gaps ({GAP_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5)"
    ))?
    .execute(params![
        filter_name(gap.filter),
        col::signed(gap.from.get())?,
        col::signed(gap.through.get())?,
        gap.reason.as_str(),
        gap.recorded_at.as_millis()
    ])?;
    Ok(())
}

/// Inserts `fill`, or replaces the stored row of its leg when `fill` is not an older revision.
/// A retraction goes to `retract_fill`.
fn upsert_fill(tx: &Transaction<'_>, fill: &Fill) -> StoreResult<()> {
    if fill.state == FillState::Retracted {
        return retract_fill(tx, fill);
    }
    insert_fill(tx, fill).map_err(store_error)
}

/// Marks the stored row of `fill`'s leg retracted while that row is at the block hash it
/// retracts and not a newer revision. It inserts nothing and reads nothing else of `fill`, so
/// the chain task can retract a row by leg, hash and revision without reading it back. A current
/// row at that hash that is a newer revision is a conflict: a retraction that marks nothing there
/// is not a retraction done.
fn retract_fill(tx: &Transaction<'_>, fill: &Fill) -> StoreResult<()> {
    let leg = params![
        fill.tx.as_bytes(),
        fill.wallet.as_bytes(),
        fill.token.as_be_bytes(),
        side_of(fill.side),
        role_name(fill.role),
        fill.block_hash.as_bytes(),
        fill.revision,
    ];
    let marked = tx
        .prepare_cached(
            "UPDATE fills SET state = 'retracted'
             WHERE tx = ?1 AND wallet = ?2 AND token = ?3 AND side = ?4 AND role = ?5
                 AND block_hash = ?6 AND revision <= ?7",
        )
        .and_then(|mut update| update.execute(leg))
        .map_err(store_error)?;
    if marked > 0 {
        return Ok(());
    }
    let newer: bool = tx
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM fills
             WHERE tx = ?1 AND wallet = ?2 AND token = ?3 AND side = ?4 AND role = ?5
                 AND block_hash = ?6 AND revision > ?7 AND state = 'current')",
        )
        .and_then(|mut current| current.query_row(leg, |row| row.get(0)))
        .map_err(store_error)?;
    if newer {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

fn insert_fill(tx: &Transaction<'_>, fill: &Fill) -> rusqlite::Result<()> {
    tx.prepare_cached(&format!(
        "INSERT INTO fills ({FILL_COLUMNS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         ON CONFLICT (tx, wallet, token, side, role) DO UPDATE SET revision = excluded.revision,
             protocol = excluded.protocol, exchange = excluded.exchange, block = excluded.block,
             block_hash = excluded.block_hash, occurred_at = excluded.occurred_at,
             shares = excluded.shares, notional = excluded.notional, price = excluded.price,
             fill_count = excluded.fill_count, condition_id = excluded.condition_id,
             state = excluded.state
         WHERE excluded.revision >= fills.revision"
    ))?
    .execute(params![
        fill.tx.as_bytes(),
        fill.wallet.as_bytes(),
        fill.token.as_be_bytes(),
        side_of(fill.side),
        role_name(fill.role),
        fill.revision,
        protocol_name(fill.protocol),
        fill.exchange.as_bytes(),
        col::signed(fill.block.get())?,
        fill.block_hash.as_bytes(),
        fill.occurred_at.as_millis(),
        fill.shares.as_micros(),
        fill.notional.as_micros(),
        fill.price.as_micros(),
        fill.fill_count,
        fill.condition_id.as_ref().map(ConditionId::as_bytes),
        fill.state.as_str(),
    ])?;
    Ok(())
}

impl ChainStore for SqliteStore {
    async fn chain_cursor(&self) -> StoreResult<Option<ChainBlock>> {
        self.reads()
            .with(|tx| {
                let mut rows =
                    tx.prepare_cached("SELECT block, hash, time FROM chain_cursor WHERE id = 1")?;
                let mut found = rows.query_map([], |row| {
                    Ok(ChainBlock {
                        number: BlockNumber::new(col::int(row, 0)?),
                        hash: BlockHash::from_bytes(row.get(1)?),
                        time: col::millis(row, 2)?,
                    })
                })?;
                found.next().transpose()
            })
            .await
    }

    async fn record_gap(&self, gap: Gap) -> StoreResult<()> {
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                insert_gap(tx, &gap).map_err(store_error)
            })
            .await
    }

    async fn gaps_since(&self, since: UtcMillis, limit: NonZeroU32) -> StoreResult<Vec<Gap>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(&format!(
                    "SELECT {GAP_COLUMNS} FROM gaps WHERE recorded_at >= ?1
                     ORDER BY recorded_at DESC, id DESC LIMIT ?2"
                ))?;
                rows.query_map(params![since.as_millis(), limit.get()], gap)?
                    .collect()
            })
            .await
    }

    async fn record_fills(&self, fills: Vec<Fill>) -> StoreResult<()> {
        if fills.is_empty() {
            return Ok(());
        }
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                fills.iter().try_for_each(|fill| upsert_fill(tx, fill))
            })
            .await
    }

    async fn fills_between(
        &self,
        wallets: &[Wallet],
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<Fill>> {
        let mut wallets = wallets.to_vec();
        wallets.sort_unstable();
        wallets.dedup();
        if wallets.is_empty() || from >= to {
            return Ok(Vec::new());
        }
        self.reads()
            .with(move |tx| {
                let mut found = Vec::new();
                for chunk in wallets.chunks(CHUNK) {
                    let mut query = Query::new(&format!(
                        "SELECT {FILL_COLUMNS} FROM fills WHERE state = 'current' AND occurred_at >= "
                    ));
                    query
                        .bind(from.as_millis())
                        .sql(" AND occurred_at < ")
                        .bind(to.as_millis())
                        .any_of(
                            "wallet",
                            chunk.iter().map(|wallet| wallet.as_bytes().to_vec()),
                        )
                        .sql(" ORDER BY occurred_at, tx, wallet, token, side, role LIMIT ")
                        .bind(i64::from(limit.get()));
                    found.extend(query.rows(tx, fill)?);
                }
                found.sort_by(|a, b| {
                    (
                        a.occurred_at,
                        a.tx,
                        a.wallet,
                        a.token,
                        side_of(a.side),
                        role_name(a.role),
                    )
                        .cmp(&(
                            b.occurred_at,
                            b.tx,
                            b.wallet,
                            b.token,
                            side_of(b.side),
                            role_name(b.role),
                        ))
                });
                found.truncate(usize::try_from(limit.get()).unwrap_or(usize::MAX));
                Ok(found)
            })
            .await
    }
}
