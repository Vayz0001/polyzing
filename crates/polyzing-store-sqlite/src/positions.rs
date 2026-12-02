//! Finalized positions on SQLite (migration 0007): `PositionStore` on `SqliteStore` and
//! `write_finalized`, the transaction function `commit_batch` calls. Every row is global:
//! nothing here reads or writes a tenant.
//!
//! Frozen by U2C: the signature of `write_finalized`.

use polyzing_core::ids::{BlockNumber, ProtocolVersion, TokenId, Wallet};
use polyzing_core::money::{Shares, Usdc};
use polyzing_core::seams::{FinalizedPosition, PositionState, UnknownReason};
use polyzing_store::error::StoreResult;
use polyzing_store::positions::PositionStore;
use rusqlite::{Row, Transaction, params};

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, Invalid, Query, UnknownName};
use crate::store::{SqliteStore, store_error};
use crate::writer::WriteLane;

const COLUMNS: &str =
    "wallet, token, protocol, size, cost_basis, baseline_block, applied_through, state";

const PROTOCOLS: [ProtocolVersion; 2] = [ProtocolVersion::CtfV1, ProtocolVersion::PmV2];

const fn protocol_name(protocol: ProtocolVersion) -> &'static str {
    match protocol {
        ProtocolVersion::CtfV1 => "ctf_v1",
        ProtocolVersion::PmV2 => "pm_v2",
    }
}

/// The stored name of a state: `known`, or the `Unknown` reason's name.
const fn state_name(state: PositionState) -> &'static str {
    match state {
        PositionState::Known => "known",
        PositionState::Unknown(reason) => reason.as_str(),
    }
}

fn parse_state(text: &str) -> Option<PositionState> {
    if text == state_name(PositionState::Known) {
        return Some(PositionState::Known);
    }
    UnknownReason::ALL
        .into_iter()
        .find(|reason| reason.as_str() == text)
        .map(PositionState::Unknown)
}

/// Writes the rows of `positions` (one per wallet and token) for a batch's
/// `BatchItem::FinalityCommit`, before its cursor advance, by the forward-only rule of
/// `FinalizedPosition`: a row older by `applied_through` than the stored one is ignored, and a
/// newer or same-block row replaces it. Never `TxError::Conflict`.
///
/// # Errors
///
/// [`TxError::Sqlite`] for any SQLite failure, or a block number past `i64::MAX`.
pub fn write_finalized(
    tx: &Transaction<'_>,
    positions: &[FinalizedPosition],
) -> Result<(), TxError> {
    let mut upsert = tx.prepare_cached(&format!(
        "INSERT INTO positions ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (wallet, token) DO UPDATE SET protocol = excluded.protocol,
             size = excluded.size, cost_basis = excluded.cost_basis,
             baseline_block = excluded.baseline_block,
             applied_through = excluded.applied_through, state = excluded.state
         WHERE excluded.applied_through >= positions.applied_through"
    ))?;
    for position in positions {
        upsert.execute(params![
            position.wallet.as_bytes(),
            position.token.as_be_bytes(),
            protocol_name(position.protocol),
            position.size.as_micros(),
            position.cost_basis.as_micros(),
            col::signed(position.baseline_block.get())?,
            col::signed(position.applied_through.get())?,
            state_name(position.state),
        ])?;
    }
    Ok(())
}

/// A non-negative micro-unit amount of `T` in column `idx`.
fn amount<T>(row: &Row<'_>, idx: usize, make: fn(i64) -> Option<T>) -> rusqlite::Result<T> {
    let micros: i64 = row.get(idx)?;
    make(micros).ok_or_else(|| col::undecodable(idx, Invalid("an amount out of range")))
}

fn position(row: &Row<'_>) -> rusqlite::Result<FinalizedPosition> {
    let state: String = row.get(7)?;
    Ok(FinalizedPosition {
        wallet: Wallet::from_bytes(row.get(0)?),
        token: TokenId::from_be_bytes(row.get(1)?),
        protocol: col::name_of(row, 2, &PROTOCOLS, protocol_name)?,
        size: amount(row, 3, Shares::from_micros)?,
        cost_basis: amount(row, 4, Usdc::from_micros)?,
        baseline_block: BlockNumber::new(col::int(row, 5)?),
        applied_through: BlockNumber::new(col::int(row, 6)?),
        state: parse_state(&state).ok_or_else(|| col::undecodable(7, UnknownName(state)))?,
    })
}

/// `wallets` once each, in order.
fn distinct(wallets: impl IntoIterator<Item = Wallet>) -> Vec<Wallet> {
    let mut wallets: Vec<Wallet> = wallets.into_iter().collect();
    wallets.sort_unstable();
    wallets.dedup();
    wallets
}

impl PositionStore for SqliteStore {
    async fn finalized_positions(&self, wallets: &[Wallet]) -> StoreResult<Vec<FinalizedPosition>> {
        let wallets = distinct(wallets.iter().copied());
        if wallets.is_empty() {
            return Ok(Vec::new());
        }
        self.reads()
            .with(move |tx| {
                let mut found = Vec::new();
                // The wallets are sorted, so the chunks' rows come out in wallet order.
                for chunk in wallets.chunks(CHUNK) {
                    let mut query = Query::new(&format!(
                        "SELECT {COLUMNS} FROM positions WHERE wallet IN ("
                    ));
                    for (index, wallet) in chunk.iter().enumerate() {
                        if index > 0 {
                            query.sql(", ");
                        }
                        query.bind(wallet.as_bytes().to_vec());
                    }
                    query.sql(") ORDER BY wallet, token");
                    found.extend(query.rows(tx, position)?);
                }
                Ok(found)
            })
            .await
    }

    async fn forget_wallets(&self, wallets: Vec<Wallet>) -> StoreResult<u64> {
        let wallets = distinct(wallets);
        if wallets.is_empty() {
            return Ok(0);
        }
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                let mut delete = tx
                    .prepare_cached("DELETE FROM positions WHERE wallet = ?1")
                    .map_err(store_error)?;
                let mut deleted = 0_u64;
                for wallet in &wallets {
                    let rows = delete.execute([wallet.as_bytes()]).map_err(store_error)?;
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
    fn every_state_round_trips_through_its_stored_name() {
        let mut states = vec![PositionState::Known];
        states.extend(UnknownReason::ALL.map(PositionState::Unknown));
        for state in &states {
            assert_eq!(parse_state(state_name(*state)), Some(*state));
        }
        let mut names: Vec<&str> = states.iter().map(|state| state_name(*state)).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), states.len());
        assert_eq!(parse_state("unknown"), None);
        assert_eq!(parse_state(""), None);
    }
}
