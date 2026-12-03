//! Seeding and re-baselining (A §5): a wallet's OPEN tokens (`filter_amount=0`) are checked with
//! `balanceOfBatch` per ledger at the block before its coverage; a token first seen at block n
//! gets its balance at n - 1; a re-baseline reads a recent block's balance and adds the transfers
//! logged after it.
//!
//! The Data API reads here run on the tracker's own tasks; balances are chain-task requests.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use polyzing_core::ids::{ConditionId, ProtocolVersion, TokenId, Wallet};

use crate::chain::decode::v2_condition;
use crate::data_api::client::{ApiError, ConditionBatch, DataApiClient, PositionsQuery};
use crate::data_api::types::PositionRow;

/// The most pages a seeding OPEN read walks, 1,000 rows each: a wallet with more OPEN positions
/// gets the rest as their tokens move.
pub const SEED_PAGES: NonZeroU32 = NonZeroU32::MIN.saturating_add(9);

/// A wallet's OPEN rows, and whether the walk reached their end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenRows {
    /// The rows of the wallet, in the API's order.
    pub rows: Vec<PositionRow>,
    /// Whether every page was read and every row parsed: a rejected row may be any token's.
    pub complete: bool,
}

/// A wallet's OPEN rows in some markets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMarkets {
    /// The rows of the wallet.
    pub rows: Vec<PositionRow>,
    /// The markets whose rows were all read and parsed: only there does a missing token show
    /// that the wallet holds none of it.
    pub searched: BTreeSet<ConditionId>,
}

/// The ledger an OPEN row's token lives on: a V2 position id carries its condition in its top 31
/// bytes, where a CTF id is a hash.
#[must_use]
pub fn protocol_of(row: &PositionRow) -> ProtocolVersion {
    if v2_condition(&row.token) == row.condition {
        ProtocolVersion::PmV2
    } else {
        ProtocolVersion::CtfV1
    }
}

/// A `balanceOfBatch` word in micro-shares; `None` past the `i64` range.
#[must_use]
pub fn balance_micros(word: &[u8; 32]) -> Option<i64> {
    let [high @ .., b0, b1, b2, b3, b4, b5, b6, b7] = *word;
    if high.iter().any(|&byte| byte != 0) {
        return None;
    }
    i64::try_from(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])).ok()
}

/// Up to `pages` pages of `wallet`'s OPEN positions.
///
/// # Errors
///
/// [`ApiError`] when a page could not be read.
pub async fn read_open(
    api: &DataApiClient,
    wallet: Wallet,
    pages: NonZeroU32,
) -> Result<OpenRows, ApiError> {
    let page = api
        .positions(&PositionsQuery::Open(wallet), None, pages)
        .await?;
    Ok(OpenRows {
        complete: page.next.is_none() && page.rows.rejected.is_empty(),
        rows: own_rows(page.rows.parsed, wallet),
    })
}

/// `wallet`'s OPEN positions in the markets of `conditions`, asked 20 markets at a time, up to
/// `pages` pages each.
///
/// # Errors
///
/// [`ApiError`] when a read failed.
pub async fn read_in_markets(
    api: &DataApiClient,
    wallet: Wallet,
    conditions: &[ConditionId],
    pages: NonZeroU32,
) -> Result<InMarkets, ApiError> {
    let mut found = InMarkets::default();
    for chunk in conditions.chunks(ConditionBatch::MAX) {
        let Ok(batch) = ConditionBatch::new(chunk.iter().copied()) else {
            continue;
        };
        let query = PositionsQuery::InMarkets {
            wallet,
            conditions: batch,
        };
        let page = api.positions(&query, None, pages).await?;
        if page.next.is_none() && page.rows.rejected.is_empty() {
            found.searched.extend(chunk.iter().copied());
        }
        found.rows.extend(own_rows(page.rows.parsed, wallet));
    }
    Ok(found)
}

/// The rows attributed to `wallet`; the API attributes rows by `proxy_wallet`.
fn own_rows(rows: Vec<PositionRow>, wallet: Wallet) -> Vec<PositionRow> {
    rows.into_iter()
        .filter(|row| row.wallet == wallet)
        .collect()
}

/// The tokens of `rows` with their ledgers and markets.
pub(crate) fn tokens_of(
    rows: &[PositionRow],
) -> impl Iterator<Item = (TokenId, ProtocolVersion, ConditionId)> + '_ {
    rows.iter()
        .map(|row| (row.token, protocol_of(row), row.condition))
}
