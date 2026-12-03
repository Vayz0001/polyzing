//! The chain cursor, coverage gaps and stored fills (A §3.3, §10.2: `chain_cursor`, `fills`,
//! `gaps`). Global rows: no tenant owns them, and no read here filters by one.
//!
//! Frozen by U2C: the names and the trait items and signatures. U31 filled the fields of [`Gap`]
//! and [`Fill`] and the SQLite implementation.
//!
//! The cursor is written only by `commit_batch` (`BatchItem::FinalityCommit`), in the commit
//! that follows the facts of its range. A filter's `covered_from` is a source cursor
//! (`polyzing_core::seams::SourceCursor::CoveredFrom`), persisted before its backfill starts.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::kinds::Role;
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::seams::{ChainBlock, ChainFilter};

use crate::error::StoreResult;

/// A range of blocks a chain filter does not cover, and why: a part started from idle begins at
/// head, and the S1 backfill reaches back at most 1 h (A §3.3). A backfill that fails is tried
/// again, and the sweeps cover what it leaves, so it is never a gap. Shown on the health page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    /// The filter whose logs are missing.
    pub filter: ChainFilter,
    /// The first block not covered.
    pub from: BlockNumber,
    /// The last block not covered, at or after `from`.
    pub through: BlockNumber,
    /// Why the range is not covered.
    pub reason: GapReason,
    /// When the chain task recorded it.
    pub recorded_at: UtcMillis,
}

/// Why a chain filter does not cover a range (A §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GapReason {
    /// The filter started from idle: it covers blocks from the head it started at.
    IdleStart,
    /// The S1 backfill reaches back at most 1 h; older blocks stay uncovered.
    BackfillCap,
}

impl GapReason {
    /// Every reason.
    pub const ALL: [Self; 2] = [Self::IdleStart, Self::BackfillCap];

    /// The reason's name, as stores and the health page write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdleStart => "idle_start",
            Self::BackfillCap => "backfill_cap",
        }
    }
}

/// Whether a stored leg stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FillState {
    /// The leg as last seen on the chain.
    Current,
    /// Retracted by a reorg of its block. The row stays, for audit, until it is pruned; reads
    /// of fills leave it out.
    Retracted,
}

impl FillState {
    /// Every state.
    pub const ALL: [Self; 2] = [Self::Current, Self::Retracted];

    /// The state's name, as stores write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Retracted => "retracted",
        }
    }
}

/// A stored trade leg of a followed wallet, kept 90 days for dry runs and the wallet page
/// (A §6.8, §10.4). One row per leg (`tx`, `wallet`, `token`, `side`, `role`); a newer
/// revision replaces it, and a retraction marks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fill {
    /// The transaction.
    pub tx: TxHash,
    /// The followed wallet whose leg this is.
    pub wallet: Wallet,
    /// The outcome token traded.
    pub token: TokenId,
    /// Buy or sell, from the wallet's own order.
    pub side: Side,
    /// Taker or maker.
    pub role: Role,
    /// The leg's revision: 0 first, bumped by a late fill or a re-inclusion.
    pub revision: u16,
    /// The exchange generation.
    pub protocol: ProtocolVersion,
    /// The exchange contract that emitted the fills.
    pub exchange: Wallet,
    /// The block the transaction was included in.
    pub block: BlockNumber,
    /// That block's hash.
    pub block_hash: BlockHash,
    /// The block's time.
    pub occurred_at: UtcMillis,
    /// Shares traded, summed over the leg's fills.
    pub shares: Shares,
    /// Collateral paid or received, summed over the leg's fills.
    pub notional: Usdc,
    /// `notional / shares`.
    pub price: Price,
    /// How many `OrderFilled` logs make the leg.
    pub fill_count: u16,
    /// The market's condition, when the token was resolved (or a combo's own condition).
    pub condition_id: Option<ConditionId>,
    /// Current, or retracted by a reorg of `block_hash`.
    pub state: FillState,
}

/// The chain cursor, gaps and fills (U31).
pub trait ChainStore: Send + Sync {
    /// The chain cursor: the last finalized block swept for every running filter, or `None`
    /// before the first `FinalityCommit`.
    fn chain_cursor(&self) -> impl Future<Output = StoreResult<Option<ChainBlock>>> + Send;

    /// Records a coverage gap.
    fn record_gap(&self, gap: Gap) -> impl Future<Output = StoreResult<()>> + Send;

    /// The gaps recorded at or after `since`, newest first, at most `limit`.
    fn gaps_since(
        &self,
        since: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<Gap>>> + Send;

    /// Stores legs of followed wallets as the chain task releases them, in one writer job; a
    /// leg stored before is replaced by its newer revision. A retracted fill marks the stored
    /// row of its leg retracted only while that row is at the same block hash and not a newer
    /// revision, so a retraction of a block the leg has left changes nothing.
    fn record_fills(&self, fills: Vec<Fill>) -> impl Future<Output = StoreResult<()>> + Send;

    /// The current stored fills of `wallets` that occurred in `[from, to)`, oldest first, at
    /// most `limit`. A retracted leg is left out: it is not a trade the wallet made.
    fn fills_between(
        &self,
        wallets: &[Wallet],
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<Fill>>> + Send;
}
