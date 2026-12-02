//! The chain cursor, coverage gaps and stored fills (A §3.3, §10.2: `chain_cursor`, `fills`,
//! `gaps`). Global rows: no tenant owns them, and no read here filters by one.
//!
//! Stub: U31 fills the placeholder types and the SQLite implementation (milestone 2). Frozen by
//! U2C: the names and the trait items and signatures.
//!
//! The cursor is written only by `commit_batch` (`BatchItem::FinalityCommit`), in the commit
//! that follows the facts of its range. A filter's `covered_from` is a source cursor
//! (`polyzing_core::seams::SourceCursor::CoveredFrom`), persisted before its backfill starts.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::Wallet;
use polyzing_core::seams::ChainBlock;

use crate::error::StoreResult;

/// A range of blocks a chain filter does not cover, and why: a part started from idle begins at
/// head, the S1 backfill is capped at 1 h, a backfill that could not finish (A §3.3). Shown on
/// the health page. Fields: U31.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {}

/// A stored trade leg of a followed wallet, kept 90 days for dry runs and the wallet page
/// (A §6.8, §10.4). Fields: U31.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fill {}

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
    /// leg stored before is replaced by its newer revision.
    fn record_fills(&self, fills: Vec<Fill>) -> impl Future<Output = StoreResult<()>> + Send;

    /// The stored fills of `wallets` that occurred in `[from, to)`, oldest first, at most
    /// `limit`.
    fn fills_between(
        &self,
        wallets: &[Wallet],
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<Fill>>> + Send;
}
