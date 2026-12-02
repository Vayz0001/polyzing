//! Finalized positions per wallet and token, changed only by `FinalityCommit` (A §5). Global
//! rows: no tenant owns them, and no read here filters by one.
//!
//! Stub: U33 fills the SQLite implementation (milestone 2). Frozen by U2C: the names and the
//! trait items and signatures. The row type is `polyzing_core::seams::FinalizedPosition`, which
//! the chain task sends through the engine.

use std::future::Future;

use polyzing_core::ids::Wallet;
use polyzing_core::seams::FinalizedPosition;

use crate::error::StoreResult;

/// Reads and pruning of finalized positions (U33). Rows are written only by `commit_batch`
/// (`BatchItem::FinalityCommit`).
pub trait PositionStore: Send + Sync {
    /// The finalized rows of `wallets`, every token of each, ordered by wallet, then token: what
    /// the tracker starts from before replaying `(chain_cursor, head]` (A §5).
    fn finalized_positions(
        &self,
        wallets: &[Wallet],
    ) -> impl Future<Output = StoreResult<Vec<FinalizedPosition>>> + Send;

    /// Deletes every row of `wallets`, global rows of wallets nobody follows any more (A §10.4),
    /// and returns how many went. The caller never names a followed wallet, so no
    /// `FinalityCommit` writes these rows meanwhile.
    fn forget_wallets(&self, wallets: Vec<Wallet>)
    -> impl Future<Output = StoreResult<u64>> + Send;
}
