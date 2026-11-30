//! Seen public facts: every public fact for 2 h, fired or not, so a replay is a no-op and a
//! revision or reorg is detected (A §3.7, §6.7).
//!
//! Stub: U08 fills the types and the SQLite implementation. Rows are written only by
//! `commit_batch` (`BatchItem::SeenFact`).

use std::future::Future;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::BlockNumber;

use crate::error::StoreResult;

/// What the store remembers of a public fact: fact key, revision, content hash, block number
/// and block hash for chain facts, and the retracted flag (A §3.7). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenFact {}

/// One change to `seen_facts` in a batch: a first sighting, a new revision, a retraction or a
/// reinstatement. Fields: U08.
///
/// A first sighting carries the batch time. It replaces a row seen before that time minus 2 h,
/// which `SeenFacts::lookup` no longer returns although the pruner may not have removed it yet,
/// and it conflicts only with a live row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenFactWrite {}

/// Reads of seen public facts.
pub trait SeenFacts: Send + Sync {
    /// The facts among `keys` seen within the 2 h before `now`, in one query on the engine's
    /// reader (A §6.7 step 1). Older rows are never returned, even before the pruner removes
    /// them.
    fn lookup(
        &self,
        keys: &[FactKey],
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<SeenFact>>> + Send;

    /// Seen chain facts recorded with a block number in `[from, through]`, so the finality sweep
    /// can check the canonical hash of a block whose recorded fact it lacks (A §3.3, U31).
    fn in_blocks(
        &self,
        from: BlockNumber,
        through: BlockNumber,
    ) -> impl Future<Output = StoreResult<Vec<SeenFact>>> + Send;
}
