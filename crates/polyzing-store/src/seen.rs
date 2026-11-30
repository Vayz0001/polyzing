//! Seen public facts: every public fact for 2 h, fired or not, so a replay is a no-op and a
//! revision or reorg is detected (A §3.7, §6.7).
//!
//! Rows are written only by `commit_batch` (`BatchItem::SeenFact`).

use std::future::Future;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{BlockHash, BlockNumber};

use crate::error::StoreResult;

/// How long a seen fact counts: a row last written at `t` is live until `t + SEEN_HORIZON`
/// inclusive, and expired after.
pub const SEEN_HORIZON: Duration = Duration::from_secs(2 * 3_600);

/// What the store remembers of a public fact: fact key, revision, content hash, block number
/// and block hash for chain facts, and the retracted flag (A §3.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenFact {
    /// The fact.
    pub fact_key: FactKey,
    /// Its latest revision, hash and block.
    pub state: SeenState,
    /// Whether it was retracted and not seen again since.
    pub retracted: bool,
    /// The batch time of the latest write.
    pub seen_at: UtcMillis,
}

/// The content of a sighting: revision, content hash and, for a chain fact, its block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenState {
    /// The fact's revision.
    pub revision: u16,
    /// The hash of its content, without finality.
    pub content_hash: ContentHash,
    /// The block of a chain fact.
    pub block: Option<SeenBlock>,
}

/// The block a chain fact was seen in. A provisional fact has a number but no hash yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeenBlock {
    /// The block number.
    pub number: BlockNumber,
    /// The block hash, once known.
    pub hash: Option<BlockHash>,
}

/// One change to `seen_facts` in a batch: a first sighting, a new revision, a retraction or a
/// reinstatement.
///
/// A first sighting carries the batch time. It replaces a row seen before that time minus 2 h,
/// which `SeenFacts::lookup` no longer returns although the pruner may not have removed it yet,
/// and it conflicts only with a live row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenFactWrite {
    /// The fact.
    pub fact_key: FactKey,
    /// The batch time; it becomes the row's `seen_at`.
    pub at: UtcMillis,
    /// What changed.
    pub change: SeenChange,
}

/// What a [`SeenFactWrite`] does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeenChange {
    /// Not seen within 2 h: inserts the row, replacing an expired one; a live row is a conflict.
    First(SeenState),
    /// A new revision, or a retracted fact seen again: replaces the state and clears the
    /// retracted flag, inserting the row if the pruner removed it meanwhile.
    Update(SeenState),
    /// The fact did not happen: sets the retracted flag. A fact with no row has nothing to mark.
    Retract,
}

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
