//! Block times by number, for `occurred_at` and the reconciler's and audit's
//! `block_time(chain_cursor)`.
//!
//! The chain task remembers every head and fetched header by number. A fact takes the time of
//! the header with its own block's hash, never an estimate: the engine compares `occurred_at`
//! with a rule version's activation exactly, so a neighbour's or another fork's time could
//! deliver a fact it must only record, or the reverse. A header not remembered, or remembered for
//! another fork, is read by hash.

use std::collections::BTreeMap;

use polyzing_core::ids::BlockNumber;
use polyzing_core::seams::ChainBlock;

/// How many blocks below the newest one are remembered: more than the 400-block pending cap and
/// a sweep's range, so every block the chain task still holds keeps its header.
pub const REMEMBERED_BLOCKS: u64 = 2_048;

/// Headers by number, the newest [`REMEMBERED_BLOCKS`] of them.
#[derive(Clone, Debug, Default)]
pub struct BlockTimes {
    blocks: BTreeMap<BlockNumber, ChainBlock>,
}

impl BlockTimes {
    /// No block known.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Remembers `block`, a head or a fetched header; a later header of the same number (a
    /// reorg) replaces it. Blocks more than [`REMEMBERED_BLOCKS`] below the newest are forgotten.
    pub fn record(&mut self, block: ChainBlock) {
        self.blocks.insert(block.number, block);
        let Some(newest) = self.blocks.last_key_value().map(|(number, _)| *number) else {
            return;
        };
        let floor = BlockNumber::new(newest.get().saturating_sub(REMEMBERED_BLOCKS));
        while let Some(oldest) = self.blocks.first_entry() {
            if *oldest.key() >= floor {
                break;
            }
            oldest.remove();
        }
    }

    /// The header remembered for block `number`, which may be another fork's block than the
    /// one asked about: compare its hash.
    #[must_use]
    pub fn get(&self, number: BlockNumber) -> Option<ChainBlock> {
        self.blocks.get(&number).copied()
    }

    /// How many headers are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Whether no header is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::clock::UtcMillis;
    use polyzing_core::ids::BlockHash;

    use super::*;

    fn block(n: u64, seconds: i64) -> ChainBlock {
        ChainBlock {
            number: BlockNumber::new(n),
            hash: BlockHash::from_bytes([1; 32]),
            time: UtcMillis::from_millis(seconds * 1_000),
        }
    }

    #[test]
    fn only_the_newest_blocks_are_remembered() {
        let mut times = BlockTimes::new();
        for n in 0..REMEMBERED_BLOCKS + 10 {
            times.record(block(n, i64::try_from(n).unwrap()));
        }
        assert_eq!(times.len(), usize::try_from(REMEMBERED_BLOCKS + 1).unwrap());
        // The newest is REMEMBERED_BLOCKS + 9; exactly REMEMBERED_BLOCKS below it is kept.
        assert!(times.get(BlockNumber::new(8)).is_none());
        assert!(times.get(BlockNumber::new(9)).is_some());
        // An older header still lands, and goes again at the next record.
        times.record(block(1, 1));
        times.record(block(REMEMBERED_BLOCKS + 10, 0));
        assert!(times.get(BlockNumber::new(1)).is_none());
    }
}
