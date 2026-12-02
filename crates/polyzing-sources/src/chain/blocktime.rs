//! Block times by number, for `occurred_at` and the reconciler's and audit's
//! `block_time(chain_cursor)`.
//!
//! The chain task remembers every head and fetched header by number, so a fact gets its own
//! block's time. A log can arrive before its block's head; its time is then estimated from the
//! nearest known block at Polygon's two-second block time. That is close enough for `max_age`
//! and the activation check, and a content hash never includes it.

use std::collections::BTreeMap;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::BlockNumber;
use polyzing_core::seams::ChainBlock;

/// Polygon PoS makes a block about every two seconds.
pub const BLOCK_INTERVAL: Duration = Duration::from_secs(2);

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

    /// The header of block `number`, if it is remembered.
    #[must_use]
    pub fn get(&self, number: BlockNumber) -> Option<ChainBlock> {
        self.blocks.get(&number).copied()
    }

    /// The time of block `number`: its header's, else estimated from the nearest remembered
    /// block at [`BLOCK_INTERVAL`]; `None` while no block is known.
    #[must_use]
    pub fn time_of(&self, number: BlockNumber) -> Option<UtcMillis> {
        if let Some(block) = self.blocks.get(&number) {
            return Some(block.time);
        }
        let below = self
            .blocks
            .range(..number)
            .next_back()
            .map(|(_, block)| *block);
        let above = self.blocks.range(number..).next().map(|(_, block)| *block);
        let distance = |block: &ChainBlock| block.number.get().abs_diff(number.get());
        let nearest = match (below, above) {
            (Some(below), Some(above)) if distance(&above) < distance(&below) => above,
            (Some(below), _) => below,
            (None, Some(above)) => above,
            (None, None) => return None,
        };
        let blocks = u32::try_from(distance(&nearest)).unwrap_or(u32::MAX);
        let offset = BLOCK_INTERVAL.saturating_mul(blocks);
        Some(if nearest.number < number {
            nearest.time.saturating_add(offset)
        } else {
            nearest.time.saturating_sub(offset)
        })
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
    fn a_known_block_has_its_own_time_and_others_are_estimated_from_the_nearest() {
        let mut times = BlockTimes::new();
        assert_eq!(times.time_of(BlockNumber::new(5)), None);
        times.record(block(100, 1_000));
        times.record(block(110, 1_021));
        assert_eq!(
            times.time_of(BlockNumber::new(100)),
            Some(UtcMillis::from_millis(1_000_000))
        );
        assert_eq!(
            times.time_of(BlockNumber::new(102)),
            Some(UtcMillis::from_millis(1_004_000))
        );
        assert_eq!(
            times.time_of(BlockNumber::new(109)),
            Some(UtcMillis::from_millis(1_019_000))
        );
        assert_eq!(
            times.time_of(BlockNumber::new(112)),
            Some(UtcMillis::from_millis(1_025_000))
        );
        assert_eq!(
            times.time_of(BlockNumber::new(99)),
            Some(UtcMillis::from_millis(998_000))
        );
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
