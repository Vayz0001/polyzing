//! Per-filter `covered_from`, persisted before a runtime filter's backfill; idle starts at head
//! with a gap row (A §3.3).
//!
//! Each filter (S1, S4, each followed wallet) is covered from its own block on: a filter is swept
//! and backfilled from `max(chain_cursor + 1, covered_from)`, and a fetched log counts only where
//! a filter that matches it covers its block, so a wallet added late never alerts anything older
//! than its seeding block. S1 reaches back at most an hour; what the cap leaves out is a gap.

use std::collections::BTreeMap;

use polyzing_core::event::kinds::Role;
use polyzing_core::ids::{BlockNumber, Wallet};
use polyzing_core::seams::{ChainFilter, SourceCursor};

use crate::chain::decode::{ChainEvent, DecodedLog};

/// How far back an S1 backfill reaches, in blocks: an hour of two-second blocks (A §3.3).
pub const S1_BACKFILL_CAP_BLOCKS: u64 = 1_800;

/// The first covered block of every running filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    from: BTreeMap<ChainFilter, BlockNumber>,
}

impl Coverage {
    /// No filter covered.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The `covered_from` values among stored `cursors`.
    #[must_use]
    pub fn stored(cursors: &[SourceCursor]) -> BTreeMap<ChainFilter, BlockNumber> {
        cursors
            .iter()
            .filter_map(|cursor| match *cursor {
                SourceCursor::CoveredFrom { filter, from } => Some((filter, from)),
                SourceCursor::ReconciledThrough { .. }
                | SourceCursor::GammaWatermark { .. }
                | SourceCursor::ResolutionStage { .. } => None,
            })
            .collect()
    }

    /// The first covered block of `filter`, while it runs.
    #[must_use]
    pub fn get(&self, filter: ChainFilter) -> Option<BlockNumber> {
        self.from.get(&filter).copied()
    }

    /// Covers `filter` from `from` on.
    pub fn set(&mut self, filter: ChainFilter, from: BlockNumber) {
        self.from.insert(filter, from);
    }

    /// Stops covering `filter`.
    pub fn remove(&mut self, filter: ChainFilter) {
        self.from.remove(&filter);
    }

    /// Forgets every filter.
    pub fn clear(&mut self) {
        self.from.clear();
    }

    /// Where `filter` is swept and backfilled from: `max(cursor + 1, covered_from)`, or
    /// `None` while it does not run (A §3.3).
    #[must_use]
    pub fn start(&self, filter: ChainFilter, cursor: Option<BlockNumber>) -> Option<BlockNumber> {
        let from = self.get(filter)?;
        Some(cursor.map_or(from, |cursor| from.max(next(cursor))))
    }

    /// Whether `filter` covers `block`.
    #[must_use]
    pub fn covers_block(&self, filter: ChainFilter, block: BlockNumber) -> bool {
        self.get(filter).is_some_and(|from| block >= from)
    }

    /// Whether a running filter that matches `log` covers its block: S1 for a taker fill, the
    /// order's wallet for a fill, either side's wallet for a transfer, S4 for a resolution.
    #[must_use]
    pub fn covers(&self, log: &DecodedLog) -> bool {
        match &log.event {
            ChainEvent::Fill(fill) => {
                (fill.role() == Role::Taker && self.covers_block(ChainFilter::Trades, log.block))
                    || self.covers_block(ChainFilter::Wallet(fill.maker), log.block)
            }
            ChainEvent::Transfer(transfer) => {
                self.covers_block(ChainFilter::Wallet(transfer.from), log.block)
                    || self.covers_block(ChainFilter::Wallet(transfer.to), log.block)
            }
            ChainEvent::Resolution(_) => self.covers_block(ChainFilter::Resolutions, log.block),
            ChainEvent::Settlement(_) => false,
        }
    }

    /// Whether a running filter covers the leg of `wallet` as `role` at `block`.
    #[must_use]
    pub fn covers_leg(&self, wallet: Wallet, role: Role, block: BlockNumber) -> bool {
        (role == Role::Taker && self.covers_block(ChainFilter::Trades, block))
            || self.covers_block(ChainFilter::Wallet(wallet), block)
    }

    /// The running filters.
    pub fn filters(&self) -> impl Iterator<Item = ChainFilter> + '_ {
        self.from.keys().copied()
    }
}

/// The block after `block`.
#[must_use]
pub const fn next(block: BlockNumber) -> BlockNumber {
    BlockNumber::new(block.get().saturating_add(1))
}

/// The block before `block`, or `None` for block 0.
#[must_use]
pub const fn previous(block: BlockNumber) -> Option<BlockNumber> {
    match block.get().checked_sub(1) {
        Some(number) => Some(BlockNumber::new(number)),
        None => None,
    }
}

/// Where an S1 backfill from `from` up to `head` starts once capped at an hour, and the
/// range the cap leaves out, if any.
#[must_use]
pub fn capped_start(
    from: BlockNumber,
    head: BlockNumber,
) -> (BlockNumber, Option<(BlockNumber, BlockNumber)>) {
    let earliest = BlockNumber::new(head.get().saturating_sub(S1_BACKFILL_CAP_BLOCKS));
    if from >= earliest {
        return (from, None);
    }
    let left_out = previous(earliest).map(|through| (from, through));
    (earliest, left_out)
}

/// The blocks a filter started from idle at `from` leaves uncovered after `cursor`, if any:
/// nothing was covered before the first cursor, so a first start leaves no gap.
#[must_use]
pub fn idle_gap(
    cursor: Option<BlockNumber>,
    from: BlockNumber,
) -> Option<(BlockNumber, BlockNumber)> {
    let first = next(cursor?);
    let through = previous(from)?;
    (first <= through).then_some((first, through))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(number: u64) -> BlockNumber {
        BlockNumber::new(number)
    }

    #[test]
    fn a_filter_starts_after_the_cursor_or_at_its_coverage() {
        let mut coverage = Coverage::new();
        assert_eq!(coverage.start(ChainFilter::Trades, Some(n(10))), None);
        coverage.set(ChainFilter::Trades, n(5));
        coverage.set(ChainFilter::Resolutions, n(50));
        assert_eq!(
            coverage.start(ChainFilter::Trades, Some(n(10))),
            Some(n(11))
        );
        assert_eq!(coverage.start(ChainFilter::Trades, None), Some(n(5)));
        assert_eq!(
            coverage.start(ChainFilter::Resolutions, Some(n(10))),
            Some(n(50))
        );
        assert!(!coverage.covers_block(ChainFilter::Resolutions, n(49)));
        assert!(coverage.covers_block(ChainFilter::Resolutions, n(50)));
    }

    #[test]
    fn the_s1_cap_leaves_a_gap_only_past_an_hour() {
        assert_eq!(capped_start(n(9_000), n(10_000)), (n(9_000), None));
        assert_eq!(capped_start(n(8_200), n(10_000)), (n(8_200), None));
        assert_eq!(
            capped_start(n(4_600), n(10_000)),
            (n(8_200), Some((n(4_600), n(8_199))))
        );
        assert_eq!(capped_start(n(0), n(100)), (n(0), None));
    }

    #[test]
    fn an_idle_start_leaves_a_gap_after_the_cursor() {
        assert_eq!(idle_gap(None, n(100)), None);
        assert_eq!(idle_gap(Some(n(99)), n(100)), None);
        assert_eq!(idle_gap(Some(n(100)), n(100)), None);
        assert_eq!(idle_gap(Some(n(90)), n(100)), Some((n(91), n(99))));
        assert_eq!(idle_gap(Some(n(0)), n(0)), None);
    }
}
