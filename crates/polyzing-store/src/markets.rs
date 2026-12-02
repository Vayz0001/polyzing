//! The market catalogue, the token map and source cursors (A §3.5, §5, §10.2: `markets`, `tokens`,
//! `source_cursors`). Global rows: no tenant owns them, and no read here filters by one.
//!
//! Stub: U30 fills the placeholder types and the SQLite implementation (milestone 2). Frozen by
//! U2C: the names, the trait items and signatures, and the variants of [`SourceCursor`],
//! [`CursorKey`], [`ChainFilter`], [`TradeFeed`] and [`GammaOrder`], which the chain pipeline
//! (U31), the reconciler (U34) and lifecycle (U36) share with the catalogue (U30).
//!
//! None of these rows is written by `commit_batch`: each write is its own writer job. A source
//! persists a watermark only once the facts it covers are on the facts lane, and treats a replay
//! of the overlap as the no-op the engine makes it (A §6.7).

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::kinds::MarketStageKind;
use polyzing_core::ids::{BlockNumber, ConditionId, TokenId, Wallet};
use polyzing_core::seams::{MarketHit, MarketQuery, MarketSlug};

use crate::error::StoreResult;

/// A market of the Gamma catalogue: condition, question, slug, outcomes with their tokens, tags,
/// end date, protocol version, closed flag and Gamma's `updatedAt` (A §3.5). Fields: U30.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogueMarket {}

/// What the token map knows of one outcome token: its condition, outcome label and index and
/// protocol version, from `/v2/tokens` or the catalogue. Tokens are immutable, so an entry is
/// kept forever (A §5). Fields: U30.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenEntry {}

/// The market catalogue and the token map (U30).
pub trait MarketStore: Send + Sync {
    /// Inserts or replaces `markets` and the token entries of their outcomes, as a Gamma sync
    /// read them at `now`.
    fn upsert_markets(
        &self,
        markets: Vec<CatalogueMarket>,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// The catalogue markets among `conditions`, in one query; an unknown condition is absent.
    fn markets(
        &self,
        conditions: &[ConditionId],
    ) -> impl Future<Output = StoreResult<Vec<CatalogueMarket>>> + Send;

    /// Stores token entries resolved through `/v2/tokens`. An entry already stored is kept.
    fn put_tokens(&self, entries: Vec<TokenEntry>) -> impl Future<Output = StoreResult<()>> + Send;

    /// The stored entries among `tokens`, in one query; a token never resolved is absent.
    fn tokens(
        &self,
        tokens: &[TokenId],
    ) -> impl Future<Output = StoreResult<Vec<TokenEntry>>> + Send;

    /// Markets whose question or slug matches `query`, best match first, at most `limit`, for
    /// market pickers (`MarketSearch`, U37).
    fn search_markets(
        &self,
        query: &MarketQuery,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<MarketHit>>> + Send;

    /// The market with `slug`, from a pasted market URL.
    fn market_by_slug(
        &self,
        slug: &MarketSlug,
    ) -> impl Future<Output = StoreResult<Option<MarketHit>>> + Send;
}

/// Source cursors: chain coverage, reconcile and poll watermarks, and resolution stages (U30's
/// `source_cursors` table, A §10.2).
pub trait SourceCursors: Send + Sync {
    /// The stored cursors among `keys`, in one query; a key never set is absent.
    fn source_cursors(
        &self,
        keys: &[CursorKey],
    ) -> impl Future<Output = StoreResult<Vec<SourceCursor>>> + Send;

    /// Sets each of `cursors`, replacing the stored value of its key, at `now`, in one writer job.
    fn set_source_cursors(
        &self,
        cursors: Vec<SourceCursor>,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes the cursors of `keys`, such as the coverage of a wallet nobody follows any more
    /// once its rows are pruned; returns how many there were.
    fn delete_source_cursors(
        &self,
        keys: Vec<CursorKey>,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
}

/// One persisted source cursor (A §10.2 `source_cursors`): which cursor ([`CursorKey`]) and
/// its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceCursor {
    /// `covered_from` of a chain filter: its logs are covered from this block on. A runtime
    /// filter persists it before its backfill starts, and a filter is swept and backfilled from
    /// `max(chain_cursor + 1, covered_from)` (A §3.3).
    CoveredFrom {
        /// The filter.
        filter: ChainFilter,
        /// The first covered block.
        from: BlockNumber,
    },
    /// `reconciled_through` of a Data API trade feed: every eligible row up to this time was
    /// compared with the chain. It advances only over fully read pages (A §3.8).
    ReconciledThrough {
        /// The feed.
        feed: TradeFeed,
        /// The newest compared row time.
        through: UtcMillis,
    },
    /// The newest Gamma server timestamp an incremental read reached for one ordering; the next
    /// read goes back to it minus 30 s, never to local time (A §3.5).
    GammaWatermark {
        /// The ordering.
        order: GammaOrder,
        /// The newest server timestamp read.
        newest: UtcMillis,
    },
    /// The last resolution stage emitted for a watched condition, so only changes are emitted
    /// (A §3.4).
    ResolutionStage {
        /// The market's condition.
        condition: ConditionId,
        /// The stage emitted last.
        stage: MarketStageKind,
        /// Its revision (a second proposal after a dispute is revision 1).
        revision: u16,
    },
}

impl SourceCursor {
    /// Which cursor this is.
    #[must_use]
    pub const fn key(&self) -> CursorKey {
        match *self {
            Self::CoveredFrom { filter, .. } => CursorKey::CoveredFrom(filter),
            Self::ReconciledThrough { feed, .. } => CursorKey::ReconciledThrough(feed),
            Self::GammaWatermark { order, .. } => CursorKey::GammaWatermark(order),
            Self::ResolutionStage { condition, .. } => CursorKey::ResolutionStage(condition),
        }
    }
}

/// Which source cursor: a [`SourceCursor`] without its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CursorKey {
    /// A chain filter's `covered_from`.
    CoveredFrom(ChainFilter),
    /// A trade feed's `reconciled_through`.
    ReconciledThrough(TradeFeed),
    /// A Gamma ordering's watermark.
    GammaWatermark(GammaOrder),
    /// A watched condition's last emitted resolution stage.
    ResolutionStage(ConditionId),
}

/// A chain log filter whose coverage is tracked (A §3.3). Followed wallets are tracked one by
/// one, whatever chunk of 100 their subscription is in, so adding a wallet never moves another's
/// coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFilter {
    /// S1: taker `OrderFilled` logs of the three exchanges.
    Trades,
    /// S4: condition resolution events.
    Resolutions,
    /// S2 and S3 of one followed wallet: its fills as maker and its ERC-1155 transfers.
    Wallet(Wallet),
}

/// A Data API `/v2/trades` feed (A §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TradeFeed {
    /// `taker_only=true`: one row per taker leg.
    Taker,
    /// `taker_only=false`: maker and taker rows, read for followed wallets.
    Full,
}

/// A Gamma incremental read's ordering (A §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GammaOrder {
    /// `order=updatedAt`: changed markets.
    UpdatedAt,
    /// `order=createdAt`: new markets.
    CreatedAt,
    /// `closed=true&order=closedTime`: closures.
    ClosedTime,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn each_cursor_has_the_key_of_its_kind_and_subject() {
        let wallet: Wallet = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let condition: ConditionId =
            "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .parse()
                .unwrap();
        let at = UtcMillis::from_millis(1_764_504_000_000);
        let cursors = [
            SourceCursor::CoveredFrom {
                filter: ChainFilter::Trades,
                from: BlockNumber::new(5),
            },
            SourceCursor::CoveredFrom {
                filter: ChainFilter::Resolutions,
                from: BlockNumber::new(5),
            },
            SourceCursor::CoveredFrom {
                filter: ChainFilter::Wallet(wallet),
                from: BlockNumber::new(9),
            },
            SourceCursor::ReconciledThrough {
                feed: TradeFeed::Taker,
                through: at,
            },
            SourceCursor::ReconciledThrough {
                feed: TradeFeed::Full,
                through: at,
            },
            SourceCursor::GammaWatermark {
                order: GammaOrder::UpdatedAt,
                newest: at,
            },
            SourceCursor::GammaWatermark {
                order: GammaOrder::CreatedAt,
                newest: at,
            },
            SourceCursor::GammaWatermark {
                order: GammaOrder::ClosedTime,
                newest: at,
            },
            SourceCursor::ResolutionStage {
                condition,
                stage: MarketStageKind::ResolutionDisputed,
                revision: 1,
            },
        ];
        let keys: Vec<CursorKey> = cursors.iter().map(SourceCursor::key).collect();
        assert_eq!(
            keys,
            [
                CursorKey::CoveredFrom(ChainFilter::Trades),
                CursorKey::CoveredFrom(ChainFilter::Resolutions),
                CursorKey::CoveredFrom(ChainFilter::Wallet(wallet)),
                CursorKey::ReconciledThrough(TradeFeed::Taker),
                CursorKey::ReconciledThrough(TradeFeed::Full),
                CursorKey::GammaWatermark(GammaOrder::UpdatedAt),
                CursorKey::GammaWatermark(GammaOrder::CreatedAt),
                CursorKey::GammaWatermark(GammaOrder::ClosedTime),
                CursorKey::ResolutionStage(condition),
            ]
        );
        // Every cursor names its own row, so a set of them never overwrites itself.
        assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), keys.len());
        // A new value keeps the key: setting it replaces the row.
        let later = SourceCursor::CoveredFrom {
            filter: ChainFilter::Wallet(wallet),
            from: BlockNumber::new(90),
        };
        assert_eq!(later.key(), keys[2]);
    }
}
