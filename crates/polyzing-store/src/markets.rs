//! The market catalogue, the token map and source cursors (A §3.5, §5, §10.2: `markets`, `tokens`,
//! `source_cursors`). Global rows: no tenant owns them, and no read here filters by one.
//!
//! Stub: U30 fills the placeholder types and the SQLite implementation (milestone 2). Frozen by
//! U2C: the names and the trait items and signatures. The cursor types,
//! `polyzing_core::seams::SourceCursor` and `CursorKey`, live in core because they travel the
//! facts lane.
//!
//! Catalogue and token rows are their own writer jobs. A source cursor that covers facts
//! (`reconciled_through`, the Gamma watermarks, the resolution stages) is committed by
//! `commit_batch` (`BatchItem::SourceCursor`, sent as `FactsItem::Cursor` after those facts), so
//! a crash never leaves it past facts that were not committed (A §6.7). Only `covered_from`,
//! which must be stored before its backfill starts, is set directly.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{BlockNumber, ConditionId, TokenId};
use polyzing_core::seams::{
    ChainFilter, CursorKey, MarketHit, MarketQuery, MarketSlug, SourceCursor,
};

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
/// `source_cursors` table, A §10.2). Advances that cover facts are written only by
/// `commit_batch` (`BatchItem::SourceCursor`); this trait reads every cursor and writes only
/// `covered_from`.
pub trait SourceCursors: Send + Sync {
    /// The stored cursors among `keys`, in one query; a key never set is absent.
    fn source_cursors(
        &self,
        keys: &[CursorKey],
    ) -> impl Future<Output = StoreResult<Vec<SourceCursor>>> + Send;

    /// Sets `covered_from` of each filter, replacing its stored value, in one writer job: a
    /// runtime filter's coverage, stored before its backfill starts. Every other cursor covers
    /// facts and commits with them, so this is the only direct cursor write.
    fn set_coverage(
        &self,
        coverage: Vec<(ChainFilter, BlockNumber)>,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes the cursors of `keys`, such as the coverage of a wallet nobody follows any more
    /// once its rows are pruned; returns how many there were.
    fn delete_source_cursors(
        &self,
        keys: Vec<CursorKey>,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
}
