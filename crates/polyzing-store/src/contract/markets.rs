//! The markets contract suite (milestone 2).
//!
//! Stub: U2C declared `run_markets`; U30 fills it.

use crate::batch::BatchCommitter;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::markets::{MarketStore, SourceCursors};

/// Runs the markets suite against `backend`: catalogue markets and token entries round-trip,
/// after a reopen too, and an upsert replaces a market while a stored token entry is kept;
/// batched reads return only what is stored, for empty, duplicate and unknown keys; search finds
/// by question and slug, best first, within its limit, and reads `%` and `_` in a query as
/// text; source cursors of every key kind round-trip whether set directly or committed as
/// `BatchItem::SourceCursor`, are replaced by a later value and deleted by key; a set of several
/// cursors is all or nothing, and a cursor in a batch that rolls back is not written. The rows are
/// global, so there is no tenant to isolate.
#[expect(clippy::todo, reason = "stub: U30")]
pub async fn run_markets<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + MarketStore + SourceCursors,
{
    todo!()
}
