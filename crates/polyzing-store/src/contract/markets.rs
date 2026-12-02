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
/// text; `covered_from` set directly round-trips and a later set replaces it, all or nothing
/// for several filters; every cursor kind committed as `BatchItem::SourceCursor` round-trips, a
/// later commit replaces it and a batch that rolls back writes none; cursors are deleted by key.
/// The rows are global, so there is no tenant to isolate.
#[expect(clippy::todo, reason = "stub: U30")]
pub async fn run_markets<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + MarketStore + SourceCursors,
{
    todo!()
}
