//! Backfill on start, reconnect and lossy marks, per filter from `max(chain_cursor + 1,
//! covered_from)`, chunked per provider; S1 capped at 1 h with a gap row (A §3.3).
//!
//! Stub: U31 (milestone 2).
