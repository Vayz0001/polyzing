//! The `/v2/resolutions` poller every 30 s for watched markets, emitting only stage changes kept in
//! `source_cursors`; each stage's cursor is sent as `FactsItem::Cursor` after its fact (A §3.4).
//!
//! Stub: U36 (milestone 2).
