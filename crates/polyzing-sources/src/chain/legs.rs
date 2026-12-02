//! Legs: closed fills become one `TradeLeg` per `(tx_hash, wallet, token_id, side, role)`, and a
//! later fill of the same leg is a new revision (A §3.3, §6.7).
//!
//! Stub: U28 fills [`LegAggregator`] (fields and methods) (milestone 2). Frozen by U2C: the
//! name.

/// Aggregates fills into legs and their revisions. Fields and methods: U28.
#[derive(Debug)]
pub struct LegAggregator {}
