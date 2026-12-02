//! Book shards of at most 300 tokens, each a task that reads its socket, keeps books and detectors
//! and offers edges without awaiting the engine, coalescing per `(rule_version, group)` (A §3.6).
//!
//! Stub: U35 (milestone 2).
