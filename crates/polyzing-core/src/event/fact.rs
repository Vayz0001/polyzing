//! Fact keys and content hashes (A §3.7).
//!
//! Stub: U05 fills the builders for every row of A §3.7.

/// The identity of a fact across sources, replays and revisions: `leg:...`, `pos:...`,
/// `evt:<event_id>`, `mkt:...` or `sig:...` (A §3.7). Representation: U05.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FactKey {}

/// A hash of a fact's content that leaves out finality and receive-time defaults, so a
/// confirmation or a retried minimal request hashes the same (A §3.7, §6.7).
/// Representation: U05.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentHash {}
