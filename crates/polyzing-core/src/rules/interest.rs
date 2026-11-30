//! What compiled rule sets need from sources (A §3.12).
//!
//! Stub: U10 fills `SourceInterest` and `CompiledSet::interest`.

/// The wallets, tokens and markets that active and shadow rules need, with refcounts, and the
/// source parts that must run for them. Empty for an empty set. Fields: U10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceInterest {}
