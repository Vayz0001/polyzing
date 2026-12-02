//! The sequencer: logs keyed by `(block_hash, tx_hash, log_index)` with live, removed and
//! re-included states; S1 legs released on arrival; S2/S3 groups per (provider, subscription,
//! block) closed on that provider's head N+1, a 1 s fallback timer or a `blockHash` refetch;
//! per-(wallet, token) ordered release; the lowest held block for the finality cap; bounded S1
//! key retention (A §3.3).
//!
//! Stub: U28 fills [`Sequencer`] (fields and methods) (milestone 2). Frozen by U2C: the name.

/// Orders chain logs into releasable facts. Fields and methods: U28.
#[derive(Debug)]
pub struct Sequencer {}
