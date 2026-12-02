//! Takeover by the standby after 10 s of hot staleness, probes of the hot provider every 30 s and
//! fail-back after 60 s of fresh hot heads: subscribe first, let the sequencer dedupe the overlap,
//! then unsubscribe the standby (A §3.3).
//!
//! Stub: U27 (milestone 2).
