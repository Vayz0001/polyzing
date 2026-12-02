//! The CU governor: a keyless standby carries S1 only while projected compute units last over 10
//! days; otherwise S1 falls back to the Data API failover cadence with `system.feed_degraded` (A
//! §3.3, §3.10).
//!
//! Stub: U27 (milestone 2).
