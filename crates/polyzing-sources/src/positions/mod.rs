//! Followed wallets' positions (A §5): seeding from `/v2/positions` OPEN with `balanceOfBatch` at
//! `finalized`, the tracker's pending suffix over finalized rows, classification by operator then
//! counterparty role, and the hourly OPEN audit.
//!
//! Stub: U33 (milestone 2).

pub mod audit;
pub mod classify;
pub mod seed;
pub mod tracker;
