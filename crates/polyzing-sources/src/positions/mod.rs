//! Followed wallets' positions (A §5): a seed from `/v2/positions` OPEN with `balanceOfBatch` at
//! the block before a wallet's coverage, the tracker's pending changes over finalized rows,
//! classification by operator then counterparty role, and the hourly OPEN audit.

pub mod audit;
pub mod classify;
pub mod seed;
pub mod tracker;
