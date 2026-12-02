//! RPC providers: WSS `eth_subscribe` logs and heads through the net crate's reader, HTTPS
//! `eth_getLogs` chunked per provider, `eth_call` (`balanceOfBatch`), `eth_getBlockByNumber`
//! and `eth_getTransactionReceipt`; staleness on receipt time; hot and standby roles (A §3.3,
//! §3.9).
//!
//! Stub: U27 fills [`Provider`] and [`ProviderConfig`] (fields and methods) (milestone 2).
//! Frozen by U2C: the names and [`ProviderRole`]'s variants.

/// One provider's configuration: its name, WSS and HTTPS endpoints, whether it is keyed, and the
/// widest `eth_getLogs` range it serves (100 blocks on dRPC free, 1,000 on publicnode).
/// Fields: U27.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {}

/// A connected Polygon RPC provider. Fields and methods: U27.
#[derive(Debug)]
pub struct Provider {}

/// Which part a provider plays (A §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderRole {
    /// Carries the live subscriptions. Keyed RPCs can run two hot.
    Hot,
    /// Serves receipts and lagging sweeps, takes the subscriptions over after 10 s of hot
    /// staleness and gives them back after 60 s of fresh hot heads.
    Standby,
}
