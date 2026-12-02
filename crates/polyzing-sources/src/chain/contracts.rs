//! The contract registry: the official contracts with their roles (the research list plus both
//! collateral adapters), a JSON override (`POLYZING_CONTRACTS_FILE`), and the diff against the
//! recorded contracts page that ./check runs (A §3.3).
//!
//! Stub: U28 fills [`ContractRegistry`] (fields and methods) (milestone 2). Frozen by U2C: the
//! names and [`ContractRole`]'s variants, which positions (U33) classify by.

use polyzing_core::ids::ProtocolVersion;

/// Every contract PolyZing reads, by address, with its role. Fields and methods: U28.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractRegistry {}

/// What a registry contract is, for subscriptions and position classification (A §3.3, §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractRole {
    /// An exchange that emits `OrderFilled`: CTF and NegRisk CTF (`CtfV1`), ExchangeV3
    /// (`PmV2`). As a transfer's operator or counterparty it makes the transfer a trade.
    Exchange(ProtocolVersion),
    /// An ERC-1155 ledger: Conditional Tokens (`CtfV1`) or the PositionManager (`PmV2`).
    Ledger(ProtocolVersion),
    /// A V2 module (binary, neg-risk, combinatorial): mints and resolutions.
    Module,
    /// The AutoRedeemer: a transfer to it is a redeem.
    Redeemer,
    /// The Neg Risk Adapter and the two collateral adapters: redeem, merge, split or convert,
    /// settled from the transaction's receipt.
    Adapter,
    /// The V2 Router: routed splits, merges and redeems.
    Router,
}
