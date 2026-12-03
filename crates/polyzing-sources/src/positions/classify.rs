//! Transfer classification (A §5): an exchange as `operator` makes a trade, also in a direct
//! match where the tokens move wallet to wallet. Otherwise the other side's registry role
//! decides: an exchange is a trade; the AutoRedeemer a redeem; an adapter, the router, a V2
//! module or `0x0` a redeem, merge, split or convert, read from the transaction's receipt;
//! anything else a transfer in or out. A trade's kind (open, add, reduce, close) comes from the
//! size change.

use polyzing_core::event::kinds::PositionChangeKind;
use polyzing_core::ids::Wallet;

use crate::chain::contracts::{ContractRegistry, ContractRole};
use crate::chain::decode::{ChainEvent, SettlementKind, Transfer};
use crate::chain::pipeline::DecodedReceipt;

/// The zero address: the other side of a mint or a burn.
const ZERO: Wallet = Wallet::from_bytes([0; 20]);

/// What one transfer did to one of the followed wallets on its sides, before its size change is
/// known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// A trade on an exchange.
    Trade,
    /// Tokens sent to the AutoRedeemer: a redeem.
    Redeem,
    /// A split, merge, redeem or convert, whose kind the transaction's receipt shows.
    Settlement,
    /// Tokens moved to or from another wallet outside a trade.
    Transfer,
}

/// The class of `transfer` for `wallet`, its sender or receiver: by the operator first, then by
/// the role of the other side.
#[must_use]
pub fn classify(registry: &ContractRegistry, wallet: Wallet, transfer: &Transfer) -> Class {
    if matches!(
        registry.role(&transfer.operator),
        Some(ContractRole::Exchange(_))
    ) {
        return Class::Trade;
    }
    let other = if transfer.from == wallet {
        transfer.to
    } else {
        transfer.from
    };
    if other == ZERO {
        return Class::Settlement;
    }
    match registry.role(&other) {
        Some(ContractRole::Exchange(_)) => Class::Trade,
        Some(ContractRole::Redeemer) => Class::Redeem,
        Some(ContractRole::Adapter | ContractRole::Router | ContractRole::Module) => {
            Class::Settlement
        }
        Some(ContractRole::Ledger(_)) | None => Class::Transfer,
    }
}

/// The one kind of settlement `receipt` shows; `None` when it shows none, or several kinds, which
/// leaves the transfer generic.
#[must_use]
pub fn settled(receipt: &DecodedReceipt) -> Option<SettlementKind> {
    let mut kinds = receipt.logs.iter().filter_map(|log| match &log.event {
        ChainEvent::Settlement(settlement) => Some(settlement.kind),
        ChainEvent::Fill(_) | ChainEvent::Transfer(_) | ChainEvent::Resolution(_) => None,
    });
    let first = kinds.next()?;
    kinds.all(|kind| kind == first).then_some(first)
}

/// How a position changed: a trade by its sizes, a settlement by its kind, otherwise a transfer
/// in or out. `None` when the size did not change.
#[must_use]
pub fn change_kind(
    class: Class,
    settlement: Option<SettlementKind>,
    before: i64,
    after: i64,
) -> Option<PositionChangeKind> {
    if before == after {
        return None;
    }
    let grew = after > before;
    Some(match (class, settlement) {
        (Class::Trade, _) => match (before, after) {
            (0, _) => PositionChangeKind::Open,
            (_, 0) => PositionChangeKind::Close,
            _ if grew => PositionChangeKind::Add,
            _ => PositionChangeKind::Reduce,
        },
        (Class::Redeem, _) => PositionChangeKind::Redeem,
        (Class::Settlement, Some(SettlementKind::Split)) => PositionChangeKind::Split,
        (Class::Settlement, Some(SettlementKind::Merge)) => PositionChangeKind::Merge,
        (Class::Settlement, Some(SettlementKind::Redeem)) => PositionChangeKind::Redeem,
        (Class::Settlement, Some(SettlementKind::Convert)) => PositionChangeKind::Convert,
        (Class::Settlement, None) | (Class::Transfer, _) if grew => PositionChangeKind::TransferIn,
        (Class::Settlement, None) | (Class::Transfer, _) => PositionChangeKind::TransferOut,
    })
}
