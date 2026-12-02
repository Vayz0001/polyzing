//! Decoders for `OrderFilled`, `TransferSingle` and `TransferBatch` (with `operator`), the
//! resolution events and the CTF and V2 settlement events used for classification; the
//! PositionManager module from a position id's top byte, so a combo leg gets `MarketLink::Combo`
//! without a lookup (A §3.3).
//!
//! A log decodes only from a registry contract whose role emits its event, so an ERC-1155 transfer
//! of some other token never reads as a position. The emitting contract's role sets the protocol.

use std::sync::atomic::{AtomicU64, Ordering};

use polyzing_core::event::kinds::{MarketLink, Role};
use polyzing_core::ids::{BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FillAmounts, FillError, Shares, Side, notional_and_price};
use polyzing_core::seams::ChainBlock;

use crate::chain::abi::{self, AbiError, Topic, Word, Words};
use crate::chain::contracts::{ContractRegistry, ContractRole};
use crate::chain::sequencer::LogKey;
use crate::chain::{ChainResolution, PayoutNumerator, RawLog};

/// A decoded log with its identity and place in the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedLog {
    /// The log's identity.
    pub key: LogKey,
    /// Its block.
    pub block: BlockNumber,
    /// Whether the provider says a reorg removed it.
    pub removed: bool,
    /// What it says.
    pub event: ChainEvent,
}

/// What a decoded log says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainEvent {
    /// An `OrderFilled`.
    Fill(Fill),
    /// A `TransferSingle` or `TransferBatch`.
    Transfer(Transfer),
    /// A CTF `ConditionResolution` or V2 `ConditionResolved`.
    Resolution(Resolution),
    /// A CTF or V2 split, merge, redeem or convert.
    Settlement(Settlement),
}

/// One order's `OrderFilled`, from that order's point of view [oc §A3].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fill {
    /// The exchange that emitted it.
    pub exchange: Wallet,
    /// The exchange's generation.
    pub protocol: ProtocolVersion,
    /// The order's wallet: every fill of a wallet, maker or taker, has it here.
    pub maker: Wallet,
    /// The counterparty: the taker's wallet on a maker order's fill, the exchange itself on the
    /// taker order's fill.
    pub taker: Wallet,
    /// The order's side.
    pub side: Side,
    /// The outcome token the order traded.
    pub token: TokenId,
    /// Collateral, shares and price.
    pub amounts: FillAmounts,
}

impl Fill {
    /// The order's role: the taker's fill is the one whose `taker` is the exchange.
    #[must_use]
    pub fn role(&self) -> Role {
        if self.taker == self.exchange {
            Role::Taker
        } else {
            Role::Maker
        }
    }
}

/// An ERC-1155 transfer on a ledger; a `TransferSingle` has one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The ledger that emitted it.
    pub ledger: Wallet,
    /// The ledger's generation.
    pub protocol: ProtocolVersion,
    /// Who moved the tokens: an exchange here makes the transfer a trade (A §5).
    pub operator: Wallet,
    /// The sender; `0x0` for a mint.
    pub from: Wallet,
    /// The receiver; `0x0` for a burn.
    pub to: Wallet,
    /// The tokens and amounts, in log order.
    pub items: Vec<TransferItem>,
}

/// One token of a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransferItem {
    /// The position id.
    pub token: TokenId,
    /// The amount moved, in micro-shares.
    pub amount: Shares,
}

/// A condition resolution, before its block's time is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// The resolved condition.
    pub condition_id: ConditionId,
    /// The generation that resolved it.
    pub protocol: ProtocolVersion,
    /// Each outcome slot's payout numerator, whole.
    pub payouts: Vec<PayoutNumerator>,
}

impl Resolution {
    /// The resolution as the chain task sends it, once its block is known.
    #[must_use]
    pub fn at(self, tx: TxHash, block: ChainBlock) -> ChainResolution {
        ChainResolution {
            condition_id: self.condition_id,
            protocol: self.protocol,
            payouts: self.payouts,
            tx,
            block,
        }
    }
}

/// A split, merge, redeem or convert, as a receipt shows it. Classification needs only its kind
/// (A §5), so the kind is all that is decoded: the V2 events' indexed parameters were never seen
/// live [oc §A2].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Settlement {
    /// What happened.
    pub kind: SettlementKind,
    /// The generation of the emitting contract.
    pub protocol: ProtocolVersion,
    /// The emitting contract: Conditional Tokens or a V2 module.
    pub contract: Wallet,
}

/// The kind of a settlement event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SettlementKind {
    /// Collateral split into a full set of outcome tokens.
    Split,
    /// A full set merged back into collateral.
    Merge,
    /// Resolved tokens redeemed for collateral.
    Redeem,
    /// Neg-risk No tokens converted.
    Convert,
}

/// A V2 position id's module, from its top byte [oc §A4].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PositionModule {
    /// 1: a binary market.
    Binary,
    /// 2: a neg-risk market.
    NegRisk,
    /// 3: a combo, unknown to `/v2/tokens` and `/v2/positions` (A §3.3).
    Combinatorial,
}

impl PositionModule {
    /// The module of `token` on a `PmV2` ledger or exchange. `None` for a CTF id, whose top
    /// byte is part of a hash, and for a top byte no module uses.
    #[must_use]
    pub fn of(protocol: ProtocolVersion, token: &TokenId) -> Option<Self> {
        if protocol != ProtocolVersion::PmV2 {
            return None;
        }
        match token.as_be_bytes().first() {
            Some(1) => Some(Self::Binary),
            Some(2) => Some(Self::NegRisk),
            Some(3) => Some(Self::Combinatorial),
            _ => None,
        }
    }
}

/// The condition of a V2 position id: its top 31 bytes (module byte first), padded with a zero
/// byte like every V2 condition id; the low byte is the outcome index.
#[must_use]
pub fn v2_condition(token: &TokenId) -> ConditionId {
    let mut bytes = *token.as_be_bytes();
    if let Some(outcome) = bytes.last_mut() {
        *outcome = 0;
    }
    ConditionId::from_bytes(bytes)
}

/// The market link of a token that needs no lookup: `MarketLink::Combo` for a V2 combo id.
/// `None` means the token resolver must look it up.
#[must_use]
pub fn market_link_without_lookup(
    protocol: ProtocolVersion,
    token: &TokenId,
) -> Option<MarketLink> {
    (PositionModule::of(protocol, token) == Some(PositionModule::Combinatorial)).then(|| {
        MarketLink::Combo {
            condition_id: v2_condition(token),
        }
    })
}

/// Why a log did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The log has no topics: an anonymous event.
    #[error("log without topic0")]
    NoTopic,
    /// topic0 is none of the decoded events.
    #[error("unknown topic0")]
    UnknownTopic,
    /// A decoded event from a contract outside the registry or with a role that does not emit
    /// it.
    #[error("{topic:?} from a contract that does not emit it")]
    UnexpectedContract {
        /// The event.
        topic: Topic,
    },
    /// The log's topics or data do not fit the event.
    #[error("{topic:?}: {error}")]
    Malformed {
        /// The event.
        topic: Topic,
        /// What does not fit.
        error: AbiError,
    },
    /// An `OrderFilled` whose amounts make no fill.
    #[error("OrderFilled: {0}")]
    Fill(#[from] FillError),
}

/// How many logs failed to decode, by reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeCounts {
    /// [`DecodeError::NoTopic`] and [`DecodeError::UnknownTopic`].
    pub unknown_topics: u64,
    /// [`DecodeError::UnexpectedContract`].
    pub unexpected_contracts: u64,
    /// [`DecodeError::Malformed`] and [`DecodeError::Fill`].
    pub malformed: u64,
}

/// Decodes logs against a registry and counts the ones that fail, also as
/// `chain_logs_undecoded_total{reason}`.
#[derive(Debug)]
pub struct Decoder {
    registry: ContractRegistry,
    unknown_topics: AtomicU64,
    unexpected_contracts: AtomicU64,
    malformed: AtomicU64,
}

impl Decoder {
    /// A decoder for the contracts of `registry`.
    #[must_use]
    pub fn new(registry: ContractRegistry) -> Self {
        Self {
            registry,
            unknown_topics: AtomicU64::new(0),
            unexpected_contracts: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
        }
    }

    /// The registry it decodes against.
    #[must_use]
    pub fn registry(&self) -> &ContractRegistry {
        &self.registry
    }

    /// `log` decoded.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for a log that is not a decoded event from a registry contract that
    /// emits it, or does not fit the event; each is counted.
    pub fn decode(&self, log: &RawLog) -> Result<DecodedLog, DecodeError> {
        match decode_event(&self.registry, log) {
            Ok(event) => Ok(DecodedLog {
                key: LogKey::of(log),
                block: log.block,
                removed: log.removed,
                event,
            }),
            Err(error) => {
                self.count(error);
                Err(error)
            }
        }
    }

    /// The failures counted so far.
    #[must_use]
    pub fn counts(&self) -> DecodeCounts {
        DecodeCounts {
            unknown_topics: self.unknown_topics.load(Ordering::Relaxed),
            unexpected_contracts: self.unexpected_contracts.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
        }
    }

    fn count(&self, error: DecodeError) {
        let (counter, reason) = match error {
            DecodeError::NoTopic | DecodeError::UnknownTopic => {
                (&self.unknown_topics, "unknown_topic")
            }
            DecodeError::UnexpectedContract { .. } => {
                (&self.unexpected_contracts, "unexpected_contract")
            }
            DecodeError::Malformed { .. } | DecodeError::Fill(_) => (&self.malformed, "malformed"),
        };
        counter.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("chain_logs_undecoded_total", "reason" => reason).increment(1);
    }
}

fn decode_event(registry: &ContractRegistry, log: &RawLog) -> Result<ChainEvent, DecodeError> {
    let topic0 = log.topics.first().ok_or(DecodeError::NoTopic)?;
    let topic = Topic::of(topic0).ok_or(DecodeError::UnknownTopic)?;
    let malformed = |error| DecodeError::Malformed { topic, error };
    let settlement = |kind, protocol| {
        ChainEvent::Settlement(Settlement {
            kind,
            protocol,
            contract: log.address,
        })
    };
    let ctf_settlement = |kind| {
        ctf_settlement(log, kind)
            .map(|()| settlement(kind, ProtocolVersion::CtfV1))
            .map_err(malformed)
    };
    let v2 = ProtocolVersion::PmV2;
    let role = registry.role(&log.address);
    let ctf_ledger = role == Some(ContractRole::Ledger(ProtocolVersion::CtfV1));
    let module = role == Some(ContractRole::Module);
    match (topic, role) {
        (Topic::OrderFilled, Some(ContractRole::Exchange(protocol))) => {
            fill(log, protocol).map(ChainEvent::Fill)
        }
        (Topic::TransferSingle | Topic::TransferBatch, Some(ContractRole::Ledger(protocol))) => {
            transfer(log, topic, protocol)
                .map(ChainEvent::Transfer)
                .map_err(malformed)
        }
        (Topic::CtfConditionResolution, _) if ctf_ledger => ctf_resolution(log)
            .map(ChainEvent::Resolution)
            .map_err(malformed),
        (Topic::V2ConditionResolved, _) if module => v2_resolution(log)
            .map(ChainEvent::Resolution)
            .map_err(malformed),
        (Topic::CtfPositionSplit, _) if ctf_ledger => ctf_settlement(SettlementKind::Split),
        (Topic::CtfPositionsMerge, _) if ctf_ledger => ctf_settlement(SettlementKind::Merge),
        (Topic::CtfPayoutRedemption, _) if ctf_ledger => ctf_settlement(SettlementKind::Redeem),
        (Topic::V2PositionsSplit, _) if module => Ok(settlement(SettlementKind::Split, v2)),
        (Topic::V2PositionsMerged, _) if module => Ok(settlement(SettlementKind::Merge, v2)),
        (Topic::V2PositionRedeemed, _) if module => Ok(settlement(SettlementKind::Redeem, v2)),
        (Topic::V2PositionConverted, _) if module => Ok(settlement(SettlementKind::Convert, v2)),
        _ => Err(DecodeError::UnexpectedContract { topic }),
    }
}

/// The log's topics after topic0, if it has exactly `N` of them.
fn indexed<const N: usize>(log: &RawLog) -> Result<[Word; N], AbiError> {
    let mismatch = AbiError::TopicCount {
        expected: N.saturating_add(1),
        found: log.topics.len(),
    };
    log.topics
        .get(1..)
        .and_then(|rest| <[Word; N]>::try_from(rest).ok())
        .ok_or(mismatch)
}

fn fill(log: &RawLog, protocol: ProtocolVersion) -> Result<Fill, DecodeError> {
    let malformed = |error| DecodeError::Malformed {
        topic: Topic::OrderFilled,
        error,
    };
    let [_order_hash, maker, taker] = indexed(log).map_err(malformed)?;
    let words = Words::new(&log.data)
        .and_then(|words| words.exactly(7))
        .map_err(malformed)?;
    let word = |index| words.word(index).map_err(malformed);
    let side = match abi::small_uint(&word(0)?).map_err(malformed)? {
        0 => Side::Buy,
        1 => Side::Sell,
        _ => return Err(malformed(AbiError::BadSide)),
    };
    Ok(Fill {
        exchange: log.address,
        protocol,
        maker: abi::address(&maker).map_err(malformed)?,
        taker: abi::address(&taker).map_err(malformed)?,
        side,
        token: TokenId::from_be_bytes(word(1)?),
        amounts: notional_and_price(side, word(2)?, word(3)?)?,
    })
}

fn transfer(log: &RawLog, topic: Topic, protocol: ProtocolVersion) -> Result<Transfer, AbiError> {
    let [operator, from, to] = indexed(log)?;
    let words = Words::new(&log.data)?;
    let items = if topic == Topic::TransferSingle {
        let words = words.exactly(2)?;
        vec![item(words.word(0)?, words.word(1)?)?]
    } else {
        let mut tails = words.tails(2);
        let ids = tails.uint_array(0)?;
        let values = tails.uint_array(1)?;
        tails.end()?;
        if ids.len() != values.len() {
            return Err(AbiError::LengthMismatch);
        }
        ids.into_iter()
            .zip(values)
            .map(|(id, value)| item(id, value))
            .collect::<Result<_, _>>()?
    };
    Ok(Transfer {
        ledger: log.address,
        protocol,
        operator: abi::address(&operator)?,
        from: abi::address(&from)?,
        to: abi::address(&to)?,
        items,
    })
}

fn item(id: Word, value: Word) -> Result<TransferItem, AbiError> {
    let amount = abi::small_uint(&value)
        .ok()
        .and_then(|micros| i64::try_from(micros).ok())
        .and_then(Shares::from_micros)
        .ok_or(AbiError::AmountTooLarge)?;
    Ok(TransferItem {
        token: TokenId::from_be_bytes(id),
        amount,
    })
}

fn ctf_resolution(log: &RawLog) -> Result<Resolution, AbiError> {
    let [condition, oracle, _question] = indexed(log)?;
    abi::address(&oracle)?;
    let words = Words::new(&log.data)?;
    let slots = abi::small_uint(&words.word(0)?)?;
    let mut tails = words.tails(2);
    let payouts = tails.uint_array(1)?;
    tails.end()?;
    if u64::try_from(payouts.len()).ok() != Some(slots) {
        return Err(AbiError::LengthMismatch);
    }
    Ok(Resolution {
        condition_id: ConditionId::from_bytes(condition),
        protocol: ProtocolVersion::CtfV1,
        payouts: payouts
            .into_iter()
            .map(PayoutNumerator::from_be_bytes)
            .collect(),
    })
}

/// Checks a Conditional Tokens settlement against its ABI; only its kind is kept. Split and
/// merge index (stakeholder, parentCollectionId, conditionId) and carry (collateralToken,
/// partition[], amount); a redemption indexes (redeemer, collateralToken, parentCollectionId)
/// and carries (conditionId, indexSets[], payout).
fn ctf_settlement(log: &RawLog, kind: SettlementKind) -> Result<(), AbiError> {
    let [holder, second, _] = indexed(log)?;
    abi::address(&holder)?;
    let words = Words::new(&log.data)?;
    if kind == SettlementKind::Redeem {
        abi::address(&second)?;
    } else {
        abi::address(&words.word(0)?)?;
    }
    // The array's tail starts after the three head words, so reading it shows they are there.
    let mut tails = words.tails(3);
    tails.uint_array(1)?;
    tails.end()
}

fn v2_resolution(log: &RawLog) -> Result<Resolution, AbiError> {
    let [condition] = indexed(log)?;
    // An indexed bytes31 is left-aligned in its topic, which is already the padded id.
    if condition.last() != Some(&0) {
        return Err(AbiError::NotBytes31);
    }
    let mut tails = Words::new(&log.data)?.tails(1);
    let payouts = tails.uint_array(0)?;
    tails.end()?;
    Ok(Resolution {
        condition_id: ConditionId::from_bytes(condition),
        protocol: ProtocolVersion::PmV2,
        payouts: payouts
            .into_iter()
            .map(PayoutNumerator::from_be_bytes)
            .collect(),
    })
}
