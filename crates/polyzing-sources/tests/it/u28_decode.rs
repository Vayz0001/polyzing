//! U28 (milestone 2): golden decodes, exact prices, taker legs, combo legs, the registry diff and
//! unknown topics.

#![cfg(test)]

use std::str::FromStr;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::kinds::{MarketLink, Role, TradeLeg};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{FillAmounts, FillError, Price, Shares, Side, Usdc};
use polyzing_core::seams::ChainBlock;
use polyzing_sources::chain::abi::{self, AbiError, Topic};
use polyzing_sources::chain::contracts::{ContractRegistry, ContractRole, RegistryError};
use polyzing_sources::chain::decode::{
    ChainEvent, DecodeCounts, DecodeError, DecodedLog, Decoder, Fill, PositionModule, Resolution,
    Settlement, SettlementKind, Transfer, TransferItem, market_link_without_lookup, v2_condition,
};
use polyzing_sources::chain::legs::{LegAggregator, LegUpdate};
use polyzing_sources::chain::sequencer::{Release, SequencedLog, Stream, Subscription};
use polyzing_sources::chain::{PayoutNumerator, ProviderName, RawLog};
use proptest::prelude::*;
use serde_json::Value;

const EXCHANGE_V3: &str = "0xe3333700ca9d93003f00f0f71f8515005f6c00aa";
const CTF_EXCHANGE: &str = "0xe111180000d2663c0091e4f400237545b87b996b";
const NEG_RISK_EXCHANGE: &str = "0xe2222d279d744050d28e00520010520000310f59";
const CONDITIONAL_TOKENS: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";
const POSITION_MANAGER: &str = "0x006f54f7f9a22e0000cc2ab60031000000ae9fef";
const BINARY_MODULE: &str = "0x1000008dd9001b968442c1000017eae6e0da00ba";
const NEG_RISK_COLLATERAL_ADAPTER: &str = "0xada2005600dec949baf300f4c6120000bdb6eaab";
const PUSD: &str = "0xc011a7e12a19f7b1f670d46f03b03f3342e82dfb";
const ZERO: &str = "0x0000000000000000000000000000000000000000";
const ROUTER: &str = "0x12121212006e4CD160D18e3f00711DA5c3372600";

fn wallet(text: &str) -> Wallet {
    Wallet::from_str(text).unwrap()
}

fn token(digits: &str) -> TokenId {
    TokenId::from_str(digits).unwrap()
}

fn fixture_text(name: &str) -> String {
    let path = format!(
        "{}/../polyzing-testkit/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap()
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&fixture_text(name)).unwrap()
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap().as_bytes();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_number(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().strip_prefix("0x").unwrap(), 16).unwrap()
}

/// A JSON-RPC log object as a `RawLog`.
fn raw_log(log: &Value) -> RawLog {
    RawLog {
        address: wallet(log["address"].as_str().unwrap()),
        topics: log["topics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|topic| <[u8; 32]>::try_from(hex_bytes(topic.as_str().unwrap())).unwrap())
            .collect(),
        data: hex_bytes(log["data"].as_str().unwrap()),
        block: BlockNumber::new(hex_number(&log["blockNumber"])),
        block_hash: BlockHash::from_str(log["blockHash"].as_str().unwrap()).unwrap(),
        tx: TxHash::from_str(log["transactionHash"].as_str().unwrap()).unwrap(),
        log_index: u32::try_from(hex_number(&log["logIndex"])).unwrap(),
        removed: log["removed"].as_bool().unwrap(),
    }
}

/// Every log of a recorded receipt.
fn receipt(name: &str) -> Vec<RawLog> {
    fixture(&format!("chain/{name}"))["result"]["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(raw_log)
        .collect()
}

fn at(logs: &[RawLog], index: u32) -> &RawLog {
    logs.iter().find(|log| log.log_index == index).unwrap()
}

fn decoder() -> Decoder {
    Decoder::new(ContractRegistry::polygon())
}

fn fill_of(event: ChainEvent) -> Option<Fill> {
    match event {
        ChainEvent::Fill(fill) => Some(fill),
        _ => None,
    }
}

fn transfer_of(event: ChainEvent) -> Option<Transfer> {
    match event {
        ChainEvent::Transfer(transfer) => Some(transfer),
        _ => None,
    }
}

fn settlement_of(event: ChainEvent) -> Option<Settlement> {
    match event {
        ChainEvent::Settlement(settlement) => Some(settlement),
        _ => None,
    }
}

fn resolution_of(event: ChainEvent) -> Option<Resolution> {
    match event {
        ChainEvent::Resolution(resolution) => Some(resolution),
        _ => None,
    }
}

fn revised(update: LegUpdate) -> Option<(TradeLeg, u16)> {
    match update {
        LegUpdate::Revised { leg, revision, .. } => Some((*leg, revision)),
        _ => None,
    }
}

fn decoded_fill(decoder: &Decoder, log: &RawLog) -> Fill {
    fill_of(decoder.decode(log).unwrap().event).expect("a fill")
}

fn decoded_transfer(decoder: &Decoder, log: &RawLog) -> Transfer {
    transfer_of(decoder.decode(log).unwrap().event).expect("a transfer")
}

fn usdc(micros: i64) -> Usdc {
    Usdc::from_micros(micros).unwrap()
}

fn shares(micros: i64) -> Shares {
    Shares::from_micros(micros).unwrap()
}

fn price(micros: u32) -> Price {
    Price::from_micros(micros).unwrap()
}

/// Releases `logs` as one batch, as the sequencer does when a group closes.
fn legs_of(logs: Vec<DecodedLog>) -> Vec<LegUpdate> {
    let provider = ProviderName::new("publicnode").unwrap();
    let released: Vec<Release> = logs
        .into_iter()
        .zip(1u64..)
        .map(|(log, observed)| {
            Release::Log(SequencedLog {
                provider: provider.clone(),
                subscription: Subscription {
                    stream: Stream::WalletFills,
                    chunk: 0,
                },
                log,
                delayed: false,
                observed,
            })
        })
        .collect();
    LegAggregator::new().apply(&released)
}

#[test]
fn a_v2_taker_fill_decodes_exactly() {
    let decoder = decoder();
    let logs = receipt("receipt_v2_fill.json");
    let fill = decoded_fill(&decoder, at(&logs, 42));
    assert_eq!(
        fill,
        Fill {
            exchange: wallet(EXCHANGE_V3),
            protocol: ProtocolVersion::PmV2,
            maker: wallet("0x50ea9d870f0347402afbf9d42713bb857bda5963"),
            taker: wallet(EXCHANGE_V3),
            side: Side::Sell,
            token: token(
                "836732785972065108950778308540740425831866856624190739106550296833918238721"
            ),
            amounts: FillAmounts {
                notional: usdc(5_900),
                shares: shares(10_000),
                price: price(590_000),
            },
        }
    );
    assert_eq!(fill.role(), Role::Taker);
    assert_eq!(
        PositionModule::of(fill.protocol, &fill.token),
        Some(PositionModule::Binary)
    );
    assert_eq!(market_link_without_lookup(fill.protocol, &fill.token), None);

    // The S1 log of the same block is the same log, and every S1 log is a V2 taker fill.
    let s1 = fixture("chain/logs_v2_block_taker_legs.json");
    let s1: Vec<RawLog> = s1["result"]
        .as_array()
        .unwrap()
        .iter()
        .map(raw_log)
        .collect();
    assert_eq!(s1.len(), 26);
    let same = s1.iter().find(|log| log.tx == at(&logs, 42).tx).unwrap();
    assert_eq!(decoder.decode(same), decoder.decode(at(&logs, 42)));
    for log in &s1 {
        let fill = decoded_fill(&decoder, log);
        assert_eq!(fill.role(), Role::Taker);
        assert_eq!(fill.protocol, ProtocolVersion::PmV2);
    }
    assert_eq!(decoder.counts(), DecodeCounts::default());
}

#[test]
fn a_v2_mint_match_keys_legs_by_wallet_and_token() {
    let decoder = decoder();
    let logs = receipt("receipt_v2_mint_match.json");
    let maker_side =
        token("805411381993994176687239810476741076564418935212211289085508033236810334209");
    let taker_side =
        token("805411381993994176687239810476741076564418935212211289085508033236810334208");
    let maker_wallet = wallet("0x2bb85c00646fa9f88e53195ef4ddf023c41bbde0");
    let taker_wallet = wallet("0x1bc32be106439240f59aa25668e613831a5cdc6e");

    let maker = decoded_fill(&decoder, at(&logs, 154));
    assert_eq!(
        (
            maker.maker,
            maker.taker,
            maker.side,
            maker.token,
            maker.role()
        ),
        (
            maker_wallet,
            taker_wallet,
            Side::Buy,
            maker_side,
            Role::Maker
        )
    );
    assert_eq!(
        maker.amounts,
        FillAmounts {
            notional: usdc(5_292_000),
            shares: shares(6_300_000),
            price: price(840_000),
        }
    );
    let taker = decoded_fill(&decoder, at(&logs, 164));
    assert_eq!(
        (
            taker.maker,
            taker.taker,
            taker.side,
            taker.token,
            taker.role()
        ),
        (
            taker_wallet,
            wallet(EXCHANGE_V3),
            Side::Buy,
            taker_side,
            Role::Taker
        )
    );
    assert_eq!(
        taker.amounts,
        FillAmounts {
            notional: usdc(1_008_000),
            shares: shares(6_300_000),
            price: price(160_000),
        }
    );
    // Complementary outcomes of one condition.
    assert_eq!(v2_condition(&maker.token), v2_condition(&taker.token));

    // The module mints both outcomes to the exchange, which sends each to its buyer.
    for (index, minted) in [(156, taker_side), (157, maker_side)] {
        assert_eq!(
            decoded_transfer(&decoder, at(&logs, index)),
            Transfer {
                ledger: wallet(POSITION_MANAGER),
                protocol: ProtocolVersion::PmV2,
                operator: wallet(BINARY_MODULE),
                from: wallet(ZERO),
                to: wallet(EXCHANGE_V3),
                items: vec![TransferItem {
                    token: minted,
                    amount: shares(6_300_000),
                }],
            }
        );
    }
    for (index, receiver, sent) in [
        (160, maker_wallet, maker_side),
        (161, taker_wallet, taker_side),
    ] {
        let transfer = decoded_transfer(&decoder, at(&logs, index));
        assert_eq!(
            (
                transfer.operator,
                transfer.from,
                transfer.to,
                transfer.items[0].token
            ),
            (wallet(EXCHANGE_V3), wallet(EXCHANGE_V3), receiver, sent)
        );
    }
    let settlement =
        settlement_of(decoder.decode(at(&logs, 159)).unwrap().event).expect("a settlement");
    assert_eq!(settlement.kind, SettlementKind::Split);
    assert_eq!(settlement.protocol, ProtocolVersion::PmV2);
    assert_eq!(settlement.contract, wallet(BINARY_MODULE));

    // Every other log of the receipt (pUSD transfers, FeeCharged, OrdersMatched, the POL fee
    // log) is an unknown topic, and counted.
    let decoded: Vec<DecodedLog> = logs
        .iter()
        .filter_map(|log| decoder.decode(log).ok())
        .collect();
    assert_eq!(decoded.len(), 7);
    assert_eq!(
        decoder.counts(),
        DecodeCounts {
            unknown_topics: 8,
            unexpected_contracts: 0,
            malformed: 0,
        }
    );

    // Two legs, each on its own wallet and token.
    let fills: Vec<DecodedLog> = decoded
        .into_iter()
        .filter(|log| matches!(log.event, ChainEvent::Fill(_)))
        .collect();
    let legs: Vec<(Wallet, TokenId, Role)> = legs_of(fills)
        .into_iter()
        .map(|update| {
            let (leg, revision) = revised(update).expect("a leg");
            assert_eq!(revision, 0);
            (leg.wallet, leg.token, leg.role)
        })
        .collect();
    assert_eq!(
        legs,
        [
            (maker_wallet, maker_side, Role::Maker),
            (taker_wallet, taker_side, Role::Taker)
        ]
    );
}

#[test]
fn ctf_fill_prices_are_exact() {
    let decoder = decoder();
    let logs = receipt("receipt_ctf_mint_match.json");
    // [oc §A3]: a BUY with maker 1,010,200 and taker 50,510,000 is price 0.02.
    let maker = decoded_fill(&decoder, at(&logs, 17));
    assert_eq!(maker.protocol, ProtocolVersion::CtfV1);
    assert_eq!(maker.role(), Role::Maker);
    assert_eq!(
        maker.amounts,
        FillAmounts {
            notional: usdc(1_010_200),
            shares: shares(50_510_000),
            price: price(20_000),
        }
    );
    // The five makers buy one outcome at 0.02; the taker buys the complement at 0.98.
    for index in [17, 19, 21, 23, 25] {
        let fill = decoded_fill(&decoder, at(&logs, index));
        assert_eq!(
            (fill.side, fill.token, fill.amounts.price),
            (Side::Buy, maker.token, price(20_000))
        );
    }
    let taker = decoded_fill(&decoder, at(&logs, 29));
    assert_eq!(taker.role(), Role::Taker);
    assert_eq!(taker.taker, wallet(CTF_EXCHANGE));
    assert_ne!(taker.token, maker.token);
    assert_eq!(
        taker.amounts,
        FillAmounts {
            notional: usdc(119_560_000),
            shares: shares(122_000_000),
            price: price(980_000),
        }
    );
    // A CTF id's top byte is a hash byte, never a module.
    assert_eq!(PositionModule::of(taker.protocol, &taker.token), None);

    // Rounded half-even once: 34,140,620 / 294,869,690 = 0.1157820595...
    let combo = receipt("receipt_v2_combo_fill.json");
    assert_eq!(
        decoded_fill(&decoder, at(&combo, 489)).amounts.price,
        price(115_782)
    );
}

#[test]
fn direct_matches_move_tokens_with_the_exchange_as_operator() {
    let decoder = decoder();
    let neg_risk = receipt("receipt_negrisk_direct_match.json");
    let fill = decoded_fill(&decoder, at(&neg_risk, 249));
    assert_eq!(
        (fill.protocol, fill.side, fill.role(), fill.taker),
        (
            ProtocolVersion::CtfV1,
            Side::Buy,
            Role::Taker,
            wallet(NEG_RISK_EXCHANGE)
        )
    );
    let moved = decoded_transfer(&decoder, at(&neg_risk, 245));
    assert_eq!(
        (
            moved.ledger,
            moved.protocol,
            moved.operator,
            moved.from,
            moved.to
        ),
        (
            wallet(CONDITIONAL_TOKENS),
            ProtocolVersion::CtfV1,
            wallet(NEG_RISK_EXCHANGE),
            wallet("0xdab715f754323c6c2c553ed5f264b3da3ee5a1be"),
            wallet("0xeb1d1cd1b31070fb34b1d1de20d700f59c9959b0"),
        )
    );

    let ctf = receipt("receipt_ctf_direct_match.json");
    let fill = decoded_fill(&decoder, at(&ctf, 233));
    assert_eq!((fill.side, fill.role()), (Side::Sell, Role::Taker));
    let moved = decoded_transfer(&decoder, at(&ctf, 228));
    assert_eq!(
        (moved.operator, moved.to),
        (
            wallet(CTF_EXCHANGE),
            wallet("0xed446954680979932092e970b443e6ae61e34f76")
        )
    );

    let v2 = receipt("receipt_v2_direct_match.json");
    let moved = decoded_transfer(&decoder, at(&v2, 160));
    assert_eq!(
        (moved.operator, moved.from, moved.to),
        (
            wallet(EXCHANGE_V3),
            wallet("0x891270ab71cfa3b7820641dd3cae08ab2a45e003"),
            wallet("0x3ffda9af081465ed3820681c015cb12e4dd860f1"),
        )
    );
    assert_eq!(
        decoded_fill(&decoder, at(&v2, 158)).amounts.price,
        price(990_000)
    );
    assert_eq!(decoder.counts(), DecodeCounts::default());
}

#[test]
fn redeem_and_merge_receipts_decode_batches_and_settlements() {
    let decoder = decoder();
    let registry = ContractRegistry::polygon();
    let redeem = receipt("receipt_negrisk_redeem.json");
    let batch = decoded_transfer(&decoder, at(&redeem, 509));
    assert_eq!(
        (batch.operator, batch.from, batch.to),
        (
            wallet(NEG_RISK_COLLATERAL_ADAPTER),
            wallet("0x74957ea27ac4fbdee46d861fdae357859ff67fcf"),
            wallet(NEG_RISK_COLLATERAL_ADAPTER),
        )
    );
    assert_eq!(registry.role(&batch.to), Some(ContractRole::Adapter));
    assert_eq!(
        batch
            .items
            .iter()
            .map(|item| item.amount)
            .collect::<Vec<_>>(),
        [shares(1_199_967_900), shares(26)]
    );
    assert_ne!(batch.items[0].token, batch.items[1].token);
    assert_eq!(
        decoded_transfer(&decoder, at(&redeem, 511)).to,
        wallet(ZERO)
    );
    let settlement =
        settlement_of(decoder.decode(at(&redeem, 514)).unwrap().event).expect("a settlement");
    assert_eq!(
        (settlement.kind, settlement.protocol, settlement.contract),
        (
            SettlementKind::Redeem,
            ProtocolVersion::CtfV1,
            wallet(CONDITIONAL_TOKENS)
        )
    );

    let merge = receipt("receipt_negrisk_merge.json");
    let kinds: Vec<SettlementKind> = merge
        .iter()
        .filter_map(|log| match decoder.decode(log) {
            Ok(DecodedLog {
                event: ChainEvent::Settlement(settlement),
                ..
            }) => Some(settlement.kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, [SettlementKind::Merge; 4]);
    assert_eq!(decoder.counts().malformed, 0);
    assert_eq!(decoder.counts().unexpected_contracts, 0);
}

#[test]
fn a_module_3_id_links_to_its_combo_without_a_lookup() {
    let decoder = decoder();
    let combo = receipt("receipt_v2_combo_fill.json");
    let fill = decoded_fill(&decoder, at(&combo, 489));
    assert_eq!(fill.role(), Role::Taker);
    assert_eq!(
        PositionModule::of(fill.protocol, &fill.token),
        Some(PositionModule::Combinatorial)
    );
    // The Data API's combo_condition_id of this position: a bytes31, padded here to 32 bytes.
    let positions = fixture("data_api/v2_positions_combos_combo_holder.json");
    let row = &positions["data"][0];
    assert_eq!(
        token(row["combo_position_id"].as_str().unwrap()),
        fill.token
    );
    let padded =
        |text: &Value| ConditionId::from_str(&format!("{}00", text.as_str().unwrap())).unwrap();
    let condition = padded(&row["combo_condition_id"]);
    assert_eq!(
        market_link_without_lookup(fill.protocol, &fill.token),
        Some(MarketLink::Combo {
            condition_id: condition
        })
    );
    // A combo's legs are binary positions whose condition is their top 31 bytes too.
    let leg = &row["legs"][0];
    let leg_token = token(leg["leg_position_id"].as_str().unwrap());
    assert_eq!(
        PositionModule::of(ProtocolVersion::PmV2, &leg_token),
        Some(PositionModule::Binary)
    );
    assert_eq!(v2_condition(&leg_token), padded(&leg["leg_condition_id"]));

    // The legs carry the link; the two makers buy the complement, also a combo.
    let decoded: Vec<DecodedLog> = [476, 478, 489]
        .into_iter()
        .map(|index| decoder.decode(at(&combo, index)).unwrap())
        .collect();
    let updates = legs_of(decoded);
    assert_eq!(updates.len(), 3);
    for update in updates {
        let (leg, _) = revised(update).expect("a leg");
        assert_eq!(
            leg.market,
            MarketLink::Combo {
                condition_id: condition
            }
        );
    }

    // Top byte 3 on a CTF id is a hash byte, so no combo there; other top bytes are no module.
    assert_eq!(
        market_link_without_lookup(ProtocolVersion::CtfV1, &fill.token),
        None
    );
    let mut bytes = *fill.token.as_be_bytes();
    bytes[0] = 4;
    assert_eq!(
        PositionModule::of(ProtocolVersion::PmV2, &TokenId::from_be_bytes(bytes)),
        None
    );
    bytes[0] = 2;
    assert_eq!(
        PositionModule::of(ProtocolVersion::PmV2, &TokenId::from_be_bytes(bytes)),
        Some(PositionModule::NegRisk)
    );
}

/// A synthetic log from `address` with `topics` and `data` words.
fn log_of(address: &str, topics: Vec<[u8; 32]>, data: &[[u8; 32]]) -> RawLog {
    RawLog {
        address: wallet(address),
        topics,
        data: data.concat(),
        block: BlockNumber::new(98_000_000),
        block_hash: BlockHash::from_bytes([0xbb; 32]),
        tx: TxHash::from_bytes([0xaa; 32]),
        log_index: 1,
        removed: false,
    }
}

fn word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(text: &str) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(wallet(text).as_bytes());
    word
}

fn order_filled(side: u64, maker_amount: [u8; 32], taker_amount: [u8; 32]) -> RawLog {
    log_of(
        EXCHANGE_V3,
        vec![
            abi::ORDER_FILLED,
            [0x11; 32],
            address_word("0x50ea9d870f0347402afbf9d42713bb857bda5963"),
            address_word(EXCHANGE_V3),
        ],
        &[
            word(side),
            word(7),
            maker_amount,
            taker_amount,
            word(0),
            [0; 32],
            [0; 32],
        ],
    )
}

fn malformed(topic: Topic, error: AbiError) -> DecodeError {
    DecodeError::Malformed { topic, error }
}

#[test]
fn malformed_logs_are_refused_and_counted() {
    let decoder = decoder();
    assert!(
        decoder
            .decode(&order_filled(0, word(500), word(1_000)))
            .is_ok()
    );

    let mut short = order_filled(0, word(500), word(1_000));
    short.data.truncate(6 * 32);
    let mut three_topics = order_filled(0, word(500), word(1_000));
    three_topics.topics.pop();
    let mut padded_maker = order_filled(0, word(500), word(1_000));
    padded_maker.topics[2][0] = 1;
    let mut ragged = order_filled(0, word(500), word(1_000));
    ragged.data.push(0);
    let cases = [
        (
            short,
            malformed(
                Topic::OrderFilled,
                AbiError::WordCount {
                    expected: 7,
                    found: 6,
                },
            ),
        ),
        (
            three_topics,
            malformed(
                Topic::OrderFilled,
                AbiError::TopicCount {
                    expected: 4,
                    found: 3,
                },
            ),
        ),
        (
            padded_maker,
            malformed(Topic::OrderFilled, AbiError::NotAnAddress),
        ),
        (ragged, malformed(Topic::OrderFilled, AbiError::Ragged)),
        (
            order_filled(2, word(500), word(1_000)),
            malformed(Topic::OrderFilled, AbiError::BadSide),
        ),
        (
            order_filled(0, word(500), word(0)),
            DecodeError::Fill(FillError::ZeroShares),
        ),
        (
            order_filled(0, word(1_001), word(1_000)),
            DecodeError::Fill(FillError::PriceAboveOne),
        ),
        (
            order_filled(0, word(1), [0xff; 32]),
            DecodeError::Fill(FillError::AmountTooLarge),
        ),
    ];
    let count = u64::try_from(cases.len()).unwrap();
    for (log, error) in cases {
        assert_eq!(decoder.decode(&log), Err(error));
    }

    let topics = vec![
        abi::TRANSFER_BATCH,
        address_word(EXCHANGE_V3),
        address_word(ZERO),
        address_word(EXCHANGE_V3),
    ];
    let batch = |words: &[[u8; 32]]| log_of(POSITION_MANAGER, topics.clone(), words);
    let cases = [
        (
            batch(&[
                word(64),
                word(128),
                word(1),
                word(5),
                word(2),
                word(1),
                word(1),
            ]),
            AbiError::LengthMismatch,
        ),
        (
            batch(&[
                word(64),
                word(128),
                word(1),
                word(5),
                word(1),
                word(u64::MAX),
            ]),
            AbiError::AmountTooLarge,
        ),
        (
            batch(&[word(64), word(128), word(u64::MAX >> 1)]),
            AbiError::BadArray,
        ),
        (batch(&[word(64)]), AbiError::BadArray),
        (batch(&[]), AbiError::Missing { index: 0 }),
    ];
    for (log, error) in cases {
        assert_eq!(
            decoder.decode(&log),
            Err(malformed(Topic::TransferBatch, error))
        );
    }
    // An empty batch is a valid transfer of nothing.
    let empty = decoder
        .decode(&batch(&[word(64), word(96), word(0), word(0)]))
        .unwrap();
    assert!(
        transfer_of(empty.event)
            .expect("a transfer")
            .items
            .is_empty()
    );
    assert_eq!(
        decoder.counts(),
        DecodeCounts {
            unknown_topics: 0,
            unexpected_contracts: 0,
            malformed: count + 5,
        }
    );
}

#[test]
fn events_from_other_contracts_never_decode() {
    let decoder = decoder();
    let single = |address: &str| {
        log_of(
            address,
            vec![
                abi::TRANSFER_SINGLE,
                address_word(EXCHANGE_V3),
                address_word(ZERO),
                address_word(EXCHANGE_V3),
            ],
            &[word(5), word(1)],
        )
    };
    assert!(decoder.decode(&single(POSITION_MANAGER)).is_ok());
    // An ERC-1155 transfer from a contract outside the registry, and one from an exchange.
    for address in [PUSD, EXCHANGE_V3] {
        assert_eq!(
            decoder.decode(&single(address)),
            Err(DecodeError::UnexpectedContract {
                topic: Topic::TransferSingle
            })
        );
    }
    let mut fill = order_filled(0, word(500), word(1_000));
    fill.address = wallet(POSITION_MANAGER);
    assert_eq!(
        decoder.decode(&fill),
        Err(DecodeError::UnexpectedContract {
            topic: Topic::OrderFilled
        })
    );
    let anonymous = log_of(EXCHANGE_V3, vec![], &[]);
    let not_decoded = log_of(EXCHANGE_V3, vec![abi::ORDERS_MATCHED], &[]);
    assert_eq!(decoder.decode(&anonymous), Err(DecodeError::NoTopic));
    assert_eq!(decoder.decode(&not_decoded), Err(DecodeError::UnknownTopic));
    assert_eq!(
        decoder.counts(),
        DecodeCounts {
            unknown_topics: 2,
            unexpected_contracts: 3,
            malformed: 0,
        }
    );
}

#[test]
fn resolutions_keep_every_payout_whole() {
    let decoder = decoder();
    let condition = [0xcc; 32];
    let mut above_u64 = [0u8; 32];
    above_u64[23] = 1;
    let ctf = log_of(
        CONDITIONAL_TOKENS,
        vec![
            abi::CTF_CONDITION_RESOLUTION,
            condition,
            address_word(EXCHANGE_V3),
            [0x22; 32],
        ],
        &[word(2), word(64), word(2), word(0), above_u64],
    );
    let resolution = resolution_of(decoder.decode(&ctf).unwrap().event).expect("a resolution");
    assert_eq!(resolution.condition_id, ConditionId::from_bytes(condition));
    assert_eq!(resolution.protocol, ProtocolVersion::CtfV1);
    assert_eq!(
        resolution.payouts,
        [
            PayoutNumerator::from_be_bytes([0; 32]),
            PayoutNumerator::from_be_bytes(above_u64)
        ]
    );
    let block = ChainBlock {
        number: BlockNumber::new(98_000_000),
        hash: BlockHash::from_bytes([0xbb; 32]),
        time: UtcMillis::from_millis(1_764_504_000_000),
    };
    let sent = resolution.clone().at(TxHash::from_bytes([0xaa; 32]), block);
    assert_eq!(sent.payouts, resolution.payouts);
    assert_eq!(sent.condition_id, resolution.condition_id);
    assert_eq!(sent.block, block);

    let mut wrong_count = ctf;
    wrong_count.data[31] = 3;
    assert_eq!(
        decoder.decode(&wrong_count),
        Err(malformed(
            Topic::CtfConditionResolution,
            AbiError::LengthMismatch
        ))
    );

    let mut bytes31 = [0x0d; 32];
    bytes31[31] = 0;
    let v2 = log_of(
        BINARY_MODULE,
        vec![abi::V2_CONDITION_RESOLVED, bytes31],
        &[word(32), word(2), word(1), word(0)],
    );
    let resolution = resolution_of(decoder.decode(&v2).unwrap().event).expect("a resolution");
    assert_eq!(resolution.protocol, ProtocolVersion::PmV2);
    assert_eq!(resolution.condition_id, ConditionId::from_bytes(bytes31));
    assert!(!resolution.payouts[0].is_zero());
    assert!(resolution.payouts[1].is_zero());
    let mut not_bytes31 = v2.clone();
    not_bytes31.topics[1][31] = 1;
    assert_eq!(
        decoder.decode(&not_bytes31),
        Err(malformed(Topic::V2ConditionResolved, AbiError::NotBytes31))
    );
    // A V2 resolution from Conditional Tokens is not one.
    let mut misplaced = v2;
    misplaced.address = wallet(CONDITIONAL_TOKENS);
    assert_eq!(
        decoder.decode(&misplaced),
        Err(DecodeError::UnexpectedContract {
            topic: Topic::V2ConditionResolved
        })
    );
}

#[test]
fn the_registry_matches_the_recorded_contracts_page() {
    let page = fixture_text("contracts/contracts.md");
    let diff = ContractRegistry::polygon().diff_against_page(&page);
    assert!(diff.is_empty(), "{diff:#?}");

    // A new contract on the page, or a registry contract the page dropped, fails the diff.
    let grown = format!(
        "{page}\n| ExchangeV4 | [`0xe4444400cA9d93003F00f0F71f8515005F6c00Aa`](https://x) |\n"
    );
    let diff = ContractRegistry::polygon().diff_against_page(&grown);
    assert_eq!(diff.unreviewed.len(), 1);
    assert_eq!(diff.unreviewed[0].name, "ExchangeV4");
    assert!(diff.missing_from_page.is_empty());
    let shrunk = page
        .lines()
        .filter(|line| !line.contains(ROUTER))
        .collect::<Vec<_>>()
        .join("\n");
    let diff = ContractRegistry::polygon().diff_against_page(&shrunk);
    assert_eq!(diff.missing_from_page.len(), 1);
    assert_eq!(diff.missing_from_page[0].role, ContractRole::Router);
    assert!(diff.unreviewed.is_empty());
}

#[test]
fn the_default_registry_has_every_role() {
    let registry = ContractRegistry::polygon();
    let role = |address: &str| registry.role(&wallet(address));
    let ctf = ProtocolVersion::CtfV1;
    let v2 = ProtocolVersion::PmV2;
    assert_eq!(role(CTF_EXCHANGE), Some(ContractRole::Exchange(ctf)));
    assert_eq!(role(NEG_RISK_EXCHANGE), Some(ContractRole::Exchange(ctf)));
    assert_eq!(role(EXCHANGE_V3), Some(ContractRole::Exchange(v2)));
    assert_eq!(role(CONDITIONAL_TOKENS), Some(ContractRole::Ledger(ctf)));
    assert_eq!(role(POSITION_MANAGER), Some(ContractRole::Ledger(v2)));
    for module in [
        BINARY_MODULE,
        "0x200000900045e3b6259600682756002200028933",
        "0x30000034706c7d8e12009dab006be20000c031a8",
    ] {
        assert_eq!(role(module), Some(ContractRole::Module));
    }
    assert_eq!(
        role("0xa1200000d0002264c9a1698e001292d00e1b00af"),
        Some(ContractRole::Redeemer)
    );
    for adapter in [
        "0xd91e80cf2e7be2e162c6513ced06f1dd0da35296",
        "0xada100db00ca00073811820692005400218fce1f",
        NEG_RISK_COLLATERAL_ADAPTER,
    ] {
        assert_eq!(role(adapter), Some(ContractRole::Adapter));
    }
    assert_eq!(role(ROUTER), Some(ContractRole::Router));
    assert_eq!(role(PUSD), None);
    assert_eq!(role(ZERO), None);
}

#[test]
fn a_contracts_file_replaces_the_defaults() {
    let registry = ContractRegistry::from_json(
        r#"{"contracts": [
            {"name": "ExchangeV3", "address": "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa",
             "role": "exchange", "protocol": "pm_v2"},
            {"name": "PositionManager", "address": "0x006F54F7f9A22e0000CC2AB60031000000ae9fEF",
             "role": "ledger", "protocol": "pm_v2"},
            {"name": "BinaryModule", "address": "0x1000008dD9001B968442c1000017eaE6E0dA00Ba",
             "role": "module"}
        ]}"#,
    )
    .unwrap();
    assert_eq!(registry.contracts().len(), 3);
    assert_eq!(
        registry.role(&wallet(EXCHANGE_V3)),
        Some(ContractRole::Exchange(ProtocolVersion::PmV2))
    );
    assert_eq!(
        registry.role(&wallet(BINARY_MODULE)),
        Some(ContractRole::Module)
    );
    assert_eq!(registry.role(&wallet(CTF_EXCHANGE)), None);
    // Logs of contracts the file leaves out no longer decode.
    let decoder = Decoder::new(registry);
    let ctf = receipt("receipt_ctf_mint_match.json");
    assert_eq!(
        decoder.decode(at(&ctf, 29)),
        Err(DecodeError::UnexpectedContract {
            topic: Topic::OrderFilled
        })
    );
}

#[test]
fn contracts_files_are_validated() {
    let file = |entries: &str| format!(r#"{{"contracts": [{entries}]}}"#);
    let entry = |name: &str, address: &str, rest: &str| {
        format!(
            r#"{{"name": {}, "address": "{address}"{rest}}}"#,
            serde_json::to_string(name).unwrap()
        )
    };
    let router = entry("Router", ROUTER, r#", "role": "router""#);
    assert!(ContractRegistry::from_json(&file(&router)).is_ok());
    for entries in [
        entry("Router", ROUTER, r#", "role": "router", "extra": 1"#),
        entry("Router", "0x1212", r#", "role": "router""#),
        entry("Router", ROUTER, r#", "role": "oracle""#),
        entry("Router", ROUTER, r#", "role": "ledger", "protocol": "v3""#),
        entry("Router", ROUTER, ""),
    ] {
        assert!(
            matches!(
                ContractRegistry::from_json(&file(&entries)),
                Err(RegistryError::Json(_))
            ),
            "{entries}"
        );
    }
    assert!(matches!(
        ContractRegistry::from_json(r#"{"contracts": [], "more": true}"#),
        Err(RegistryError::Json(_))
    ));
    assert!(matches!(
        ContractRegistry::from_json(&file("")),
        Err(RegistryError::Empty)
    ));
    assert!(matches!(
        ContractRegistry::from_json(&file(&entry("X", ROUTER, r#", "role": "exchange""#))),
        Err(RegistryError::MissingProtocol { .. })
    ));
    assert!(matches!(
        ContractRegistry::from_json(&file(&entry(
            "X",
            ROUTER,
            r#", "role": "module", "protocol": "pm_v2""#
        ))),
        Err(RegistryError::UnexpectedProtocol { .. })
    ));
    for name in [
        String::new(),
        format!("{}bell", char::from(7u8)),
        "n".repeat(65),
    ] {
        assert!(
            matches!(
                ContractRegistry::from_json(&file(&entry(&name, ROUTER, r#", "role": "router""#))),
                Err(RegistryError::BadName { index: 0 })
            ),
            "{name:?}"
        );
    }
    let longest = "n".repeat(64);
    assert!(
        ContractRegistry::from_json(&file(&entry(&longest, ROUTER, r#", "role": "router""#)))
            .is_ok()
    );
    let twice = format!(
        "{router}, {}",
        entry(
            "Router again",
            &ROUTER.to_lowercase(),
            r#", "role": "router""#
        )
    );
    assert!(matches!(
        ContractRegistry::from_json(&file(&twice)),
        Err(RegistryError::DuplicateAddress(address)) if address == wallet(ROUTER)
    ));
}

proptest! {
    #[test]
    fn arbitrary_logs_of_every_topic_never_panic(
        topic in 0..Topic::ALL.len(),
        address in prop::sample::select(vec![
            EXCHANGE_V3, POSITION_MANAGER, CONDITIONAL_TOKENS, BINARY_MODULE, PUSD,
        ]),
        extra_topics in prop::collection::vec(any::<[u8; 32]>(), 0..4),
        data in prop::collection::vec(any::<u8>(), 0..400),
        small_words in prop::collection::vec(0u64..512, 0..12),
    ) {
        let decoder = decoder();
        let mut topics = vec![Topic::ALL[topic].topic0()];
        topics.extend(extra_topics);
        let random = RawLog { data, ..log_of(address, topics.clone(), &[]) };
        let words: Vec<[u8; 32]> = small_words.into_iter().map(word).collect();
        let structured = log_of(address, topics, &words);
        for log in [random, structured] {
            if let Ok(decoded) = decoder.decode(&log) {
                prop_assert_eq!(decoded.block, log.block);
            }
        }
    }
}

fn batch_log(words: &[[u8; 32]]) -> RawLog {
    log_of(
        POSITION_MANAGER,
        vec![
            abi::TRANSFER_BATCH,
            address_word(EXCHANGE_V3),
            address_word(ZERO),
            address_word(EXCHANGE_V3),
        ],
        words,
    )
}

/// Dynamic arrays sit only where the canonical ABI encoding puts them: the first right after the
/// head, each next one where the previous ends, the last ending with the data.
#[test]
fn array_events_take_only_the_canonical_layout() {
    let decoder = decoder();
    let one = decoder
        .decode(&batch_log(&[
            word(64),
            word(128),
            word(1),
            word(7),
            word(1),
            word(5),
        ]))
        .unwrap();
    assert_eq!(transfer_of(one.event).expect("a transfer").items.len(), 1);

    let mut bytes31 = [0x0d; 32];
    bytes31[31] = 0;
    let v2 = |words: &[[u8; 32]]| {
        log_of(
            BINARY_MODULE,
            vec![abi::V2_CONDITION_RESOLVED, bytes31],
            words,
        )
    };
    let ctf = |words: &[[u8; 32]]| {
        log_of(
            CONDITIONAL_TOKENS,
            vec![
                abi::CTF_CONDITION_RESOLUTION,
                [0xcc; 32],
                address_word(EXCHANGE_V3),
                [0x22; 32],
            ],
            words,
        )
    };
    let cases = [
        // The values offset aliases the ids array.
        (
            batch_log(&[word(64), word(64), word(1), word(7)]),
            malformed(Topic::TransferBatch, AbiError::BadArray),
        ),
        // A gap between the head and the first array.
        (
            batch_log(&[
                word(96),
                word(160),
                word(0),
                word(1),
                word(7),
                word(1),
                word(5),
            ]),
            malformed(Topic::TransferBatch, AbiError::BadArray),
        ),
        // A truncated tail.
        (
            batch_log(&[word(64), word(128), word(1), word(7), word(2), word(5)]),
            malformed(Topic::TransferBatch, AbiError::BadArray),
        ),
        // Trailing garbage.
        (
            batch_log(&[
                word(64),
                word(128),
                word(1),
                word(7),
                word(1),
                word(5),
                word(0xdead),
            ]),
            malformed(
                Topic::TransferBatch,
                AbiError::WordCount {
                    expected: 6,
                    found: 7,
                },
            ),
        ),
        // An offset into the head: the zero word read as its own empty array.
        (
            v2(&[word(0)]),
            malformed(Topic::V2ConditionResolved, AbiError::BadArray),
        ),
        (
            v2(&[word(32), word(1), word(1), word(9)]),
            malformed(
                Topic::V2ConditionResolved,
                AbiError::WordCount {
                    expected: 3,
                    found: 4,
                },
            ),
        ),
        (
            ctf(&[word(0), word(0)]),
            malformed(Topic::CtfConditionResolution, AbiError::BadArray),
        ),
        (
            ctf(&[word(1), word(64), word(1), word(1), word(0)]),
            malformed(
                Topic::CtfConditionResolution,
                AbiError::WordCount {
                    expected: 4,
                    found: 5,
                },
            ),
        ),
    ];
    let count = u64::try_from(cases.len()).unwrap();
    for (log, error) in cases {
        assert_eq!(decoder.decode(&log), Err(error));
    }
    assert_eq!(decoder.counts().malformed, count);
}

/// Conditional Tokens' split, merge and redemption are checked against their ABI, not taken on
/// topic0 alone.
#[test]
fn ctf_settlements_are_checked_against_their_abi() {
    let decoder = decoder();
    let stakeholder = address_word("0x50ea9d870f0347402afbf9d42713bb857bda5963");
    let split_or_merge = |topic0: [u8; 32], words: &[[u8; 32]]| {
        log_of(
            CONDITIONAL_TOKENS,
            vec![topic0, stakeholder, [0; 32], [0xcc; 32]],
            words,
        )
    };
    let body = [
        address_word(PUSD),
        word(96),
        word(5_000_000),
        word(2),
        word(1),
        word(2),
    ];
    let redemption = |words: &[[u8; 32]]| {
        log_of(
            CONDITIONAL_TOKENS,
            vec![
                abi::CTF_PAYOUT_REDEMPTION,
                stakeholder,
                address_word(PUSD),
                [0; 32],
            ],
            words,
        )
    };
    let redeemed = [[0xcc; 32], word(96), word(26), word(2), word(1), word(2)];
    for (log, kind) in [
        (
            split_or_merge(abi::CTF_POSITION_SPLIT, &body),
            SettlementKind::Split,
        ),
        (
            split_or_merge(abi::CTF_POSITIONS_MERGE, &body),
            SettlementKind::Merge,
        ),
        (redemption(&redeemed), SettlementKind::Redeem),
    ] {
        let settlement = settlement_of(decoder.decode(&log).unwrap().event).expect("a settlement");
        assert_eq!(settlement.kind, kind);
    }

    let mut padded = body;
    padded[0][0] = 1;
    let mut three_topics = split_or_merge(abi::CTF_POSITION_SPLIT, &body);
    three_topics.topics.pop();
    let mut bad_stakeholder = split_or_merge(abi::CTF_POSITIONS_MERGE, &body);
    bad_stakeholder.topics[1][0] = 1;
    let mut aliased = body;
    aliased[1] = word(32);
    let mut long_redemption = redeemed.to_vec();
    long_redemption.push(word(0));
    let mut bad_collateral = redemption(&redeemed);
    bad_collateral.topics[2][0] = 1;
    let cases = [
        (
            split_or_merge(abi::CTF_POSITION_SPLIT, &padded),
            malformed(Topic::CtfPositionSplit, AbiError::NotAnAddress),
        ),
        (
            three_topics,
            malformed(
                Topic::CtfPositionSplit,
                AbiError::TopicCount {
                    expected: 4,
                    found: 3,
                },
            ),
        ),
        (
            bad_stakeholder,
            malformed(Topic::CtfPositionsMerge, AbiError::NotAnAddress),
        ),
        (
            split_or_merge(abi::CTF_POSITIONS_MERGE, &aliased),
            malformed(Topic::CtfPositionsMerge, AbiError::BadArray),
        ),
        (
            split_or_merge(abi::CTF_POSITION_SPLIT, &body[..5]),
            malformed(Topic::CtfPositionSplit, AbiError::BadArray),
        ),
        (
            redemption(&long_redemption),
            malformed(
                Topic::CtfPayoutRedemption,
                AbiError::WordCount {
                    expected: 6,
                    found: 7,
                },
            ),
        ),
        (
            redemption(&[]),
            malformed(Topic::CtfPayoutRedemption, AbiError::Missing { index: 1 }),
        ),
        (
            bad_collateral,
            malformed(Topic::CtfPayoutRedemption, AbiError::NotAnAddress),
        ),
    ];
    for (log, error) in cases {
        assert_eq!(decoder.decode(&log), Err(error));
    }
}

/// A Conditional Tokens resolution's indexed oracle is an address word.
#[test]
fn a_ctf_resolutions_oracle_is_an_address() {
    let decoder = decoder();
    let mut oracle = address_word(EXCHANGE_V3);
    oracle[0] = 1;
    let log = log_of(
        CONDITIONAL_TOKENS,
        vec![
            abi::CTF_CONDITION_RESOLUTION,
            [0xcc; 32],
            oracle,
            [0x22; 32],
        ],
        &[word(2), word(64), word(2), word(0), word(1)],
    );
    assert_eq!(
        decoder.decode(&log),
        Err(malformed(
            Topic::CtfConditionResolution,
            AbiError::NotAnAddress
        ))
    );
}
