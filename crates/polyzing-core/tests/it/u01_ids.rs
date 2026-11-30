//! U01: identifiers, prefixed forms, fact ids, chain ids and TokenId.

use std::str::FromStr;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{
    AlertId, ApiKeyId, BlockHash, BlockNumber, ConditionId, ConfigRevision, DeliveryId,
    DestinationId, DigestId, EventId, IdError, ListId, MuteId, RuleId, RuleVersion, ScheduleId,
    Seq, SourceId, StateGeneration, TenantId, TokenId, TransitionId, TxHash, UserId, Wallet,
    fact_id,
};
use uuid::Uuid;

const HEX: &str = "0190f0e4b9a87c3d8e2f1a2b3c4d5e6f";

fn round_trip<T>(prefix: &str) -> Result<(), IdError>
where
    T: FromStr<Err = IdError> + std::fmt::Display + std::fmt::Debug + PartialEq,
{
    let text = format!("{prefix}_{HEX}");
    let id: T = text.parse()?;
    assert_eq!(id.to_string(), text);
    let upper = format!("{prefix}_{}", HEX.to_uppercase());
    assert_eq!(upper.parse::<T>()?, id, "uppercase hex is normalised");
    assert_eq!(id.to_string(), text);
    Ok(())
}

#[test]
fn every_uuid_id_round_trips_with_its_prefix() {
    round_trip::<TenantId>("ten").unwrap();
    round_trip::<UserId>("usr").unwrap();
    round_trip::<EventId>("evt").unwrap();
    round_trip::<AlertId>("alr").unwrap();
    round_trip::<TransitionId>("trn").unwrap();
    round_trip::<DeliveryId>("dlv").unwrap();
    round_trip::<RuleId>("rul").unwrap();
    round_trip::<DestinationId>("dst").unwrap();
    round_trip::<SourceId>("src").unwrap();
    round_trip::<ListId>("lst").unwrap();
    round_trip::<MuteId>("mut").unwrap();
    round_trip::<ScheduleId>("sch").unwrap();
    round_trip::<DigestId>("dig").unwrap();
}

#[test]
fn prefixed_ids_reject_malformed_text() {
    let wrong_prefix = IdError::WrongPrefix { expected: "evt_" };
    for text in [
        format!("alr_{HEX}"),
        format!("EVT_{HEX}"),
        format!("evt{HEX}"),
        format!("evt-{HEX}"),
        HEX.to_owned(),
        String::new(),
    ] {
        assert_eq!(text.parse::<EventId>(), Err(wrong_prefix), "{text:?}");
    }
    let length = IdError::WrongLength { expected: 32 };
    assert_eq!("evt_".parse::<EventId>(), Err(length));
    assert_eq!(format!("evt_{}", &HEX[1..]).parse::<EventId>(), Err(length));
    assert_eq!(format!("evt_{HEX}0").parse::<EventId>(), Err(length));
    assert_eq!(
        "evt_0190f0e4-b9a8-7c3d-8e2f-1a2b3c4d".parse::<EventId>(),
        Err(IdError::BadHex)
    );
    assert_eq!(
        format!("evt_{}g", &HEX[1..]).parse::<EventId>(),
        Err(IdError::BadHex)
    );
    assert_eq!(
        format!("evt_ {}", &HEX[1..]).parse::<EventId>(),
        Err(IdError::BadHex)
    );
}

#[test]
fn uuid_ids_convert_to_and_from_uuids() {
    let uuid = Uuid::from_u128(0x0190_f0e4_b9a8_7c3d_8e2f_1a2b_3c4d_5e6f);
    let id = RuleId::from_uuid(uuid);
    assert_eq!(id.as_uuid(), uuid);
    assert_eq!(id.to_string(), format!("rul_{HEX}"));
}

#[test]
fn uuid_ids_serialize_as_prefixed_strings() {
    let id: DestinationId = format!("dst_{HEX}").parse().unwrap();
    let json = serde_json::to_value(id).unwrap();
    assert_eq!(json, format!("dst_{HEX}"));
    assert_eq!(serde_json::from_value::<DestinationId>(json).unwrap(), id);
    assert!(serde_json::from_value::<DestinationId>(format!("src_{HEX}").into()).is_err());
    assert!(serde_json::from_value::<DestinationId>(7.into()).is_err());
}

#[test]
fn new_ids_are_uuid_v7_stamped_with_the_given_time() {
    let now = UtcMillis::from_millis(1_764_460_800_123);
    let a = EventId::new(now);
    let b = EventId::new(now);
    assert_ne!(a, b, "random bits differ");
    for id in [a, b] {
        assert_eq!(id.as_uuid().get_version_num(), 7);
        let (secs, nanos) = id.as_uuid().get_timestamp().unwrap().to_unix();
        assert_eq!((secs, nanos), (1_764_460_800, 123_000_000));
    }
    let later = EventId::new(UtcMillis::from_millis(1_764_460_800_124));
    assert!(a < later && b < later, "ids sort by creation millisecond");
}

#[test]
fn new_ids_clamp_times_outside_the_48_bit_range() {
    let before_epoch = TenantId::new(UtcMillis::from_millis(-5));
    assert_eq!(
        before_epoch.as_uuid().get_timestamp().unwrap().to_unix(),
        (0, 0)
    );
    let far = UserId::new(UtcMillis::from_millis(i64::MAX));
    let max_millis: u64 = (1 << 48) - 1;
    let (secs, nanos) = far.as_uuid().get_timestamp().unwrap().to_unix();
    assert_eq!(secs * 1000 + u64::from(nanos / 1_000_000), max_millis);
}

#[test]
fn fact_ids_match_the_golden_value() {
    let key = "ten_0190f0e4b9a87c3d8e2f000000000001:rul_x:leg:137:0xabc";
    let alert: AlertId = fact_id(key);
    assert_eq!(alert.to_string(), "alr_a1da8c3d32b38f34af3c22885e2de347");
    assert_eq!(alert.as_uuid().get_version_num(), 8);
    let delivery: DeliveryId = fact_id(key);
    assert_eq!(delivery.to_string(), "dlv_2d89532fab508ea99d36893ce1e296d1");
}

#[test]
fn fact_ids_are_stable_and_distinct_per_key_and_type() {
    let first: TransitionId = fact_id("alr_x:1");
    assert_eq!(
        first,
        fact_id::<TransitionId>("alr_x:1"),
        "a replay reproduces it"
    );
    let keys = ["", "alr_x:1", "alr_x:2", "alr_x:10", "alr_x:1 ", "ALR_X:1"];
    let ids: std::collections::BTreeSet<_> =
        keys.iter().map(|k| fact_id::<TransitionId>(k)).collect();
    assert_eq!(ids.len(), keys.len());
    let alert: AlertId = fact_id("same");
    let digest: DigestId = fact_id("same");
    assert_ne!(
        alert.as_uuid(),
        digest.as_uuid(),
        "the prefix separates the types"
    );
}

#[test]
fn wallets_parse_hex_and_display_lowercase() {
    let lower = "0x4bfb41d5b3570defd03c39a9a4d8de6bd8b8982e";
    let checksummed = "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E";
    let wallet: Wallet = checksummed.parse().unwrap();
    assert_eq!(wallet.to_string(), lower);
    assert_eq!(lower.parse::<Wallet>().unwrap(), wallet);
    assert_eq!(Wallet::from_bytes(*wallet.as_bytes()), wallet);
    assert_eq!(wallet.as_bytes()[0], 0x4b);
    let json = serde_json::to_value(wallet).unwrap();
    assert_eq!(json, lower);
    assert_eq!(serde_json::from_value::<Wallet>(json).unwrap(), wallet);
}

#[test]
fn chain_hex_rejects_malformed_text() {
    let digits = "4bfb41d5b3570defd03c39a9a4d8de6bd8b8982e";
    let prefix = IdError::WrongPrefix { expected: "0x" };
    assert_eq!(digits.parse::<Wallet>(), Err(prefix));
    assert_eq!(format!("0X{digits}").parse::<Wallet>(), Err(prefix));
    assert_eq!(format!(" 0x{digits}").parse::<Wallet>(), Err(prefix));
    assert_eq!("".parse::<Wallet>(), Err(prefix));
    let length = IdError::WrongLength { expected: 40 };
    assert_eq!("0x".parse::<Wallet>(), Err(length));
    assert_eq!(format!("0x{}", &digits[1..]).parse::<Wallet>(), Err(length));
    assert_eq!(format!("0x{digits}0").parse::<Wallet>(), Err(length));
    assert_eq!(format!("0x{digits}00").parse::<Wallet>(), Err(length));
    assert_eq!(
        format!("0x{}g", &digits[1..]).parse::<Wallet>(),
        Err(IdError::BadHex)
    );
    assert_eq!(
        format!("0x{} ", &digits[1..]).parse::<Wallet>(),
        Err(IdError::BadHex)
    );
    assert_eq!(
        format!("0x+{}", &digits[1..]).parse::<Wallet>(),
        Err(IdError::BadHex)
    );
    assert!(serde_json::from_value::<Wallet>(digits.into()).is_err());
}

#[test]
fn hashes_round_trip_and_reject_wrong_lengths() {
    let text = format!("0x{}", "ab".repeat(32));
    let tx: TxHash = text.to_uppercase().replace("0X", "0x").parse().unwrap();
    assert_eq!(tx.to_string(), text);
    assert_eq!(TxHash::from_bytes([0xab; 32]), tx);
    let block: BlockHash = text.parse().unwrap();
    assert_eq!(block.as_bytes(), &[0xab; 32]);
    assert_eq!(
        format!("0x{}", "ab".repeat(20)).parse::<BlockHash>(),
        Err(IdError::WrongLength { expected: 64 })
    );
    assert_eq!(
        "0x".parse::<TxHash>(),
        Err(IdError::WrongLength { expected: 64 })
    );
}

#[test]
fn v2_condition_ids_are_bytes31_right_padded_with_zeros() {
    let mut short = [0u8; 31];
    short[0] = 0x01;
    short[1] = 0xa0;
    short[30] = 0xf8;
    let id = ConditionId::from_bytes31(short);
    assert_eq!(id.as_bytes()[31], 0);
    assert_eq!(&id.as_bytes()[..31], &short);
    let text = id.to_string();
    assert!(
        text.starts_with("0x01a0") && text.ends_with("f800"),
        "{text}"
    );
    assert_eq!(text.len(), 66);
    assert_eq!(text.parse::<ConditionId>().unwrap(), id);
    assert_eq!(
        text[..64].parse::<ConditionId>(),
        Err(IdError::WrongLength { expected: 64 }),
        "the unpadded bytes31 text is not a condition id"
    );
    let v1 = format!("0x{}", "e3".repeat(32));
    assert_eq!(v1.parse::<ConditionId>().unwrap().to_string(), v1);
}

const P248: &str = "452312848583266388373324160190187140051835877600158453279131187530910662656";
const P255: &str = "57896044618658097711785492504343953926634992332820282019728792003956564819968";
const MAX: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
const P256: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639936";

#[test]
fn token_ids_parse_and_display_75_to_78_digits() {
    assert_eq!(P248.len(), 75);
    assert_eq!(P255.len(), 77);
    let mut bytes = [0u8; 32];
    bytes[0] = 0x01;
    let p248: TokenId = P248.parse().unwrap();
    assert_eq!(p248, TokenId::from_be_bytes(bytes));
    assert_eq!(p248.to_string(), P248);
    bytes[0] = 0x80;
    let p255: TokenId = P255.parse().unwrap();
    assert_eq!(p255.as_be_bytes(), &bytes);
    assert_eq!(p255.to_string(), P255);
    let max: TokenId = MAX.parse().unwrap();
    assert_eq!(max.as_be_bytes(), &[0xff; 32]);
    assert_eq!(max.to_string(), MAX);
    assert!(p248 < p255 && p255 < max, "order is numeric");
}

#[test]
fn token_ids_parse_small_values_exactly() {
    let zero: TokenId = "0".parse().unwrap();
    assert_eq!(zero.as_be_bytes(), &[0; 32]);
    assert_eq!(zero.to_string(), "0");
    let value: TokenId = "18446744073709551616".parse().unwrap();
    let mut bytes = [0u8; 32];
    bytes[23] = 1;
    assert_eq!(value.as_be_bytes(), &bytes, "2^64");
    assert_eq!(value.to_string(), "18446744073709551616");
    assert_eq!("9".parse::<TokenId>().unwrap().as_be_bytes()[31], 9);
}

#[test]
fn token_ids_reject_non_canonical_or_too_large_text() {
    assert_eq!(P256.parse::<TokenId>(), Err(IdError::TooLarge));
    assert_eq!(format!("{MAX}0").parse::<TokenId>(), Err(IdError::TooLarge));
    assert_eq!("9".repeat(200).parse::<TokenId>(), Err(IdError::TooLarge));
    for text in [
        "",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1 2",
        "01",
        "00",
        &format!("0{P248}"),
        "1e5",
        "0x1",
        "1.0",
        "1_000",
        "١",
    ] {
        assert_eq!(
            text.parse::<TokenId>(),
            Err(IdError::BadDecimal),
            "{text:?}"
        );
    }
}

#[test]
fn token_ids_serialize_as_decimal_strings() {
    let id: TokenId = P255.parse().unwrap();
    let json = serde_json::to_value(id).unwrap();
    assert_eq!(json, P255);
    assert_eq!(serde_json::from_value::<TokenId>(json).unwrap(), id);
    assert!(serde_json::from_value::<TokenId>(serde_json::json!(12)).is_err());
    assert!(serde_json::from_value::<TokenId>(P256.into()).is_err());
}

#[test]
fn api_key_ids_are_16_base32_characters() {
    let id = ApiKeyId::from_bytes([0; 10]);
    assert_eq!(id.to_string(), "aaaaaaaaaaaaaaaa");
    let id = ApiKeyId::from_bytes([0xff; 10]);
    assert_eq!(id.to_string(), "7777777777777777");
    let bytes = [0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf];
    let id = ApiKeyId::from_bytes(bytes);
    assert_eq!(id.to_string(), "abcdefghijklmnop");
    assert_eq!("abcdefghijklmnop".parse::<ApiKeyId>().unwrap(), id);
    assert_eq!("ABCDEFGHIJKLMNOP".parse::<ApiKeyId>().unwrap(), id);
    assert_eq!(id.as_bytes(), &bytes);
    let length = IdError::WrongLength { expected: 16 };
    assert_eq!("abcdefghijklmno".parse::<ApiKeyId>(), Err(length));
    assert_eq!("abcdefghijklmnopq".parse::<ApiKeyId>(), Err(length));
    assert_eq!("".parse::<ApiKeyId>(), Err(length));
    for text in [
        "abcdefghijklmno0",
        "abcdefghijklmno1",
        "abcdefghijklmno8",
        "abcdefghijklmno=",
    ] {
        assert_eq!(text.parse::<ApiKeyId>(), Err(IdError::BadBase32), "{text}");
    }
}

#[test]
fn seq_is_non_negative_and_steps_up() {
    assert_eq!(Seq::ZERO.get(), 0);
    assert_eq!(Seq::new(-1), None);
    assert_eq!(Seq::new(i64::MIN), None);
    let one = Seq::ZERO.checked_next().unwrap();
    assert_eq!(one, Seq::new(1).unwrap());
    assert!(Seq::ZERO < one);
    assert_eq!(Seq::new(i64::MAX).unwrap().checked_next(), None);
    assert_eq!(serde_json::to_value(one).unwrap(), 1);
    assert_eq!(serde_json::from_value::<Seq>(5.into()).unwrap().get(), 5);
    assert!(serde_json::from_value::<Seq>((-1).into()).is_err());
}

#[test]
fn rule_versions_and_generations_start_at_one() {
    assert_eq!(RuleVersion::FIRST.get(), 1);
    assert_eq!(RuleVersion::new(0), None);
    assert_eq!(RuleVersion::FIRST.checked_next(), RuleVersion::new(2));
    assert_eq!(RuleVersion::new(u32::MAX).unwrap().checked_next(), None);
    assert_eq!(StateGeneration::FIRST.get(), 1);
    assert_eq!(StateGeneration::new(0), None);
    assert_eq!(
        StateGeneration::FIRST.checked_next(),
        StateGeneration::new(2)
    );
    assert_eq!(StateGeneration::new(u32::MAX).unwrap().checked_next(), None);
    assert!(serde_json::from_value::<RuleVersion>(0.into()).is_err());
    assert_eq!(
        serde_json::from_value::<RuleVersion>(3.into())
            .unwrap()
            .get(),
        3
    );
    assert!(serde_json::from_value::<StateGeneration>(0.into()).is_err());
}

#[test]
fn config_revisions_and_block_numbers_wrap_integers() {
    assert_eq!(
        ConfigRevision::new(0).checked_next(),
        Some(ConfigRevision::new(1))
    );
    assert_eq!(ConfigRevision::new(u64::MAX).checked_next(), None);
    assert_eq!(ConfigRevision::new(7).get(), 7);
    assert!(ConfigRevision::new(1) < ConfigRevision::new(2));
    assert_eq!(BlockNumber::new(u64::MAX).get(), u64::MAX);
    assert!(BlockNumber::new(0) < BlockNumber::new(1));
}
