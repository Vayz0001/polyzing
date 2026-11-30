//! U02: money edge tables, parsers and notional_and_price.

use std::cmp::Ordering;
use std::fmt::Debug;

use polyzing_core::money::{
    Bps, FillAmounts, FillError, FixedPoint, ParseMoneyError, Price, Rounded, Shares, Side,
    SignedUsdc, Usdc, notional_and_price, parse_lenient_round, parse_strict,
};
use proptest::prelude::*;

use ParseMoneyError::{Empty, Exponent, OutOfRange, Sign, Syntax, TooPrecise};

const SIX_PLACES: ParseMoneyError = TooPrecise { scale: 6 };

/// Texts that are no number at all, for both parsers.
const NOT_NUMBERS: [&str; 24] = [
    " 1", "1 ", "\t1", ".5", "1.", "1..5", "1.5.", "--1", "-", "-+1", "1,000", "1_000", "0x10",
    "NaN", "inf", "Infinity", "\u{0661}", "1e", "1e+", "1e-", "1e5e5", "e5", "5-", "\"1\"",
];

// Helpers that unwrap are marked as test code, which clippy's allow-unwrap-in-tests covers; an
// integration test's free functions are not otherwise recognised as tests.
#[cfg(test)]
fn usdc(micros: i64) -> Usdc {
    Usdc::from_micros(micros).unwrap()
}

#[cfg(test)]
fn shares(micros: i64) -> Shares {
    Shares::from_micros(micros).unwrap()
}

#[cfg(test)]
fn price(micros: u32) -> Price {
    Price::from_micros(micros).unwrap()
}

fn signed(micros: i64) -> SignedUsdc {
    SignedUsdc::from_micros(micros)
}

/// A big-endian uint256 word holding `value`.
fn word(value: u128) -> [u8; 32] {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

/// `numerator / denominator` rounded half-even, the obvious slow way, for a non-negative
/// numerator.
fn half_even(numerator: i128, denominator: i128) -> i128 {
    let quotient = numerator / denominator;
    match (2 * (numerator % denominator)).cmp(&denominator) {
        Ordering::Greater => quotient + 1,
        Ordering::Equal if quotient % 2 == 1 => quotient + 1,
        _ => quotient,
    }
}

fn strict<T: FixedPoint>(text: &str) -> Result<T, ParseMoneyError> {
    parse_strict::<T>(text)
}

fn lenient<T: FixedPoint>(text: &str) -> Result<(T, Rounded), ParseMoneyError> {
    parse_lenient_round::<T>(text)
}

/// Checks in a property test that `value` displays as text both parsers read back exactly.
fn round_trips<T: FixedPoint + PartialEq + Debug>(value: T) -> Result<(), TestCaseError> {
    let text = value.to_string();
    prop_assert_eq!(strict::<T>(&text), Ok(value));
    prop_assert_eq!(lenient::<T>(&text), Ok((value, Rounded::No)));
    Ok(())
}

/// Checks that `value` displays as `text`, which both parsers read back exactly.
fn assert_display<T: FixedPoint + PartialEq + Debug>(value: T, text: &str) {
    assert_eq!(value.to_string(), text);
    assert_eq!(strict::<T>(text), Ok(value), "{text}");
    assert_eq!(lenient::<T>(text), Ok((value, Rounded::No)), "{text}");
}

#[test]
fn strict_usdc_takes_plain_decimals_only() {
    let cases = [
        ("0", Ok(0)),
        ("0.000000", Ok(0)),
        ("0.000001", Ok(1)),
        ("1", Ok(1_000_000)),
        ("1.5", Ok(1_500_000)),
        ("50000", Ok(50_000_000_000)),
        ("007.250", Ok(7_250_000)),
        ("9223372036854.775807", Ok(i64::MAX)),
        ("9223372036854.775808", Err(OutOfRange)),
        ("170141183460469231731687303715884105728", Err(OutOfRange)),
        ("0.0000001", Err(SIX_PLACES)),
        ("1.0000000", Err(SIX_PLACES)),
        ("22798.123456789", Err(SIX_PLACES)),
        ("1e-7", Err(Exponent)),
        ("1E6", Err(Exponent)),
        ("1.5e0", Err(Exponent)),
        ("-1", Err(Sign)),
        ("-0", Err(Sign)),
        ("+1", Err(Sign)),
        ("", Err(Empty)),
    ];
    for (text, expected) in cases {
        assert_eq!(
            strict::<Usdc>(text).map(Usdc::as_micros),
            expected,
            "{text:?}"
        );
    }
    for text in NOT_NUMBERS {
        assert_eq!(strict::<Usdc>(text), Err(Syntax), "{text:?}");
    }
    assert_eq!(strict::<Shares>("50.51"), Ok(shares(50_510_000)));
    assert_eq!(strict::<Shares>("-50.51"), Err(Sign));
    assert_eq!(strict::<Shares>("0.0000001"), Err(SIX_PLACES));
}

#[test]
fn strict_signed_usdc_takes_a_minus_but_never_a_plus() {
    let cases = [
        ("-1.5", Ok(-1_500_000)),
        ("-0.000001", Ok(-1)),
        ("-0", Ok(0)),
        ("12", Ok(12_000_000)),
        ("-9223372036854.775808", Ok(i64::MIN)),
        ("-9223372036854.775809", Err(OutOfRange)),
        ("9223372036854.775808", Err(OutOfRange)),
        ("-0.0000001", Err(SIX_PLACES)),
        ("-1e3", Err(Exponent)),
        ("+1", Err(Sign)),
        ("--1", Err(Syntax)),
    ];
    for (text, expected) in cases {
        assert_eq!(
            strict::<SignedUsdc>(text).map(SignedUsdc::as_micros),
            expected,
            "{text:?}"
        );
    }
}

#[test]
fn strict_price_stays_within_zero_and_one() {
    let cases = [
        ("0", Ok(0)),
        ("0.02", Ok(20_000)),
        ("0.999999", Ok(999_999)),
        ("1", Ok(1_000_000)),
        ("1.000000", Ok(1_000_000)),
        ("1.000001", Err(OutOfRange)),
        ("2", Err(OutOfRange)),
        ("4294967296", Err(OutOfRange)),
        ("0.5555555", Err(SIX_PLACES)),
        ("-0.5", Err(Sign)),
        ("5e-1", Err(Exponent)),
    ];
    for (text, expected) in cases {
        assert_eq!(
            strict::<Price>(text).map(Price::as_micros),
            expected,
            "{text:?}"
        );
    }
}

#[test]
fn strict_bps_reads_a_percentage_with_two_places() {
    let cases = [
        ("0", Ok(0)),
        ("0.01", Ok(1)),
        ("1", Ok(100)),
        ("12.34", Ok(1_234)),
        ("-12.34", Ok(-1_234)),
        ("100", Ok(10_000)),
        ("21474836.47", Ok(i32::MAX)),
        ("-21474836.48", Ok(i32::MIN)),
        ("21474836.48", Err(OutOfRange)),
        ("1.234", Err(TooPrecise { scale: 2 })),
        ("1e2", Err(Exponent)),
        ("+1", Err(Sign)),
    ];
    for (text, expected) in cases {
        assert_eq!(strict::<Bps>(text).map(Bps::as_bps), expected, "{text:?}");
    }
}

#[test]
fn lenient_usdc_rounds_half_even_and_flags_it() {
    let max = i64::MAX;
    let cases = [
        ("0", Ok((0, Rounded::No))),
        ("-0", Ok((0, Rounded::No))),
        ("-0.0", Ok((0, Rounded::No))),
        ("0.000001", Ok((1, Rounded::No))),
        ("1e-6", Ok((1, Rounded::No))),
        ("1.0000000", Ok((1_000_000, Rounded::No))),
        ("1E2", Ok((100_000_000, Rounded::No))),
        ("1.5e+2", Ok((150_000_000, Rounded::No))),
        ("12345e-3", Ok((12_345_000, Rounded::No))),
        ("1e-7", Ok((0, Rounded::Yes))),
        ("0.0000001", Ok((0, Rounded::Yes))),
        ("0.0000004999", Ok((0, Rounded::Yes))),
        ("0.0000005", Ok((0, Rounded::Yes))),
        ("0.00000050000000001", Ok((1, Rounded::Yes))),
        ("0.0000015", Ok((2, Rounded::Yes))),
        ("0.0000025", Ok((2, Rounded::Yes))),
        ("0.0000035", Ok((4, Rounded::Yes))),
        ("5e-7", Ok((0, Rounded::Yes))),
        ("15e-7", Ok((2, Rounded::Yes))),
        ("22798.123456789", Ok((22_798_123_457, Rounded::Yes))),
        ("0.9599999999", Ok((960_000, Rounded::Yes))),
        ("1e-400", Ok((0, Rounded::Yes))),
        (
            "1e-99999999999999999999999999999999999999999999",
            Ok((0, Rounded::Yes)),
        ),
        (
            "0e99999999999999999999999999999999999999999999",
            Ok((0, Rounded::No)),
        ),
        ("-0.0000001", Ok((0, Rounded::Yes))),
        ("-1e-9", Ok((0, Rounded::Yes))),
        ("9223372036854.775807", Ok((max, Rounded::No))),
        ("9.223372036854775807e12", Ok((max, Rounded::No))),
        ("9223372036854.7758074", Ok((max, Rounded::Yes))),
        ("9223372036854.7758075", Err(OutOfRange)),
        ("9223372036854.775808", Err(OutOfRange)),
        ("1e13", Err(OutOfRange)),
        ("1e400", Err(OutOfRange)),
        (
            "1e99999999999999999999999999999999999999999999",
            Err(OutOfRange),
        ),
        ("-1", Err(OutOfRange)),
        ("-0.0000006", Err(OutOfRange)),
        ("01", Err(Syntax)),
        ("-01", Err(Syntax)),
        ("00.5", Err(Syntax)),
        ("+1", Err(Syntax)),
        ("", Err(Empty)),
    ];
    for (text, expected) in cases {
        let parsed = lenient::<Usdc>(text).map(|(value, rounded)| (value.as_micros(), rounded));
        assert_eq!(parsed, expected, "{text:?}");
    }
    for text in NOT_NUMBERS {
        assert_eq!(lenient::<Usdc>(text), Err(Syntax), "{text:?}");
    }
}

#[test]
fn lenient_signed_usdc_rounds_negatives_symmetrically() {
    let min = i64::MIN;
    let cases = [
        ("-22798.123456789", Ok((-22_798_123_457, Rounded::Yes))),
        ("-0.0000015", Ok((-2, Rounded::Yes))),
        ("-0.0000025", Ok((-2, Rounded::Yes))),
        ("-1e-7", Ok((0, Rounded::Yes))),
        ("-9223372036854.775808", Ok((min, Rounded::No))),
        ("-9223372036854.7758085", Ok((min, Rounded::Yes))),
        ("-9223372036854.7758086", Err(OutOfRange)),
    ];
    for (text, expected) in cases {
        let parsed =
            lenient::<SignedUsdc>(text).map(|(value, rounded)| (value.as_micros(), rounded));
        assert_eq!(parsed, expected, "{text:?}");
    }
}

#[test]
fn lenient_price_and_bps_round_then_check_the_range() {
    let prices = [
        ("0.02", Ok((20_000, Rounded::No))),
        ("0.9999994", Ok((999_999, Rounded::Yes))),
        ("0.9999995", Ok((1_000_000, Rounded::Yes))),
        ("1.0000005", Ok((1_000_000, Rounded::Yes))),
        ("1.0000006", Err(OutOfRange)),
        ("-0.0000001", Ok((0, Rounded::Yes))),
        ("4294967296", Err(OutOfRange)),
    ];
    for (text, expected) in prices {
        let parsed = lenient::<Price>(text).map(|(value, rounded)| (value.as_micros(), rounded));
        assert_eq!(parsed, expected, "{text:?}");
    }
    let ratios = [
        ("12.34", Ok((1_234, Rounded::No))),
        ("5e-1", Ok((50, Rounded::No))),
        ("1.235", Ok((124, Rounded::Yes))),
        ("1.245", Ok((124, Rounded::Yes))),
        ("-1.235", Ok((-124, Rounded::Yes))),
        ("21474836.48", Err(OutOfRange)),
    ];
    for (text, expected) in ratios {
        let parsed = lenient::<Bps>(text).map(|(value, rounded)| (value.as_bps(), rounded));
        assert_eq!(parsed, expected, "{text:?}");
    }
}

#[test]
fn display_writes_every_decimal_place() {
    assert_display(Usdc::ZERO, "0.000000");
    assert_display(usdc(1), "0.000001");
    assert_display(usdc(1_500_000), "1.500000");
    assert_display(usdc(50_000_000_000), "50000.000000");
    assert_display(usdc(i64::MAX), "9223372036854.775807");
    assert_display(shares(50_510_000), "50.510000");
    assert_display(signed(-1), "-0.000001");
    assert_display(signed(-1_500_000), "-1.500000");
    assert_display(signed(i64::MIN), "-9223372036854.775808");
    assert_display(signed(i64::MAX), "9223372036854.775807");
    assert_display(price(0), "0.000000");
    assert_display(price(20_000), "0.020000");
    assert_display(price(1_000_000), "1.000000");
    assert_display(Bps::from_bps(0), "0.00");
    assert_display(Bps::from_bps(1), "0.01");
    assert_display(Bps::from_bps(-1), "-0.01");
    assert_display(Bps::from_bps(1_234), "12.34");
    assert_display(Bps::from_bps(i32::MIN), "-21474836.48");
    assert_display(Bps::from_bps(i32::MAX), "21474836.47");
}

#[test]
fn constructors_refuse_out_of_range_values() {
    assert_eq!(Usdc::from_micros(-1), None);
    assert_eq!(Usdc::from_micros(0), Some(Usdc::ZERO));
    assert_eq!(Shares::from_micros(i64::MIN), None);
    assert_eq!(Shares::from_micros(0), Some(Shares::ZERO));
    assert_eq!(Price::from_micros(1_000_001), None);
    assert_eq!(Price::from_micros(u32::MAX), None);
    assert_eq!(price(1_000_000).as_micros(), 1_000_000);
    assert_eq!(Bps::from_bps(-5).as_bps(), -5);
    assert_eq!(SignedUsdc::ZERO.as_micros(), 0);
}

#[test]
fn checked_arithmetic_stops_at_the_range() {
    let max = usdc(i64::MAX);
    assert_eq!(max.checked_add(usdc(1)), None);
    assert_eq!(max.checked_add(Usdc::ZERO), Some(max));
    assert_eq!(usdc(1).checked_sub(usdc(2)), None);
    assert_eq!(usdc(2).checked_sub(usdc(2)), Some(Usdc::ZERO));
    assert_eq!(Usdc::ZERO.checked_sub(Usdc::ZERO), Some(Usdc::ZERO));
    assert_eq!(shares(i64::MAX).checked_add(shares(1)), None);
    assert_eq!(shares(1).checked_sub(shares(2)), None);
    assert_eq!(shares(3).checked_add(shares(4)), Some(shares(7)));
    assert_eq!(signed(i64::MAX).checked_add(signed(1)), None);
    assert_eq!(signed(i64::MIN).checked_sub(signed(1)), None);
    assert_eq!(signed(i64::MIN).checked_neg(), None);
    assert_eq!(signed(i64::MAX).checked_neg(), Some(signed(-i64::MAX)));
    assert_eq!(signed(1).checked_sub(signed(2)), Some(signed(-1)));
    assert_eq!(SignedUsdc::from(max), signed(i64::MAX));
    assert_eq!(SignedUsdc::from(Usdc::ZERO), SignedUsdc::ZERO);
}

#[test]
fn notional_at_rounds_half_even_and_never_exceeds_the_shares() {
    let cases = [
        (10_000_000, 500_000, 5_000_000),
        (1, 500_000, 0),
        (3, 500_000, 2),
        (2, 750_000, 2),
        (1, 1, 0),
        (0, 1_000_000, 0),
        (5_000_000, 0, 0),
        (i64::MAX, 1_000_000, i64::MAX),
        (i64::MAX, 999_999, 9_223_362_813_482_738_952),
    ];
    for (quantity, at, expected) in cases {
        assert_eq!(
            shares(quantity).notional_at(price(at)),
            usdc(expected),
            "{quantity} at {at}"
        );
    }
}

#[test]
fn notional_and_price_decodes_on_chain_fills() {
    let fill = |notional, quantity, at| FillAmounts {
        notional: usdc(notional),
        shares: shares(quantity),
        price: price(at),
    };
    let max = u128::from(i64::MAX.unsigned_abs());
    let cases = [
        // oc §A3: a BUY with maker 1,010,200 and taker 50,510,000 is price 0.02.
        (
            Side::Buy,
            1_010_200,
            50_510_000,
            Ok(fill(1_010_200, 50_510_000, 20_000)),
        ),
        (
            Side::Sell,
            50_510_000,
            1_010_200,
            Ok(fill(1_010_200, 50_510_000, 20_000)),
        ),
        // Its complement in a mint match: a BUY at 0.98.
        (
            Side::Buy,
            49_499_800,
            50_510_000,
            Ok(fill(49_499_800, 50_510_000, 980_000)),
        ),
        (Side::Buy, 1, 3, Ok(fill(1, 3, 333_333))),
        (Side::Buy, 2, 3, Ok(fill(2, 3, 666_667))),
        (Side::Buy, 1, 2_000_000, Ok(fill(1, 2_000_000, 0))),
        (Side::Buy, 3, 2_000_000, Ok(fill(3, 2_000_000, 2))),
        (Side::Buy, 0, 5_000_000, Ok(fill(0, 5_000_000, 0))),
        (Side::Sell, 7, 7, Ok(fill(7, 7, 1_000_000))),
        (Side::Buy, max, max, Ok(fill(i64::MAX, i64::MAX, 1_000_000))),
        (Side::Buy, 5, 0, Err(FillError::ZeroShares)),
        (Side::Sell, 0, 5, Err(FillError::ZeroShares)),
        (Side::Buy, 0, 0, Err(FillError::ZeroShares)),
        (
            Side::Buy,
            1_000_001,
            1_000_000,
            Err(FillError::PriceAboveOne),
        ),
        (
            Side::Sell,
            1_000_000,
            1_000_001,
            Err(FillError::PriceAboveOne),
        ),
        (Side::Buy, max + 1, 1, Err(FillError::AmountTooLarge)),
        (Side::Sell, 1, max + 1, Err(FillError::AmountTooLarge)),
        (Side::Buy, u128::MAX, 1, Err(FillError::AmountTooLarge)),
    ];
    for (side, maker, taker, expected) in cases {
        assert_eq!(
            notional_and_price(side, word(maker), word(taker)),
            expected,
            "{side:?} {maker} {taker}"
        );
    }
    let mut top_byte = word(1);
    top_byte[0] = 1;
    assert_eq!(
        notional_and_price(Side::Buy, word(1), top_byte),
        Err(FillError::AmountTooLarge)
    );
    let oc_example = notional_and_price(Side::Buy, word(1_010_200), word(50_510_000)).unwrap();
    assert_eq!(oc_example.price.to_string(), "0.020000");
}

proptest! {
    #[test]
    fn display_round_trips_through_both_parsers(
        unsigned in 0..=i64::MAX,
        any in any::<i64>(),
        at in 0..=1_000_000_u32,
        bps in any::<i32>(),
    ) {
        round_trips(usdc(unsigned))?;
        round_trips(shares(unsigned))?;
        round_trips(signed(any))?;
        round_trips(price(at))?;
        round_trips(Bps::from_bps(bps))?;
    }

    #[test]
    fn lenient_rounds_extra_places_like_wide_division(
        whole in 0..=9_223_372_036_854_u64,
        (places, fraction) in (7..=18_u32).prop_flat_map(|places| (Just(places), 0..10_u64.pow(places))),
        negative in any::<bool>(),
    ) {
        let width = usize::try_from(places).unwrap();
        let text = format!("{}{whole}.{fraction:0width$}", if negative { "-" } else { "" });
        let exact = i128::from(whole) * 10_i128.pow(places) + i128::from(fraction);
        let dropped = 10_i128.pow(places - 6);
        let magnitude = half_even(exact, dropped);
        let expected_rounded = if exact % dropped == 0 { Rounded::No } else { Rounded::Yes };
        let units = if negative { -magnitude } else { magnitude };
        let expected = i64::try_from(units)
            .map(|micros| (signed(micros), expected_rounded))
            .map_err(|_| OutOfRange);
        prop_assert_eq!(lenient::<SignedUsdc>(&text), expected);
        if !negative {
            let expected = expected.map(|(value, rounded)| (usdc(value.as_micros()), rounded));
            prop_assert_eq!(lenient::<Usdc>(&text), expected);
        }
    }

    #[test]
    fn lenient_applies_exponents_like_wide_arithmetic(
        mantissa in any::<u64>(),
        exponent in -30..=20_i32,
    ) {
        let text = format!("{mantissa}e{exponent}");
        let shift = exponent + 6;
        let mantissa = i128::from(mantissa);
        let expected = if shift >= 0 {
            mantissa.checked_mul(10_i128.pow(shift.unsigned_abs())).map(|units| (units, Rounded::No))
        } else {
            let dropped = 10_i128.pow(shift.unsigned_abs());
            let rounded = if mantissa % dropped == 0 { Rounded::No } else { Rounded::Yes };
            Some((half_even(mantissa, dropped), rounded))
        };
        let expected = expected
            .and_then(|(units, rounded)| Some((usdc(i64::try_from(units).ok()?), rounded)))
            .ok_or(OutOfRange);
        prop_assert_eq!(lenient::<Usdc>(&text), expected);
    }

    #[test]
    fn checked_arithmetic_matches_wide_arithmetic(
        a in 0..=i64::MAX,
        b in 0..=i64::MAX,
        x in any::<i64>(),
        y in any::<i64>(),
    ) {
        let sum = i64::try_from(i128::from(a) + i128::from(b)).ok();
        prop_assert_eq!(usdc(a).checked_add(usdc(b)), sum.map(usdc));
        prop_assert_eq!(usdc(a).checked_sub(usdc(b)), (a >= b).then(|| usdc(a - b)));
        prop_assert_eq!(shares(a).checked_add(shares(b)), sum.map(shares));
        prop_assert_eq!(shares(a).checked_sub(shares(b)), (a >= b).then(|| shares(a - b)));
        let wide = |units: i128| i64::try_from(units).ok().map(signed);
        prop_assert_eq!(signed(x).checked_add(signed(y)), wide(i128::from(x) + i128::from(y)));
        prop_assert_eq!(signed(x).checked_sub(signed(y)), wide(i128::from(x) - i128::from(y)));
        prop_assert_eq!(signed(x).checked_neg(), wide(-i128::from(x)));
    }

    #[test]
    fn fill_price_is_within_half_a_micro_of_exact(
        (quantity, notional) in (1..=i64::MAX).prop_flat_map(|quantity| (Just(quantity), 0..=quantity)),
    ) {
        let (maker, taker) = (word(u128::from(notional.unsigned_abs())), word(u128::from(quantity.unsigned_abs())));
        let fill = notional_and_price(Side::Buy, maker, taker).unwrap();
        prop_assert_eq!(notional_and_price(Side::Sell, taker, maker), Ok(fill));
        prop_assert_eq!((fill.notional, fill.shares), (usdc(notional), shares(quantity)));
        let error = i128::from(fill.price.as_micros()) * i128::from(quantity)
            - i128::from(notional) * 1_000_000;
        prop_assert!(2 * error.abs() <= i128::from(quantity), "{error}");
    }

    #[test]
    fn notional_at_is_within_half_a_micro_of_exact(quantity in 0..=i64::MAX, at in 0..=1_000_000_u32) {
        let notional = shares(quantity).notional_at(price(at)).as_micros();
        prop_assert!(notional <= quantity);
        let error = i128::from(notional) * 1_000_000 - i128::from(quantity) * i128::from(at);
        prop_assert!(2 * error.abs() <= 1_000_000, "{error}");
    }
}
