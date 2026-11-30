//! Money and quantity types.
//!
//! Integer fixed-point only. Floats, lossy casts, unchecked arithmetic and panicking indexing
//! are denied in this module, so a rounding error or an overflow can never reach an alert
//! threshold or a displayed amount.
//!
//! [`Usdc`], [`SignedUsdc`], [`Shares`] and [`Price`] count micro-units (6 decimal places). [`Bps`]
//! counts basis points, and its text is a percentage with 2 decimal places, the form rules use
//! for `Pct` fields.
//!
//! Text comes in two ways. [`parse_strict`] takes user input (rule values, connector amounts): a
//! plain decimal that never needs rounding. [`parse_lenient_round`] takes the raw text of a JSON
//! number from the Data API or Gamma, rounds it half-even to the type's scale and says whether it
//! did (A §3.4). `Display` writes every decimal place (`0.020000`), so its output parses back
//! strictly to the same value.
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::cmp::Ordering;
use std::fmt;
use std::num::NonZeroU128;

use sealed::{Sealed, Signedness};

/// An amount of USDC in micro-units (6 decimal places), never negative. A §4: `Usdc(i64)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Usdc(i64);

/// A signed amount of USDC in micro-units, for profit and loss. A §4: `SignedUsdc(i64)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignedUsdc(i64);

/// A quantity of outcome shares in micro-units (6 decimal places), never negative.
/// A §4: `Shares(i64)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Shares(i64);

/// A price in micro-units within [0, 1_000_000], rounded half-even once from exact amounts.
/// A §4: `Price(u32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Price(u32);

/// A signed ratio in basis points: 1% is 100. A §4: `Bps(i32)`.
///
/// Its text is a percentage with at most 2 decimal places: `12.34` is 1,234 bps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bps(i32);

/// Micro-units in one whole USDC, share or price.
const MICROS_PER_WHOLE: NonZeroU128 = match NonZeroU128::new(1_000_000) {
    Some(micros) => micros,
    None => NonZeroU128::MIN,
};

impl Usdc {
    /// Zero.
    pub const ZERO: Self = Self(0);

    /// `micros` micro-units, or `None` when negative.
    #[must_use]
    pub const fn from_micros(micros: i64) -> Option<Self> {
        if micros < 0 { None } else { Some(Self(micros)) }
    }

    /// The amount in micro-units.
    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    /// `self + other`, or `None` on overflow.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        add_units(self, other)
    }

    /// `self - other`, or `None` when `other` is larger.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        sub_units(self, other)
    }
}

impl SignedUsdc {
    /// Zero.
    pub const ZERO: Self = Self(0);

    /// `micros` micro-units.
    #[must_use]
    pub const fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    /// The amount in micro-units.
    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    /// `self + other`, or `None` on overflow.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        add_units(self, other)
    }

    /// `self - other`, or `None` on overflow.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        sub_units(self, other)
    }

    /// `-self`, or `None` for the most negative amount.
    #[must_use]
    pub fn checked_neg(self) -> Option<Self> {
        self.0.checked_neg().map(Self)
    }
}

impl From<Usdc> for SignedUsdc {
    fn from(amount: Usdc) -> Self {
        Self(amount.0)
    }
}

impl Shares {
    /// Zero.
    pub const ZERO: Self = Self(0);

    /// `micros` micro-shares, or `None` when negative.
    #[must_use]
    pub const fn from_micros(micros: i64) -> Option<Self> {
        if micros < 0 { None } else { Some(Self(micros)) }
    }

    /// The quantity in micro-shares.
    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    /// `self + other`, or `None` on overflow.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        add_units(self, other)
    }

    /// `self - other`, or `None` when `other` is larger.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        sub_units(self, other)
    }

    /// What these shares cost at `price`, rounded half-even to a micro-unit: the notional of a
    /// Data API row, a book level or a position.
    #[must_use]
    pub fn notional_at(self, price: Price) -> Usdc {
        let exact = u128::from(self.0.unsigned_abs()).saturating_mul(u128::from(price.0));
        // A price is at most 1, so the notional is at most the shares' own i64: it always fits,
        // and the product above (below 2^83) never saturates.
        Usdc(i64::try_from(div_half_even(exact, MICROS_PER_WHOLE)).unwrap_or(i64::MAX))
    }
}

impl Price {
    /// `micros` micro-units, or `None` above 1 (1,000,000).
    #[must_use]
    pub const fn from_micros(micros: u32) -> Option<Self> {
        if micros > 1_000_000 {
            None
        } else {
            Some(Self(micros))
        }
    }

    /// The price in micro-units.
    #[must_use]
    pub const fn as_micros(self) -> u32 {
        self.0
    }
}

impl Bps {
    /// `bps` basis points.
    #[must_use]
    pub const fn from_bps(bps: i32) -> Self {
        Self(bps)
    }

    /// The ratio in basis points.
    #[must_use]
    pub const fn as_bps(self) -> i32 {
        self.0
    }
}

/// A fixed-point type of this module, which [`parse_strict`] and [`parse_lenient_round`]
/// produce. Sealed: only this module implements it, so every value has passed its type's range
/// check.
pub trait FixedPoint: Sealed + fmt::Display {}

mod sealed {
    /// Whether a type's text may carry a minus sign.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Signedness {
        /// Never negative: the strict parser refuses any sign.
        NonNegative,
        /// May be negative: the strict parser takes a leading `-`.
        Signed,
    }

    /// What the parsers and `Display` need from a type. In a private module, so no other crate
    /// can implement `FixedPoint` and skip the range checks.
    pub trait Sealed: Copy {
        /// Decimal places in the text form.
        const SCALE: u32;
        /// Whether the text may carry a minus sign.
        const SIGNEDNESS: Signedness;
        /// The value of `units` units of the last decimal place, or `None` outside the range.
        fn from_units(units: i128) -> Option<Self>;
        /// The value in units of the last decimal place.
        fn units(self) -> i128;
    }
}

impl Sealed for Usdc {
    const SCALE: u32 = 6;
    const SIGNEDNESS: Signedness = Signedness::NonNegative;
    fn from_units(units: i128) -> Option<Self> {
        i64::try_from(units).ok().and_then(Self::from_micros)
    }
    fn units(self) -> i128 {
        i128::from(self.0)
    }
}

impl Sealed for SignedUsdc {
    const SCALE: u32 = 6;
    const SIGNEDNESS: Signedness = Signedness::Signed;
    fn from_units(units: i128) -> Option<Self> {
        i64::try_from(units).ok().map(Self)
    }
    fn units(self) -> i128 {
        i128::from(self.0)
    }
}

impl Sealed for Shares {
    const SCALE: u32 = 6;
    const SIGNEDNESS: Signedness = Signedness::NonNegative;
    fn from_units(units: i128) -> Option<Self> {
        i64::try_from(units).ok().and_then(Self::from_micros)
    }
    fn units(self) -> i128 {
        i128::from(self.0)
    }
}

impl Sealed for Price {
    const SCALE: u32 = 6;
    const SIGNEDNESS: Signedness = Signedness::NonNegative;
    fn from_units(units: i128) -> Option<Self> {
        u32::try_from(units).ok().and_then(Self::from_micros)
    }
    fn units(self) -> i128 {
        i128::from(self.0)
    }
}

impl Sealed for Bps {
    const SCALE: u32 = 2;
    const SIGNEDNESS: Signedness = Signedness::Signed;
    fn from_units(units: i128) -> Option<Self> {
        i32::try_from(units).ok().map(Self)
    }
    fn units(self) -> i128 {
        i128::from(self.0)
    }
}

/// Implements [`FixedPoint`] and the decimal `Display` for types that implement `Sealed`.
macro_rules! fixed_point {
    ($($name:ident),+) => {$(
        impl FixedPoint for $name {}

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_decimal(f, self.units(), Self::SCALE)
            }
        }
    )+};
}

fixed_point!(Usdc, SignedUsdc, Shares, Price, Bps);

/// Writes `units` units of the last of `scale` decimal places, with every place: `-1.500000`.
fn write_decimal(f: &mut fmt::Formatter<'_>, units: i128, scale: u32) -> fmt::Result {
    let one = 10_u128
        .checked_pow(scale)
        .and_then(NonZeroU128::new)
        .ok_or(fmt::Error)?;
    let width = usize::try_from(scale).map_err(|_| fmt::Error)?;
    let magnitude = units.unsigned_abs();
    let whole = magnitude / one;
    let fraction = magnitude % one;
    let sign = if units < 0 { "-" } else { "" };
    write!(f, "{sign}{whole}.{fraction:0width$}")
}

/// `a + b` within `T`'s range.
fn add_units<T: Sealed>(a: T, b: T) -> Option<T> {
    T::from_units(a.units().checked_add(b.units())?)
}

/// `a - b` within `T`'s range.
fn sub_units<T: Sealed>(a: T, b: T) -> Option<T> {
    T::from_units(a.units().checked_sub(b.units())?)
}

/// Whether [`parse_lenient_round`] dropped non-zero digits to fit the type's scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rounded {
    /// The value is exactly the text's.
    No,
    /// The value is the text's, rounded half-even to the type's scale.
    Yes,
}

/// Why a decimal text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseMoneyError {
    /// The text is empty.
    #[error("empty amount")]
    Empty,
    /// Not a number of the accepted form: a stray character, no digit before or after the
    /// point, or (in a JSON number) a leading zero or a `+`.
    #[error("not a decimal number")]
    Syntax,
    /// An exponent such as `1e-7`, which user input may not use.
    #[error("exponents are not allowed")]
    Exponent,
    /// A `+`, or a `-` on a type that is never negative.
    #[error("sign not allowed")]
    Sign,
    /// More decimal places than the type keeps.
    #[error("more than {scale} decimal places")]
    TooPrecise {
        /// The type's decimal places.
        scale: u32,
    },
    /// Outside the type's range: too large, negative for a type that is never negative, or a
    /// price above 1.
    #[error("amount out of range")]
    OutOfRange,
}

/// Parses user input: a plain decimal such as `50000` or `0.25` with at most the type's decimal
/// places (6, or 2 for [`Bps`]) and no exponent. Only the signed types take a leading `-`; none
/// takes `+`. Leading zeros are allowed. Nothing is rounded: text the type cannot hold exactly
/// is refused.
///
/// # Errors
///
/// [`ParseMoneyError::Exponent`], [`ParseMoneyError::Sign`] and [`ParseMoneyError::TooPrecise`]
/// for the forms above, [`ParseMoneyError::OutOfRange`] past the type's range, and
/// [`ParseMoneyError::Empty`] or [`ParseMoneyError::Syntax`] for anything else.
pub fn parse_strict<T: FixedPoint>(text: &str) -> Result<T, ParseMoneyError> {
    let parts = split(text)?;
    if matches!(
        (parts.mark, T::SIGNEDNESS),
        (Mark::Plus, _) | (Mark::Minus, Signedness::NonNegative)
    ) {
        return Err(ParseMoneyError::Sign);
    }
    if parts.exponent.is_some() {
        return Err(ParseMoneyError::Exponent);
    }
    let too_precise = ParseMoneyError::TooPrecise { scale: T::SCALE };
    let places = u32::try_from(parts.fraction.len()).map_err(|_| too_precise)?;
    if places > T::SCALE {
        return Err(too_precise);
    }
    let missing_places = i128::from(T::SCALE.saturating_sub(places));
    let magnitude = append_digits(0, parts.whole)
        .and_then(|units| append_digits(units, parts.fraction))
        .and_then(|units| scale_up(units, missing_places))
        .ok_or(ParseMoneyError::OutOfRange)?;
    signed_value(parts.mark, magnitude)
}

/// Parses the raw text of a JSON number (serde_json's `RawValue`) from the Data API or Gamma,
/// rounded half-even to the type's decimal places: `0.9599999999` is `0.960000` and `1e-7` is
/// zero, both [`Rounded::Yes`]. The text must be a JSON number: an optional `-`, no leading
/// zero, an optional fraction and exponent. The range is checked after rounding, so a tiny
/// negative such as `-1e-9` is zero even for a type that is never negative.
///
/// # Errors
///
/// [`ParseMoneyError::Empty`] or [`ParseMoneyError::Syntax`] for text that is not a JSON number,
/// and [`ParseMoneyError::OutOfRange`] when the rounded value is outside the type's range.
pub fn parse_lenient_round<T: FixedPoint>(raw: &str) -> Result<(T, Rounded), ParseMoneyError> {
    let parts = split(raw)?;
    if parts.mark == Mark::Plus || matches!(parts.whole, [b'0', _, ..]) {
        return Err(ParseMoneyError::Syntax);
    }
    let out_of_range = ParseMoneyError::OutOfRange;
    // Counted in units of the type's last place, the digits of whole and fraction before `cut`
    // are kept and the rest decide the rounding. A huge exponent saturates `cut`, which still
    // keeps nothing or overflows, as the exact value would.
    let whole_len = i128::try_from(parts.whole.len()).map_err(|_| out_of_range)?;
    let len = whole_len
        .checked_add(i128::try_from(parts.fraction.len()).map_err(|_| out_of_range)?)
        .ok_or(out_of_range)?;
    let cut = whole_len
        .saturating_add(parts.exponent.unwrap_or(0))
        .saturating_add(i128::from(T::SCALE));
    let keep = usize::try_from(cut.clamp(0, len)).map_err(|_| out_of_range)?;
    let mut digits = parts.whole.iter().chain(parts.fraction).copied();
    let kept = digits
        .by_ref()
        .take(keep)
        .try_fold(0, append_digit)
        .and_then(|kept| scale_up(kept, cut.saturating_sub(len)))
        .ok_or(out_of_range)?;
    // A cut before the first digit makes the first dropped place an implied zero.
    let first_dropped = if cut < 0 {
        b'0'
    } else {
        digits.next().unwrap_or(b'0')
    };
    let rest_non_zero = digits.any(|digit| digit != b'0');
    let round_up = match first_dropped.cmp(&b'5') {
        Ordering::Greater => true,
        Ordering::Equal => rest_non_zero || kept & 1 == 1,
        Ordering::Less => false,
    };
    let rounded = if first_dropped == b'0' && !rest_non_zero {
        Rounded::No
    } else {
        Rounded::Yes
    };
    let magnitude = if round_up {
        kept.checked_add(1).ok_or(out_of_range)?
    } else {
        kept
    };
    Ok((signed_value(parts.mark, magnitude)?, rounded))
}

/// A sign written before a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    None,
    Plus,
    Minus,
}

/// A number's text cut into its parts, before either parser's rules about which it accepts.
struct Parts<'a> {
    mark: Mark,
    /// ASCII digits before the point; never empty.
    whole: &'a [u8],
    /// ASCII digits after the point; empty without a point.
    fraction: &'a [u8],
    /// The exponent after `e` or `E`, saturated at the ends of the `i128` range.
    exponent: Option<i128>,
}

/// Cuts `text` as `[+-]digits[.digits][(e|E)[+-]digits]`.
fn split(text: &str) -> Result<Parts<'_>, ParseMoneyError> {
    let (mark, rest) = match text.as_bytes() {
        [] => return Err(ParseMoneyError::Empty),
        [b'-', rest @ ..] => (Mark::Minus, rest),
        [b'+', rest @ ..] => (Mark::Plus, rest),
        rest => (Mark::None, rest),
    };
    let (whole, rest) = take_digits(rest);
    let (fraction, rest) = match rest {
        [b'.', after @ ..] => match take_digits(after) {
            ([], _) => return Err(ParseMoneyError::Syntax),
            found => found,
        },
        _ => (&[][..], rest),
    };
    let (exponent, rest) = match rest {
        [b'e' | b'E', after @ ..] => {
            let (negative, after) = match after {
                [b'-', after @ ..] => (true, after),
                [b'+', after @ ..] => (false, after),
                _ => (false, after),
            };
            let (digits, rest) = take_digits(after);
            if digits.is_empty() {
                return Err(ParseMoneyError::Syntax);
            }
            let magnitude = digits.iter().fold(0_i128, |value, &digit| {
                value
                    .saturating_mul(10)
                    .saturating_add(i128::from(digit_value(digit)))
            });
            (
                Some(if negative {
                    magnitude.saturating_neg()
                } else {
                    magnitude
                }),
                rest,
            )
        }
        _ => (None, rest),
    };
    if whole.is_empty() || !rest.is_empty() {
        return Err(ParseMoneyError::Syntax);
    }
    Ok(Parts {
        mark,
        whole,
        fraction,
        exponent,
    })
}

/// Splits `bytes` after its leading ASCII digits.
fn take_digits(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(bytes.len());
    bytes.split_at(end)
}

/// The value of an ASCII digit, which [`take_digits`] checked.
fn digit_value(digit: u8) -> u8 {
    digit.saturating_sub(b'0')
}

/// `value` with the ASCII `digit` appended, or `None` past the `i128` range.
fn append_digit(value: i128, digit: u8) -> Option<i128> {
    value
        .checked_mul(10)?
        .checked_add(i128::from(digit_value(digit)))
}

/// `value` with the ASCII `digits` appended, or `None` past the `i128` range.
fn append_digits(value: i128, digits: &[u8]) -> Option<i128> {
    digits.iter().copied().try_fold(value, append_digit)
}

/// `value` times 10 to the `places` (none when not positive), or `None` past the `i128` range.
/// Zero stays zero for any `places`; any other value overflows within 39 steps.
fn scale_up(value: i128, places: i128) -> Option<i128> {
    if value == 0 {
        return Some(0);
    }
    (0..places).try_fold(value, |value, _| value.checked_mul(10))
}

/// `magnitude` units under `mark` as a `T`, or [`ParseMoneyError::OutOfRange`].
fn signed_value<T: Sealed>(mark: Mark, magnitude: i128) -> Result<T, ParseMoneyError> {
    let units = if mark == Mark::Minus {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    };
    units
        .and_then(T::from_units)
        .ok_or(ParseMoneyError::OutOfRange)
}

/// `numerator / denominator` rounded half-even.
fn div_half_even(numerator: u128, denominator: NonZeroU128) -> u128 {
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    // The remainder is below the denominator, so comparing it with the rest of the denominator
    // compares twice the remainder with the denominator without overflow.
    let round_up = match remainder.cmp(&denominator.get().saturating_sub(remainder)) {
        Ordering::Greater => true,
        Ordering::Equal => quotient & 1 == 1,
        Ordering::Less => false,
    };
    // Rounding up needs a remainder, so a denominator of at least 2: the quotient is at most
    // half of u128::MAX and never saturates.
    if round_up {
        quotient.saturating_add(1)
    } else {
        quotient
    }
}

/// The side of an order, from that order's own point of view: on-chain `side` 0 is
/// [`Side::Buy`], 1 is [`Side::Sell`] (A §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    /// The order pays collateral for shares.
    Buy,
    /// The order sells shares for collateral.
    Sell,
}

/// The amounts of one `OrderFilled` log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillAmounts {
    /// The collateral that changed hands.
    pub notional: Usdc,
    /// The outcome shares that changed hands.
    pub shares: Shares,
    /// `notional / shares`, rounded half-even once to a micro-unit.
    pub price: Price,
}

/// Why an `OrderFilled` log's amounts make no fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FillError {
    /// An amount above `i64::MAX` micro-units, far beyond any real fill.
    #[error("fill amount above the i64 micro-unit range")]
    AmountTooLarge,
    /// No shares changed hands, so there is no price.
    #[error("fill of zero shares")]
    ZeroShares,
    /// More collateral than shares: a price above 1.
    #[error("fill price above 1")]
    PriceAboveOne,
}

/// The notional, shares and price of an `OrderFilled` log from its `side` and its
/// `makerAmountFilled` and `takerAmountFilled` words (big-endian uint256, 6 decimals; A §3.3).
/// A buy pays the maker amount in collateral for the taker amount in shares; a sell the reverse.
/// The price is rounded half-even once, from the exact amounts.
///
/// # Errors
///
/// [`FillError::AmountTooLarge`] for an amount above `i64::MAX`, [`FillError::ZeroShares`] and
/// [`FillError::PriceAboveOne`] for amounts that make no price.
pub fn notional_and_price(
    side: Side,
    maker_amount: [u8; 32],
    taker_amount: [u8; 32],
) -> Result<FillAmounts, FillError> {
    let maker = word_micros(maker_amount)?;
    let taker = word_micros(taker_amount)?;
    let (collateral, shares) = match side {
        Side::Buy => (maker, taker),
        Side::Sell => (taker, maker),
    };
    let divisor =
        NonZeroU128::new(u128::from(shares.unsigned_abs())).ok_or(FillError::ZeroShares)?;
    if collateral > shares {
        return Err(FillError::PriceAboveOne);
    }
    // Below 2^83: never saturates.
    let scaled = u128::from(collateral.unsigned_abs()).saturating_mul(MICROS_PER_WHOLE.get());
    let price = u32::try_from(div_half_even(scaled, divisor))
        .ok()
        .and_then(Price::from_micros)
        .ok_or(FillError::PriceAboveOne)?;
    Ok(FillAmounts {
        notional: Usdc(collateral),
        shares: Shares(shares),
        price,
    })
}

/// A big-endian uint256 word as a non-negative `i64`.
fn word_micros(word: [u8; 32]) -> Result<i64, FillError> {
    let [high @ .., b0, b1, b2, b3, b4, b5, b6, b7] = word;
    if high.iter().any(|&byte| byte != 0) {
        return Err(FillError::AmountTooLarge);
    }
    i64::try_from(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
        .map_err(|_| FillError::AmountTooLarge)
}
