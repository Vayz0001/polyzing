//! Money and quantity types.
//!
//! Integer fixed-point only. Floats and lossy casts are denied in this module so a
//! rounding error can never reach an alert threshold or a displayed amount.
//!
//! Stub: U02 fills this module: representations, the strict parser (decimal, at most 6 dp, no
//! exponent) for user input, the lenient rounding parser for Data API number text, checked
//! arithmetic, `notional_and_price` and decimal `Display`. The type names are frozen by U00b2.
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::as_conversions
)]

/// An amount of USDC in micro-units (6 decimal places), never negative. A §4: `Usdc(i64)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Usdc {}

/// A signed amount of USDC in micro-units, for profit and loss. A §4: `SignedUsdc(i64)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignedUsdc {}

/// A quantity of outcome shares in micro-units (6 decimal places), never negative.
/// A §4: `Shares(i64)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Shares {}

/// A price in micro-units within [0, 1_000_000], rounded half-even once from exact amounts.
/// A §4: `Price(u32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Price {}

/// A signed ratio in basis points: 1% is 100. A §4: `Bps(i32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bps {}
