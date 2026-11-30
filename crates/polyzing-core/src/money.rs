//! Money and quantity types.
//!
//! Integer fixed-point only. Floats and lossy casts are denied in this module so a
//! rounding error can never reach an alert threshold or a displayed amount.
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::as_conversions
)]
