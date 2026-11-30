//! Time helpers beyond the clock: the RFC 3339 forms of [`UtcMillis`].
//!
//! `UtcMillis` itself lives in `crate::clock`, where U00b2 froze it with the timer-capable
//! `Clock`. Payloads write times as `YYYY-MM-DDTHH:MM:SS.mmmZ`: always UTC, always three fraction
//! digits, so one instant has one text form.

use time::format_description::BorrowedFormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

use crate::clock::UtcMillis;

/// Why a time was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum TimeError {
    /// The text is not an RFC 3339 timestamp with an offset.
    #[error("not an RFC 3339 timestamp with an offset")]
    Invalid,
    /// The time is outside the years 0000 to 9999 that RFC 3339 can write.
    #[error("outside the years 0000 to 9999")]
    OutOfRange,
}

const NANOS_PER_MILLI: i128 = 1_000_000;

const UTC_MILLIS: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// Parses an RFC 3339 timestamp with any offset (`Z`, `+01:00`) and any number of fraction
/// digits. Sub-millisecond parts are dropped, rounding towards the past.
///
/// # Errors
///
/// [`TimeError::Invalid`] when the text is not RFC 3339 or has no offset.
pub fn parse_rfc3339(text: &str) -> Result<UtcMillis, TimeError> {
    let parsed = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| TimeError::Invalid)?;
    let millis = parsed.unix_timestamp_nanos().div_euclid(NANOS_PER_MILLI);
    // Years 0 to 9999 span about 3.2e14 ms, far inside i64.
    i64::try_from(millis)
        .map(UtcMillis::from_millis)
        .map_err(|_| TimeError::OutOfRange)
}

/// Writes `at` as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
///
/// # Errors
///
/// [`TimeError::OutOfRange`] for a time before year 0 or after year 9999.
pub fn format_rfc3339(at: UtcMillis) -> Result<String, TimeError> {
    let nanos = i128::from(at.as_millis()) * NANOS_PER_MILLI;
    let utc = OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| TimeError::OutOfRange)?
        .to_offset(UtcOffset::UTC);
    if !(0..=9999).contains(&utc.year()) {
        return Err(TimeError::OutOfRange);
    }
    utc.format(UTC_MILLIS).map_err(|_| TimeError::OutOfRange)
}
