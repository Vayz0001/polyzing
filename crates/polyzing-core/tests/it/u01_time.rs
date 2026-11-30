//! U01: time helpers.

use polyzing_core::clock::UtcMillis;
use polyzing_core::time::{TimeError, format_rfc3339, parse_rfc3339};

fn ms(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(millis)
}

#[test]
fn rfc3339_round_trips_with_millisecond_precision() {
    let at = ms(1_796_044_624_015);
    assert_eq!(format_rfc3339(at).unwrap(), "2026-11-30T13:17:04.015Z");
    assert_eq!(parse_rfc3339("2026-11-30T13:17:04.015Z").unwrap(), at);
    assert_eq!(
        format_rfc3339(UtcMillis::UNIX_EPOCH).unwrap(),
        "1970-01-01T00:00:00.000Z"
    );
    assert_eq!(format_rfc3339(ms(-1)).unwrap(), "1969-12-31T23:59:59.999Z");
    assert_eq!(parse_rfc3339("1969-12-31T23:59:59.999Z").unwrap(), ms(-1));
}

#[test]
fn rfc3339_parse_applies_offsets_and_any_fraction() {
    let at = ms(1_796_044_624_015);
    assert_eq!(parse_rfc3339("2026-11-30T14:17:04.015+01:00").unwrap(), at);
    assert_eq!(parse_rfc3339("2026-11-30T08:47:04.015-04:30").unwrap(), at);
    assert_eq!(parse_rfc3339("2026-11-30T13:17:04.015+00:00").unwrap(), at);
    assert_eq!(
        parse_rfc3339("2026-11-30T13:17:04Z").unwrap(),
        ms(1_796_044_624_000)
    );
    assert_eq!(
        parse_rfc3339("2026-11-30T13:17:04.0159Z").unwrap(),
        at,
        "truncated"
    );
}

#[test]
fn rfc3339_parse_rounds_sub_milliseconds_down() {
    assert_eq!(parse_rfc3339("1970-01-01T00:00:00.0009Z").unwrap(), ms(0));
    assert_eq!(parse_rfc3339("1969-12-31T23:59:59.9995Z").unwrap(), ms(-1));
}

#[test]
fn rfc3339_covers_years_0_to_9999() {
    let max = ms(253_402_300_799_999);
    let min = ms(-62_167_219_200_000);
    assert_eq!(format_rfc3339(max).unwrap(), "9999-12-31T23:59:59.999Z");
    assert_eq!(parse_rfc3339("9999-12-31T23:59:59.999Z").unwrap(), max);
    assert_eq!(format_rfc3339(min).unwrap(), "0000-01-01T00:00:00.000Z");
    assert_eq!(parse_rfc3339("0000-01-01T00:00:00.000Z").unwrap(), min);
    for out in [
        ms(253_402_300_800_000),
        ms(-62_167_219_200_001),
        ms(i64::MAX),
        ms(i64::MIN),
    ] {
        assert_eq!(format_rfc3339(out), Err(TimeError::OutOfRange), "{out:?}");
    }
}

#[test]
fn rfc3339_parse_rejects_other_forms() {
    for text in [
        "",
        "2026-11-30",
        "2026-11-30T13:17:04",
        "2026-11-30T13:17:04.015",
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-11-30T24:00:00Z",
        "2026-11-30T13:17:04.Z",
        "1796044624015",
        "+2026-11-30T13:17:04Z",
        " 2026-11-30T13:17:04Z",
        "2026-11-30T13:17:04Z ",
    ] {
        assert_eq!(parse_rfc3339(text), Err(TimeError::Invalid), "{text:?}");
    }
}
