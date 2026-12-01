//! U23: quiet windows across midnight and DST in two zones.

#![cfg(test)]

use polyzing_core::clock::UtcMillis;
use polyzing_core::schedule::{
    ClockTime, Day, MAX_RANGES, QuietBehaviour, QuietDay, QuietRange, QuietSchedule, QuietWindow,
    ScheduleError, quiet_window,
};
use polyzing_core::severity::Severity;
use polyzing_core::time::parse_rfc3339;
use serde_json::{Value, json};

fn at(text: &str) -> UtcMillis {
    parse_rfc3339(text).unwrap()
}

fn schedule(json: Value) -> QuietSchedule {
    serde_json::from_value(json).unwrap()
}

/// The same ranges every day of the week.
fn nightly(tz: &str, ranges: Value) -> QuietSchedule {
    let days: Vec<Value> = Day::ALL
        .iter()
        .map(|day| json!({"day": day.as_str(), "ranges": ranges}))
        .collect();
    schedule(json!({"tz": tz, "days": days, "behaviour": "digest"}))
}

fn inside_until(text: &str) -> QuietWindow {
    QuietWindow::Inside {
        ends_at: at(text),
        behaviour: QuietBehaviour::Digest,
        bypass_at: Severity::Critical,
    }
}

#[test]
fn a_range_wrapping_midnight_belongs_to_its_start_day() {
    // 2026-01-05 is a Monday.
    let monday_nights = schedule(json!({
        "tz": "UTC",
        "days": [{"day": "mon", "ranges": [{"start": "22:00", "end": "07:00"}]}],
        "behaviour": "digest",
    }));
    let window = |text| quiet_window(&monday_nights, at(text));
    assert_eq!(window("2026-01-05T21:59:59.999Z"), QuietWindow::Outside);
    assert_eq!(
        window("2026-01-05T22:00:00Z"),
        inside_until("2026-01-06T07:00:00Z")
    );
    assert_eq!(
        window("2026-01-06T06:59:59.999Z"),
        inside_until("2026-01-06T07:00:00Z")
    );
    assert_eq!(
        window("2026-01-06T07:00:00Z"),
        QuietWindow::Outside,
        "the end is exclusive"
    );
    // Tuesday night has no range, and Sunday's night is not Monday's.
    assert_eq!(window("2026-01-06T23:00:00Z"), QuietWindow::Outside);
    assert_eq!(window("2026-01-04T23:00:00Z"), QuietWindow::Outside);
    assert_eq!(window("2026-01-12T01:00:00Z"), QuietWindow::Outside);
    assert_eq!(
        window("2026-01-13T01:00:00Z"),
        inside_until("2026-01-13T07:00:00Z")
    );
}

#[test]
fn ranges_that_touch_or_overlap_form_one_period() {
    let split = schedule(json!({
        "tz": "UTC",
        "days": [
            {"day": "mon", "ranges": [{"start": "22:00", "end": "00:00"}]},
            {"day": "tue", "ranges": [
                {"start": "00:00", "end": "03:00"},
                {"start": "02:00", "end": "06:00"},
                {"start": "06:30", "end": "07:00"},
            ]},
        ],
        "behaviour": "skip",
        "bypass_at": "error",
    }));
    let expected = QuietWindow::Inside {
        ends_at: at("2026-01-06T06:00:00Z"),
        behaviour: QuietBehaviour::Skip,
        bypass_at: Severity::Error,
    };
    assert_eq!(quiet_window(&split, at("2026-01-05T23:00:00Z")), expected);
    assert_eq!(quiet_window(&split, at("2026-01-06T05:00:00Z")), expected);
    assert_eq!(
        quiet_window(&split, at("2026-01-06T06:10:00Z")),
        QuietWindow::Outside
    );
    assert!(matches!(
        quiet_window(&split, at("2026-01-06T06:45:00Z")),
        QuietWindow::Inside { ends_at, .. } if ends_at == at("2026-01-06T07:00:00Z")
    ));
}

#[test]
fn an_equal_start_and_end_is_a_whole_day_and_a_quiet_week_still_ends() {
    let sunday = schedule(json!({
        "tz": "UTC",
        "days": [{"day": "sun", "ranges": [{"start": "09:00", "end": "09:00"}]}],
        "behaviour": "silent",
    }));
    // 2026-01-11 is a Sunday.
    assert!(matches!(
        quiet_window(&sunday, at("2026-01-12T08:00:00Z")),
        QuietWindow::Inside { ends_at, behaviour: QuietBehaviour::Silent, .. }
            if ends_at == at("2026-01-12T09:00:00Z")
    ));
    let always = nightly("UTC", json!([{"start": "00:00", "end": "00:00"}]));
    let now = at("2026-01-05T12:00:00Z");
    let window = quiet_window(&always, now);
    let left = match window {
        QuietWindow::Inside { ends_at, .. } => ends_at.saturating_duration_since(now).as_secs(),
        QuietWindow::Outside => 0,
    };
    assert!((6 * 86_400..=9 * 86_400).contains(&left), "{window:?}");
}

#[test]
fn a_schedule_without_days_is_never_quiet() {
    let none = schedule(json!({"tz": "Europe/Lisbon", "days": [], "behaviour": "skip"}));
    assert_eq!(
        quiet_window(&none, at("2026-01-05T23:00:00Z")),
        QuietWindow::Outside
    );
}

#[test]
fn dst_in_new_york_follows_the_zone() {
    let nights = nightly(
        "America/New_York",
        json!([{"start": "22:00", "end": "07:00"}]),
    );
    // Spring forward on Sunday 2026-03-08 at 02:00 EST: the night lasts 8 hours.
    assert_eq!(
        quiet_window(&nights, at("2026-03-08T03:00:00Z")),
        inside_until("2026-03-08T11:00:00Z")
    );
    assert_eq!(
        quiet_window(&nights, at("2026-03-08T02:59:00Z")),
        QuietWindow::Outside
    );
    // Fall back on Sunday 2026-11-01 at 02:00 EDT: the night lasts 10 hours.
    assert_eq!(
        quiet_window(&nights, at("2026-11-01T02:00:00Z")),
        inside_until("2026-11-01T12:00:00Z")
    );
    assert_eq!(
        quiet_window(&nights, at("2026-11-01T11:59:00Z")),
        inside_until("2026-11-01T12:00:00Z")
    );
    assert_eq!(
        quiet_window(&nights, at("2026-11-01T12:00:00Z")),
        QuietWindow::Outside
    );
}

#[test]
fn times_skipped_or_repeated_by_dst_in_new_york() {
    let sunday = |start: &str, end: &str| {
        schedule(json!({
            "tz": "America/New_York",
            "days": [{"day": "sun", "ranges": [{"start": start, "end": end}]}],
            "behaviour": "digest",
        }))
    };
    // 02:30 does not exist on 2026-03-08: it reads as 03:30 EDT (07:30Z).
    let gap = sunday("02:30", "04:00");
    assert_eq!(
        quiet_window(&gap, at("2026-03-08T07:15:00Z")),
        QuietWindow::Outside
    );
    assert_eq!(
        quiet_window(&gap, at("2026-03-08T07:30:00Z")),
        inside_until("2026-03-08T08:00:00Z")
    );
    // A range inside the gap moves past the jump with it: 03:00 to 03:30 EDT.
    let moved = sunday("02:00", "02:30");
    assert_eq!(
        quiet_window(&moved, at("2026-03-08T06:59:00Z")),
        QuietWindow::Outside
    );
    assert_eq!(
        quiet_window(&moved, at("2026-03-08T07:00:00Z")),
        inside_until("2026-03-08T07:30:00Z")
    );
    // 01:00 to 01:30 on 2026-11-01 is its first occurrence, in EDT.
    let fold = sunday("01:00", "01:30");
    assert_eq!(
        quiet_window(&fold, at("2026-11-01T05:10:00Z")),
        inside_until("2026-11-01T05:30:00Z")
    );
    assert_eq!(
        quiet_window(&fold, at("2026-11-01T06:10:00Z")),
        QuietWindow::Outside
    );
}

#[test]
fn dst_in_lisbon_follows_the_zone() {
    let nights = nightly("Europe/Lisbon", json!([{"start": "22:00", "end": "07:00"}]));
    // Spring forward on Sunday 2026-03-29 at 01:00 WET: 22:00 WET to 07:00 WEST, 8 hours.
    assert_eq!(
        quiet_window(&nights, at("2026-03-28T22:00:00Z")),
        inside_until("2026-03-29T06:00:00Z")
    );
    assert_eq!(
        quiet_window(&nights, at("2026-03-29T06:00:00Z")),
        QuietWindow::Outside
    );
    // Fall back on Sunday 2026-10-25 at 02:00 WEST: 22:00 WEST to 07:00 WET, 10 hours.
    assert_eq!(
        quiet_window(&nights, at("2026-10-24T20:59:00Z")),
        QuietWindow::Outside
    );
    assert_eq!(
        quiet_window(&nights, at("2026-10-24T21:00:00Z")),
        inside_until("2026-10-25T07:00:00Z")
    );
    // A plain winter night: 22:00 to 07:00 WET.
    assert_eq!(
        quiet_window(&nights, at("2026-01-05T23:00:00Z")),
        inside_until("2026-01-06T07:00:00Z")
    );
}

#[test]
fn schedules_round_trip_with_their_canonical_zone_and_default_bypass() {
    let parsed = schedule(json!({
        "tz": "europe/lisbon",
        "days": [{"day": "fri", "ranges": [{"start": "23:30", "end": "06:05"}]}],
        "behaviour": "silent",
    }));
    assert_eq!(parsed.tz(), "Europe/Lisbon");
    assert_eq!(parsed.bypass_at(), Severity::Critical);
    assert_eq!(parsed.behaviour(), QuietBehaviour::Silent);
    let stored = serde_json::to_value(&parsed).unwrap();
    assert_eq!(
        stored,
        json!({
            "tz": "Europe/Lisbon",
            "days": [{"day": "fri", "ranges": [{"start": "23:30", "end": "06:05"}]}],
            "behaviour": "silent",
            "bypass_at": "critical",
        })
    );
    assert_eq!(
        serde_json::from_value::<QuietSchedule>(stored).unwrap(),
        parsed
    );
    let built = QuietSchedule::new(
        "Europe/Lisbon",
        vec![QuietDay {
            day: Day::Fri,
            ranges: vec![QuietRange {
                start: ClockTime::new(23, 30).unwrap(),
                end: ClockTime::new(6, 5).unwrap(),
            }],
        }],
        QuietBehaviour::Silent,
        Severity::Critical,
    )
    .unwrap();
    assert_eq!(built, parsed);
}

#[test]
fn bad_schedules_are_refused_where_they_are_wrong() {
    let night = || json!([{"start": "22:00", "end": "07:00"}]);
    let new = |tz: &str, days: Vec<QuietDay>| {
        QuietSchedule::new(tz, days, QuietBehaviour::Skip, Severity::Critical)
    };
    let day = |day, ranges: usize| QuietDay {
        day,
        ranges: vec![
            QuietRange {
                start: ClockTime::new(1, 0).unwrap(),
                end: ClockTime::new(2, 0).unwrap(),
            };
            ranges
        ],
    };
    for zone in ["Mars/Olympus", "", "Etc/Unknown", "+01:00"] {
        let refused = new(zone, Vec::new()).unwrap_err();
        assert_eq!(refused, ScheduleError::UnknownZone(zone.to_owned()));
        assert_eq!(refused.pointer(), "/tz");
    }
    let twice = new(
        "UTC",
        vec![day(Day::Mon, 1), day(Day::Tue, 1), day(Day::Mon, 1)],
    );
    assert_eq!(
        twice.as_ref().map_err(ScheduleError::pointer),
        Err("/days/2/day".to_owned())
    );
    assert_eq!(
        new("UTC", vec![day(Day::Wed, 0)]).unwrap_err().pointer(),
        "/days/0/ranges"
    );
    assert!(new("UTC", vec![day(Day::Wed, MAX_RANGES)]).is_ok());
    assert_eq!(
        new("UTC", vec![day(Day::Wed, MAX_RANGES + 1)]),
        Err(ScheduleError::Ranges { at: 0 })
    );
    let bodies = [
        json!({"tz": "UTC", "days": [{"day": "monday", "ranges": night()}], "behaviour": "skip"}),
        json!({"tz": "UTC", "days": [], "behaviour": "mute"}),
        json!({"tz": "UTC", "days": []}),
        json!({"tz": "UTC", "days": [], "behaviour": "skip", "extra": 1}),
        json!({"tz": "UTC", "days": [{"day": "mon", "ranges": night(), "x": 1}], "behaviour": "skip"}),
        json!({"tz": "UTC", "days": [], "behaviour": "skip", "bypass_at": "loud"}),
    ];
    for body in bodies {
        assert!(
            serde_json::from_value::<QuietSchedule>(body.clone()).is_err(),
            "{body}"
        );
    }
    for time in [
        "24:00", "7:00", "07:60", "07:00:00", "0700", "", "+1:00", "-01:00",
    ] {
        assert!(time.parse::<ClockTime>().is_err(), "{time:?}");
        let body = json!({"tz": "UTC", "days": [{"day": "mon", "ranges": [{"start": time, "end": "01:00"}]}], "behaviour": "skip"});
        assert!(
            serde_json::from_value::<QuietSchedule>(body).is_err(),
            "{time:?}"
        );
    }
    assert_eq!("00:00".parse::<ClockTime>().unwrap().to_string(), "00:00");
    assert_eq!("23:59".parse::<ClockTime>().unwrap().to_string(), "23:59");
    assert_eq!(ClockTime::new(24, 0), None);
    assert_eq!(ClockTime::new(0, 60), None);
}

#[test]
fn moments_jiff_cannot_represent_are_outside() {
    let nights = nightly("UTC", json!([{"start": "00:00", "end": "00:00"}]));
    assert_eq!(
        quiet_window(&nights, UtcMillis::from_millis(i64::MAX)),
        QuietWindow::Outside
    );
    assert_eq!(
        quiet_window(&nights, UtcMillis::from_millis(i64::MIN)),
        QuietWindow::Outside
    );
}
