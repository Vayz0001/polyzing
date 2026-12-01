//! Quiet hours (A §7.7): weekly schedules in an IANA zone, and where a moment falls in one.
//!
//! A schedule is `{tz, days: [{day, ranges: [{start, end}]}], behaviour, bypass_at}`. Times are
//! wall-clock `HH:MM` in the schedule's zone. A range belongs to the day it starts on: one whose
//! end is before its start runs past midnight into the next day, and one whose end equals its
//! start lasts 24 hours. Zones come from jiff's bundled IANA database, never the host's, and DST
//! follows the zone: a time that a spring-forward skips is read as the same moment after the jump
//! (02:30 in a gap from 02:00 to 03:00 is 03:30), and a time a fall-back repeats is its first
//! occurrence, so a range spanning a fall-back lasts an hour longer and one spanning a
//! spring-forward an hour shorter.
//!
//! Which schedule applies is resolved elsewhere (A §7.7): a route's `quiet` setting first, then
//! the destination's schedule, then the tenant's default (the engine's policy snapshot), and
//! Machine destinations ignore quiet hours unless a route says otherwise.
//!
//! Frozen by U00b2: the names, `quiet_window`'s signature, and the variants of `QuietWindow` and
//! `QuietBehaviour`, which route policy (U10) consumes.

use std::fmt;
use std::str::FromStr;

use jiff::civil::{Date, Weekday};
use jiff::tz::TimeZone;
use jiff::{Span, Timestamp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::clock::UtcMillis;
use crate::severity::Severity;

/// The most ranges one day of a schedule holds.
pub const MAX_RANGES: usize = 8;

/// How many days past today a quiet period is followed through ranges that touch or overlap, so
/// a schedule quiet around the clock still ends a period, and releases its digest, once a week.
const HORIZON_DAYS: i64 = 7;

/// A weekly quiet-hours schedule: IANA zone, days with time ranges (a range belongs to the
/// day it starts on and may wrap past midnight), behaviour and `bypass_at` (A §7.7).
///
/// Built only through [`QuietSchedule::new`] or deserialization, which check the zone and the
/// days, so [`quiet_window`] never fails. Its JSON form refuses unknown fields, and a missing
/// `bypass_at` is critical.
///
/// `Serialize` and `Deserialize` are part of this type's contract: the schedules store (U12)
/// persists it through serde.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ScheduleBody", into = "ScheduleBody")]
pub struct QuietSchedule {
    zone: Zone,
    days: Vec<QuietDay>,
    behaviour: QuietBehaviour,
    bypass_at: Severity,
}

/// The JSON form of a [`QuietSchedule`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleBody {
    tz: String,
    days: Vec<QuietDay>,
    behaviour: QuietBehaviour,
    #[serde(default = "default_bypass")]
    bypass_at: Severity,
}

/// `bypass_at` when a schedule does not say (A §7.1).
#[must_use]
pub const fn default_bypass() -> Severity {
    Severity::Critical
}

impl TryFrom<ScheduleBody> for QuietSchedule {
    type Error = ScheduleError;

    fn try_from(body: ScheduleBody) -> Result<Self, ScheduleError> {
        Self::new(&body.tz, body.days, body.behaviour, body.bypass_at)
    }
}

impl From<QuietSchedule> for ScheduleBody {
    fn from(schedule: QuietSchedule) -> Self {
        Self {
            tz: schedule.zone.name,
            days: schedule.days,
            behaviour: schedule.behaviour,
            bypass_at: schedule.bypass_at,
        }
    }
}

/// An IANA zone from jiff's bundled database, with its canonical name.
#[derive(Clone, Debug)]
struct Zone {
    name: String,
    tz: TimeZone,
}

impl PartialEq for Zone {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Zone {}

/// Why a schedule was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    /// The zone is not an IANA zone in the bundled database.
    #[error("unknown time zone {0:?}: expected an IANA name such as Europe/Lisbon")]
    UnknownZone(String),
    /// A day is listed twice.
    #[error("{day} is listed twice")]
    DuplicateDay {
        /// The index in `days` of its second entry.
        at: usize,
        /// The day.
        day: Day,
    },
    /// A day has no range, or more than [`MAX_RANGES`].
    #[error("a day needs 1 to {MAX_RANGES} ranges")]
    Ranges {
        /// The day's index in `days`.
        at: usize,
    },
}

impl ScheduleError {
    /// The JSON pointer of the problem in the schedule's JSON form.
    #[must_use]
    pub fn pointer(&self) -> String {
        match self {
            Self::UnknownZone(_) => "/tz".to_owned(),
            Self::DuplicateDay { at, .. } => format!("/days/{at}/day"),
            Self::Ranges { at } => format!("/days/{at}/ranges"),
        }
    }
}

impl QuietSchedule {
    /// A schedule in the IANA zone `tz`, matched case-insensitively and kept by its canonical
    /// name.
    ///
    /// # Errors
    ///
    /// [`ScheduleError`] when the zone is unknown (`Etc/Unknown` included), a day is listed
    /// twice, or a day has no range or more than [`MAX_RANGES`].
    pub fn new(
        tz: &str,
        days: Vec<QuietDay>,
        behaviour: QuietBehaviour,
        bypass_at: Severity,
    ) -> Result<Self, ScheduleError> {
        let unknown = || ScheduleError::UnknownZone(tz.to_owned());
        let zone = TimeZone::get(tz).map_err(|_| unknown())?;
        if zone.is_unknown() {
            return Err(unknown());
        }
        let name = zone.iana_name().unwrap_or(tz).to_owned();
        for (at, entry) in days.iter().enumerate() {
            if days.iter().take(at).any(|earlier| earlier.day == entry.day) {
                return Err(ScheduleError::DuplicateDay { at, day: entry.day });
            }
            if entry.ranges.is_empty() || entry.ranges.len() > MAX_RANGES {
                return Err(ScheduleError::Ranges { at });
            }
        }
        Ok(Self {
            zone: Zone { name, tz: zone },
            days,
            behaviour,
            bypass_at,
        })
    }

    /// The IANA zone's name.
    #[must_use]
    pub fn tz(&self) -> &str {
        &self.zone.name
    }

    /// The days with quiet ranges.
    #[must_use]
    pub fn days(&self) -> &[QuietDay] {
        &self.days
    }

    /// What quiet hours do below `bypass_at`.
    #[must_use]
    pub const fn behaviour(&self) -> QuietBehaviour {
        self.behaviour
    }

    /// Deliveries at or above this severity ignore quiet hours.
    #[must_use]
    pub const fn bypass_at(&self) -> Severity {
        self.bypass_at
    }
}

/// One day's quiet ranges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuietDay {
    /// The day the ranges start on.
    pub day: Day,
    /// The ranges, 1 to [`MAX_RANGES`]; they may touch or overlap.
    pub ranges: Vec<QuietRange>,
}

/// A day of the week, by its three-letter name: `mon` to `sun`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Day {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

impl Day {
    /// Every day, Monday first.
    pub const ALL: [Self; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];

    const fn of(weekday: Weekday) -> Self {
        match weekday {
            Weekday::Monday => Self::Mon,
            Weekday::Tuesday => Self::Tue,
            Weekday::Wednesday => Self::Wed,
            Weekday::Thursday => Self::Thu,
            Weekday::Friday => Self::Fri,
            Weekday::Saturday => Self::Sat,
            Weekday::Sunday => Self::Sun,
        }
    }

    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A quiet range starting on its day at `start`. It ends at `end` the same day when `end` is
/// later, at `end` the next day when it is earlier, and 24 hours later when they are equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuietRange {
    /// When it starts.
    pub start: ClockTime,
    /// When it ends (exclusive).
    pub end: ClockTime,
}

/// A wall-clock time to the minute, `00:00` to `23:59`, written `HH:MM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockTime {
    hour: i8,
    minute: i8,
}

/// Text that is not a [`ClockTime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("expected a time HH:MM from 00:00 to 23:59")]
pub struct BadClockTime;

impl ClockTime {
    /// `hour:minute`, or `None` outside `00:00` to `23:59`.
    #[must_use]
    pub fn new(hour: u8, minute: u8) -> Option<Self> {
        if hour >= 24 || minute >= 60 {
            return None;
        }
        Some(Self {
            hour: i8::try_from(hour).ok()?,
            minute: i8::try_from(minute).ok()?,
        })
    }
}

impl FromStr for ClockTime {
    type Err = BadClockTime;

    /// Exactly two digits, a colon and two digits.
    fn from_str(text: &str) -> Result<Self, BadClockTime> {
        let (hour, minute) = text.split_once(':').ok_or(BadClockTime)?;
        let number = |part: &str| -> Result<u8, BadClockTime> {
            if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(BadClockTime);
            }
            part.parse().map_err(|_| BadClockTime)
        };
        Self::new(number(hour)?, number(minute)?).ok_or(BadClockTime)
    }
}

impl fmt::Display for ClockTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl Serialize for ClockTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ClockTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// What quiet hours do to a delivery below `bypass_at` (A §7.7). Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietBehaviour {
    /// Not sent: `RouteOutcome::QuietSkipped`.
    Skip,
    /// Held in one digest released when quiet hours end.
    Digest,
    /// Sent now without a push notification.
    Silent,
}

/// Whether quiet hours apply at one moment, and how. Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietWindow {
    /// Outside every quiet range.
    Outside,
    /// Inside a quiet period.
    Inside {
        /// When the period ends (exclusive), which is when a quiet digest closes. Ranges that
        /// touch or overlap form one period.
        ends_at: UtcMillis,
        /// What happens to deliveries below `bypass_at`.
        behaviour: QuietBehaviour,
        /// Deliveries at or above this severity ignore quiet hours (default critical).
        bypass_at: Severity,
    },
}

/// Where `now` falls in `schedule`, in the schedule's IANA zone with DST applied.
///
/// Infallible: the zone and ranges were validated when the schedule was parsed. Ranges that
/// touch or overlap, on one day or across days, form one period, followed until a week after
/// today. A moment outside the range jiff represents is `Outside`.
#[must_use]
pub fn quiet_window(schedule: &QuietSchedule, now: UtcMillis) -> QuietWindow {
    let Ok(at) = Timestamp::from_millisecond(now.as_millis()) else {
        return QuietWindow::Outside;
    };
    let today = schedule.zone.tz.to_datetime(at).date();
    let mut periods: Vec<(Timestamp, Timestamp)> = (-1..=HORIZON_DAYS)
        .filter_map(|offset| today.checked_add(Span::new().days(offset)).ok())
        .flat_map(|date| periods_on(schedule, date))
        .collect();
    periods.sort_unstable();
    let mut merged: Option<(Timestamp, Timestamp)> = None;
    for (start, end) in periods {
        merged = match merged {
            Some((from, to)) if start <= to => Some((from, to.max(end))),
            Some((from, to)) if from <= at && at < to => break,
            _ => Some((start, end)),
        };
    }
    match merged {
        Some((from, to)) if from <= at && at < to => QuietWindow::Inside {
            ends_at: UtcMillis::from_millis(to.as_millisecond()),
            behaviour: schedule.behaviour,
            bypass_at: schedule.bypass_at,
        },
        _ => QuietWindow::Outside,
    }
}

/// The instants of the ranges `schedule` starts on `date`, each `(start, end)` with `end`
/// after `start`; a range DST leaves empty is dropped.
fn periods_on(schedule: &QuietSchedule, date: Date) -> Vec<(Timestamp, Timestamp)> {
    let day = Day::of(date.weekday());
    let Ok(next) = date.tomorrow() else {
        return Vec::new();
    };
    let instant = |date: Date, time: ClockTime| {
        schedule
            .zone
            .tz
            .to_timestamp(date.at(time.hour, time.minute, 0, 0))
            .ok()
    };
    schedule
        .days
        .iter()
        .filter(|entry| entry.day == day)
        .flat_map(|entry| entry.ranges.iter())
        .filter_map(|range| {
            let ends_on = if range.end > range.start { date } else { next };
            let start = instant(date, range.start)?;
            let end = instant(ends_on, range.end)?;
            (end > start).then_some((start, end))
        })
        .collect()
}
