//! One-second bucket windows with monotonic min and max deques (A §5).
//!
//! A [`Window`] follows one value of a book, such as a best price or the depth in a band, over
//! the last [`DetectorWindow`] of time. Time is counted in one-second [`Bucket`]s of the
//! frames' server timestamps, guarded against clock skew by [`observation_time`] (A §3.6).
//!
//! The value is a step function: each observation holds until the next one, so a value counts in
//! every bucket from the one it was seen in to the one that replaced it, both included. The window
//! covers its last `seconds` buckets, the newest included. Two monotonic deques keep the minimum
//! and the maximum, each with at most one entry per bucket, and expire entries by bucket number
//! [astra §3].

use std::collections::VecDeque;
use std::time::Duration;

use crate::clock::UtcMillis;

/// How far a frame's server timestamp may be from local time before local time is used instead
/// (A §3.6).
pub const MAX_SKEW: Duration = Duration::from_secs(5);

/// The time an observation counts at: the frame's server `timestamp`, or `local` time when the
/// two are more than [`MAX_SKEW`] apart (A §3.6).
#[must_use]
pub fn observation_time(server: UtcMillis, local: UtcMillis) -> UtcMillis {
    let skew = if server >= local {
        server.saturating_duration_since(local)
    } else {
        local.saturating_duration_since(server)
    };
    if skew > MAX_SKEW { local } else { server }
}

/// A one-second bucket of time: whole seconds since the Unix epoch, rounded down.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bucket(i64);

impl Bucket {
    /// The bucket `at` falls in.
    #[must_use]
    pub const fn of(at: UtcMillis) -> Self {
        Self(at.as_millis().div_euclid(1_000))
    }

    /// Seconds since the Unix epoch.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

/// One of the fixed detector windows, which let rules share observations (A §5, §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DetectorWindow {
    /// 10 seconds.
    TenSeconds,
    /// 30 seconds.
    ThirtySeconds,
    /// 1 minute.
    OneMinute,
    /// 5 minutes.
    FiveMinutes,
    /// 15 minutes.
    FifteenMinutes,
    /// 1 hour.
    OneHour,
}

impl DetectorWindow {
    /// Every window, shortest first.
    pub const ALL: [Self; 6] = [
        Self::TenSeconds,
        Self::ThirtySeconds,
        Self::OneMinute,
        Self::FiveMinutes,
        Self::FifteenMinutes,
        Self::OneHour,
    ];

    /// The window that lasts `duration`, or `None` outside the fixed set.
    #[must_use]
    pub fn from_duration(duration: Duration) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|window| window.as_duration() == duration)
    }

    /// Its length in seconds, which is also its number of buckets.
    #[must_use]
    pub const fn seconds(self) -> u32 {
        match self {
            Self::TenSeconds => 10,
            Self::ThirtySeconds => 30,
            Self::OneMinute => 60,
            Self::FiveMinutes => 300,
            Self::FifteenMinutes => 900,
            Self::OneHour => 3_600,
        }
    }

    /// Its length.
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_secs(self.seconds() as u64)
    }

    /// The name rules and facts use, such as `1m`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TenSeconds => "10s",
            Self::ThirtySeconds => "30s",
            Self::OneMinute => "1m",
            Self::FiveMinutes => "5m",
            Self::FifteenMinutes => "15m",
            Self::OneHour => "1h",
        }
    }
}

/// The minimum and maximum of one value over a [`DetectorWindow`] of one-second buckets.
#[derive(Clone, Debug)]
pub struct Window<V> {
    /// The buckets covered, the newest included.
    span: i64,
    /// Increasing values from front to back: the front is the minimum.
    low: VecDeque<(Bucket, V)>,
    /// Decreasing values from front to back: the front is the maximum.
    high: VecDeque<(Bucket, V)>,
    /// The newest bucket seen; an older one counts as this one.
    now: Option<Bucket>,
    /// The value that holds now, or `None` after an interruption.
    current: Option<V>,
}

impl<V: Copy + Ord> Window<V> {
    /// An empty window as long as `window`.
    #[must_use]
    pub fn new(window: DetectorWindow) -> Self {
        Self {
            span: i64::from(window.seconds()),
            low: VecDeque::new(),
            high: VecDeque::new(),
            now: None,
            current: None,
        }
    }

    /// Records `value` at `at`. A bucket older than the newest one seen counts as the newest:
    /// the value is the book's latest state, whatever its frame's timestamp.
    pub fn observe(&mut self, at: Bucket, value: V) {
        let at = self.advance(at);
        self.insert(at, value);
        self.current = Some(value);
    }

    /// Moves the window to `at` without a new value: the current one holds. Returns the bucket
    /// the window is at, which is never older than before.
    pub fn advance(&mut self, at: Bucket) -> Bucket {
        let at = self.now.map_or(at, |now| now.max(at));
        if let Some(value) = self.current
            && self.now.is_some_and(|now| now < at)
        {
            self.insert(at, value);
        }
        self.now = Some(at);
        let oldest_kept = at.0.saturating_sub(self.span);
        while self
            .low
            .front()
            .is_some_and(|(bucket, _)| bucket.0 <= oldest_kept)
        {
            self.low.pop_front();
        }
        while self
            .high
            .front()
            .is_some_and(|(bucket, _)| bucket.0 <= oldest_kept)
        {
            self.high.pop_front();
        }
        at
    }

    /// Ends the current value at `at`, as when the book's side empties: the values seen stay
    /// until they expire, but none holds after this bucket.
    pub fn interrupt(&mut self, at: Bucket) {
        self.advance(at);
        self.current = None;
    }

    /// Forgets everything, as when the window's epoch changes.
    pub fn clear(&mut self) {
        self.low.clear();
        self.high.clear();
        self.now = None;
        self.current = None;
    }

    /// The value that holds now, or `None` before the first observation or after an
    /// interruption.
    #[must_use]
    pub const fn current(&self) -> Option<V> {
        self.current
    }

    /// The smallest value in the window at its newest bucket.
    #[must_use]
    pub fn low(&self) -> Option<V> {
        self.low.front().map(|(_, value)| *value)
    }

    /// The largest value in the window at its newest bucket.
    #[must_use]
    pub fn high(&self) -> Option<V> {
        self.high.front().map(|(_, value)| *value)
    }

    /// Adds `value` in bucket `at`, the newest, to both deques. An entry that a newer entry
    /// equals or beats can never be an extreme again, and within one bucket only the extreme
    /// counts, so each deque keeps at most one entry per bucket.
    fn insert(&mut self, at: Bucket, value: V) {
        while self.low.back().is_some_and(|(_, kept)| *kept >= value) {
            self.low.pop_back();
        }
        if self.low.back().is_none_or(|(bucket, _)| *bucket != at) {
            self.low.push_back((at, value));
        }
        while self.high.back().is_some_and(|(_, kept)| *kept <= value) {
            self.high.pop_back();
        }
        if self.high.back().is_none_or(|(bucket, _)| *bucket != at) {
            self.high.push_back((at, value));
        }
    }
}
