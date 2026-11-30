//! The clock: every production wait and clock read goes through [`Clock`].
//!
//! clippy's `disallowed-methods` refuses `SystemTime::now`, `Instant::now`,
//! `std::thread::sleep`, tokio's `sleep`, `sleep_until` and `interval`, and jiff's `now`
//! everywhere else; [`SystemClock`] is the one place in core allowed to call them. Tests use the
//! testkit's `ManualClock` (U0T), whose time moves only when the test advances it and which then
//! wakes every sleeper due by the new time. So minute-scale behaviour runs in-process, and a
//! writer round trip on an OS thread can never make virtual time jump.
//!
//! Every time is a wall-clock [`UtcMillis`], so a deadline in memory and one stored in the
//! database (lease expiry, retry time, digest window) mean the same thing.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A point in time: whole milliseconds since the Unix epoch, in UTC.
///
/// Arithmetic saturates at the ends of the `i64` range instead of wrapping, and drops the
/// sub-millisecond part of a [`Duration`]. RFC 3339 forms live in `crate::time` (U01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcMillis(i64);

impl UtcMillis {
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Self = Self(0);

    /// The time `millis` milliseconds after the Unix epoch, or before it when negative.
    #[must_use]
    pub const fn from_millis(millis: i64) -> Self {
        Self(millis)
    }

    /// Milliseconds since the Unix epoch.
    #[must_use]
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// `self` plus `duration`, saturating at the latest representable time.
    #[must_use]
    pub fn saturating_add(self, duration: Duration) -> Self {
        Self(shift(self.0, millis_of(duration)))
    }

    /// `self` minus `duration`, saturating at the earliest representable time.
    #[must_use]
    pub fn saturating_sub(self, duration: Duration) -> Self {
        Self(shift(self.0, -millis_of(duration)))
    }

    /// The time from `earlier` to `self`, or zero when `earlier` is not before `self`.
    ///
    /// Elapsed time measured this way never goes negative when a wall clock steps back.
    #[must_use]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        // Any difference of two i64 values fits a u64 once it is known not to be negative.
        u64::try_from(i128::from(self.0) - i128::from(earlier.0))
            .map_or(Duration::ZERO, Duration::from_millis)
    }
}

/// `duration` in whole milliseconds. Exact: a `Duration` holds at most about 1.8e22 ms.
fn millis_of(duration: Duration) -> i128 {
    i128::try_from(duration.as_millis()).unwrap_or(i128::MAX)
}

/// `millis` moved by `delta` milliseconds, saturating at the ends of the `i64` range.
fn shift(millis: i64, delta: i128) -> i64 {
    saturate(i128::from(millis).saturating_add(delta))
}

/// `value` clamped to the `i64` range.
fn saturate(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(if value < 0 { i64::MIN } else { i64::MAX })
}

/// `duration` in whole milliseconds, saturating at `i64::MAX`.
fn whole_millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

/// A wait handed out by a [`Clock`]. It completes once the clock reaches the deadline, owns
/// everything it needs (so it can move into a task or sit in a `select!` loop), and dropping
/// it cancels the wait.
pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// The source of time for every production wait and clock read.
///
/// Object safe: components share one as `Arc<dyn Clock>` (the app's `Deps` hold it), and a
/// test swaps in `ManualClock`.
pub trait Clock: Send + Sync + fmt::Debug {
    /// The current wall-clock time.
    ///
    /// Not monotonic: [`SystemClock`] follows the host clock, which can step backwards, so
    /// elapsed time is measured with [`UtcMillis::saturating_duration_since`].
    fn now(&self) -> UtcMillis;

    /// Completes once [`Clock::now`] has reached `deadline`.
    ///
    /// A deadline at or before `now()` completes on the first poll. Dropping the future
    /// cancels the wait.
    fn sleep_until(&self, deadline: UtcMillis) -> Sleep;

    /// Completes once `duration` has passed from `now()` at the time of this call.
    fn sleep(&self, duration: Duration) -> Sleep {
        self.sleep_until(self.now().saturating_add(duration))
    }

    /// Ticks every `period` on this clock, by the rules of [`Interval`].
    ///
    /// Implementations return [`Interval::new`] over a shared handle to themselves, so every
    /// clock ticks alike.
    fn interval(&self, period: Duration) -> Interval;
}

/// The host's clock, with tokio timers for waits.
///
/// Its waits need a tokio runtime with the time driver enabled, except one whose deadline has
/// already passed, which completes on the first poll without touching tokio.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

/// The longest single timer [`SystemClock`] arms before it reads the wall clock again. A wait
/// ends only once the wall clock has reached its deadline, so after the host clock steps
/// backwards it waits for the wall clock to catch up, and after a step forwards it wakes at
/// most this much late.
const RECHECK_EVERY: Duration = Duration::from_secs(10);

#[expect(
    clippy::disallowed_methods,
    reason = "SystemClock is the one place in core that reads the host clock and arms tokio timers"
)]
impl Clock for SystemClock {
    fn now(&self) -> UtcMillis {
        let millis = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_millis()).unwrap_or(i64::MAX),
            Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |m| -m),
        };
        UtcMillis(millis)
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        Box::pin(async move {
            loop {
                let remaining = deadline.saturating_duration_since(SystemClock.now());
                if remaining.is_zero() {
                    return;
                }
                tokio::time::sleep(remaining.min(RECHECK_EVERY)).await;
            }
        })
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(*self), period)
    }
}

/// Ticks of a [`Clock`] at a fixed period.
///
/// Ticks fall on the grid `start + k * period` for k = 1, 2, ..., where `start` is the
/// clock's time when the interval was made, so the first tick comes one period after creation.
/// A tick returns its grid point. When `tick` is called late, it completes at once with the
/// latest grid point already passed, and the ticks it overran are skipped rather than replayed
/// in a burst; the next tick is the following grid point. If the clock reads earlier than the
/// tick it just waited for (a host clock stepping back), the tick still completes, once.
///
/// The grid arithmetic is exact across the whole `i64` range, so an interval started near the
/// earliest representable time still lands on its own grid points. At the other end the grid
/// saturates: a point past the latest representable time becomes that time, and every later
/// tick returns it again.
///
/// [`Interval::tick`] is cancel safe: dropping its future before it completes loses no tick.
#[derive(Debug)]
pub struct Interval {
    clock: Arc<dyn Clock>,
    /// Whole milliseconds, at least one.
    period: i64,
    next: UtcMillis,
}

impl Interval {
    /// An interval on `clock` whose first tick is due one `period` from now.
    ///
    /// The period is truncated to whole milliseconds, the clock's resolution, and is at least
    /// one millisecond.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, period: Duration) -> Self {
        let period = whole_millis(period).max(1);
        let next = UtcMillis(clock.now().0.saturating_add(period));
        Self {
            clock,
            period,
            next,
        }
    }

    /// The period in effect, after truncation.
    #[must_use]
    pub fn period(&self) -> Duration {
        Duration::from_millis(self.period.unsigned_abs())
    }

    /// Waits for the next tick and returns its grid point.
    pub async fn tick(&mut self) -> UtcMillis {
        self.clock.sleep_until(self.next).await;
        // In i128: the clock and the grid can be up to 2^64 ms apart.
        let due = i128::from(self.next.0);
        let period = i128::from(self.period);
        let late_by = (i128::from(self.clock.now().0) - due).max(0);
        let fired = saturate(due + late_by / period * period);
        self.next = UtcMillis(saturate(i128::from(fired) + period));
        UtcMillis(fired)
    }
}
