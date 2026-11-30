//! U00b2: `UtcMillis` arithmetic, `SystemClock`, and the tick grid of `Interval`.
//!
//! `ManualClock` and its wake-up rules are the testkit's (U0T). Interval's arithmetic is tested
//! here with `ScriptedClock`, a stand-in whose sleeps complete as soon as they are polled, so
//! each case can put the clock exactly where it needs it.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, Sleep, SystemClock, UtcMillis};

fn ms(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(millis)
}

fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn utc_millis_round_trips_and_orders() {
    for millis in [i64::MIN, -1, 0, 1, 1_764_460_800_000, i64::MAX] {
        assert_eq!(ms(millis).as_millis(), millis);
    }
    assert_eq!(UtcMillis::UNIX_EPOCH, ms(0));
    assert!(ms(-1) < ms(0) && ms(0) < ms(1));
}

#[test]
fn utc_millis_arithmetic_saturates_instead_of_wrapping() {
    let max = ms(i64::MAX);
    let min = ms(i64::MIN);
    assert_eq!(max.saturating_add(Duration::from_millis(1)), max);
    assert_eq!(min.saturating_sub(Duration::from_millis(1)), min);
    assert_eq!(UtcMillis::UNIX_EPOCH.saturating_add(Duration::MAX), max);
    assert_eq!(UtcMillis::UNIX_EPOCH.saturating_sub(Duration::MAX), min);
    assert_eq!(min.saturating_add(Duration::MAX), max);
    assert_eq!(max.saturating_sub(Duration::MAX), min);
    let span = Duration::from_millis(u64::try_from(i64::MAX).unwrap());
    assert_eq!(min.saturating_add(span), ms(-1));
    assert_eq!(ms(-1).saturating_sub(span), min);
    assert_eq!(
        max.saturating_duration_since(min),
        Duration::from_millis(u64::MAX)
    );
    assert_eq!(min.saturating_duration_since(max), Duration::ZERO);
}

#[test]
fn utc_millis_drops_sub_millisecond_parts() {
    let t = ms(1_000);
    assert_eq!(t.saturating_add(Duration::from_micros(2_999)), ms(1_002));
    assert_eq!(t.saturating_sub(Duration::from_nanos(999_999)), t);
    assert_eq!(t.saturating_add(Duration::ZERO), t);
}

#[test]
fn elapsed_time_is_never_negative() {
    let earlier = ms(400);
    let later = ms(1_000);
    assert_eq!(
        later.saturating_duration_since(earlier),
        Duration::from_millis(600)
    );
    assert_eq!(earlier.saturating_duration_since(later), Duration::ZERO);
    assert_eq!(later.saturating_duration_since(later), Duration::ZERO);
}

#[test]
fn system_clock_reads_wall_time_in_milliseconds() {
    // 2020-01-01 and 2200-01-01: catches a seconds or microseconds mix-up, not host accuracy.
    let now = SystemClock.now().as_millis();
    assert!(
        (1_577_836_800_000..7_258_118_400_000).contains(&now),
        "{now}"
    );
}

#[test]
fn a_past_deadline_is_ready_on_the_first_poll_without_a_runtime() {
    let clock = SystemClock;
    for deadline in [
        clock.now(),
        clock.now().saturating_sub(Duration::from_secs(60)),
        ms(i64::MIN),
    ] {
        let mut sleep = clock.sleep_until(deadline);
        assert_eq!(poll_once(sleep.as_mut()), Poll::Ready(()));
    }
    let mut zero = clock.sleep(Duration::ZERO);
    assert_eq!(poll_once(zero.as_mut()), Poll::Ready(()));
}

#[tokio::test]
async fn system_clock_sleep_until_waits_for_the_deadline() {
    let clock = SystemClock;
    let deadline = clock.now().saturating_add(Duration::from_millis(30));
    clock.sleep_until(deadline).await;
    assert!(clock.now() >= deadline);
}

#[tokio::test]
async fn system_clock_sleep_waits_at_least_the_duration() {
    let clock = SystemClock;
    let start = clock.now();
    clock.sleep(Duration::from_millis(20)).await;
    assert!(clock.now().saturating_duration_since(start) >= Duration::from_millis(20));
}

#[tokio::test]
async fn system_clock_interval_ticks_on_its_grid() {
    let clock = SystemClock;
    let start = clock.now();
    let mut interval = clock.interval(Duration::from_millis(10));
    let first = interval.tick().await;
    let second = interval.tick().await;
    assert!(first >= start.saturating_add(Duration::from_millis(10)));
    assert!(second > first);
    assert_eq!((second.as_millis() - first.as_millis()) % 10, 0);
    assert!(clock.now() >= second);
}

#[test]
fn clocks_are_shared_as_trait_objects_and_their_waits_move_into_tasks() {
    fn assert_send_static<T: Send + 'static>(_: &T) {}
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let sleep: Sleep = clock.sleep_until(clock.now());
    assert_send_static(&sleep);
    let interval: Interval = clock.interval(Duration::from_secs(1));
    assert_send_static(&interval);
}

/// A clock for testing [`Interval`]'s arithmetic: time moves only when a test sets it or a
/// sleep moves it. While open, a sleep is ready at once and, unless frozen, first moves time
/// to its deadline, standing in for the time that would have passed. While closed, a sleep
/// never completes.
#[derive(Clone, Debug)]
struct ScriptedClock(Arc<ScriptedState>);

#[derive(Debug)]
struct ScriptedState {
    now: AtomicI64,
    open: AtomicBool,
    frozen: AtomicBool,
}

impl ScriptedClock {
    fn at(millis: i64) -> Self {
        Self(Arc::new(ScriptedState {
            now: AtomicI64::new(millis),
            open: AtomicBool::new(true),
            frozen: AtomicBool::new(false),
        }))
    }

    fn set(&self, millis: i64) {
        self.0.now.store(millis, Ordering::SeqCst);
    }

    fn set_open(&self, open: bool) {
        self.0.open.store(open, Ordering::SeqCst);
    }

    fn freeze(&self) {
        self.0.frozen.store(true, Ordering::SeqCst);
    }
}

impl Clock for ScriptedClock {
    fn now(&self) -> UtcMillis {
        ms(self.0.now.load(Ordering::SeqCst))
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        let state = Arc::clone(&self.0);
        Box::pin(std::future::poll_fn(move |_| {
            if !state.open.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            if !state.frozen.load(Ordering::SeqCst) {
                state.now.fetch_max(deadline.as_millis(), Ordering::SeqCst);
            }
            Poll::Ready(())
        }))
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(self.clone()), period)
    }
}

#[tokio::test]
async fn the_first_tick_is_one_period_after_creation_and_ticks_stay_on_the_grid() {
    let clock = ScriptedClock::at(1_000);
    let mut interval = clock.interval(Duration::from_millis(250));
    assert_eq!(interval.period(), Duration::from_millis(250));
    assert_eq!(interval.tick().await, ms(1_250));
    assert_eq!(interval.tick().await, ms(1_500));
    assert_eq!(interval.tick().await, ms(1_750));
    assert_eq!(clock.now(), ms(1_750));
}

#[tokio::test]
async fn a_late_tick_completes_at_once_and_skips_the_ticks_it_overran() {
    let clock = ScriptedClock::at(0);
    let mut interval = clock.interval(Duration::from_millis(100));
    clock.set(1_350);
    assert_eq!(interval.tick().await, ms(1_300));
    assert_eq!(interval.tick().await, ms(1_400));
}

#[tokio::test]
async fn a_tick_exactly_on_a_grid_point_skips_nothing() {
    let clock = ScriptedClock::at(0);
    let mut interval = clock.interval(Duration::from_millis(100));
    clock.set(100);
    assert_eq!(interval.tick().await, ms(100));
    clock.set(300);
    assert_eq!(interval.tick().await, ms(300));
    assert_eq!(interval.tick().await, ms(400));
}

#[tokio::test]
async fn a_clock_stepping_back_still_ticks_once_and_keeps_the_grid() {
    let clock = ScriptedClock::at(10_000);
    let mut interval = clock.interval(Duration::from_secs(1));
    assert_eq!(interval.tick().await, ms(11_000));
    clock.freeze();
    clock.set(5_000);
    assert_eq!(interval.tick().await, ms(12_000));
    assert_eq!(interval.tick().await, ms(13_000));
}

#[tokio::test]
async fn periods_are_whole_milliseconds_and_at_least_one() {
    for (period, expected) in [
        (Duration::ZERO, 1_i64),
        (Duration::from_micros(999), 1),
        (Duration::from_micros(1_500), 1),
        (Duration::from_millis(7), 7),
    ] {
        let clock = ScriptedClock::at(0);
        let mut interval = clock.interval(period);
        assert_eq!(
            interval.period(),
            Duration::from_millis(expected.unsigned_abs())
        );
        assert_eq!(interval.tick().await, ms(expected));
        assert_eq!(interval.tick().await, ms(2 * expected));
    }
}

#[tokio::test]
async fn a_grid_from_the_start_of_time_lands_exactly_on_its_points() {
    // start = i64::MIN + 5; the latest grid point at or before 1_000 is start + k * 100 = 997.
    // The distance from start to now does not fit an i64, so this needs exact arithmetic.
    let clock = ScriptedClock::at(i64::MIN + 5);
    let mut interval = clock.interval(Duration::from_millis(100));
    clock.set(1_000);
    assert_eq!(interval.tick().await, ms(997));
    assert_eq!(interval.tick().await, ms(1_097));
}

#[tokio::test]
async fn the_grid_saturates_at_the_end_of_time() {
    let clock = ScriptedClock::at(i64::MAX - 10);
    let mut interval = clock.interval(Duration::from_millis(100));
    assert_eq!(interval.tick().await, ms(i64::MAX));
    assert_eq!(interval.tick().await, ms(i64::MAX));
}

#[test]
fn dropping_a_pending_tick_loses_no_tick() {
    let clock = ScriptedClock::at(0);
    let mut interval = clock.interval(Duration::from_millis(100));
    clock.set_open(false);
    {
        let tick = pin!(interval.tick());
        assert_eq!(poll_once(tick), Poll::Pending);
    }
    clock.set_open(true);
    let tick = pin!(interval.tick());
    assert_eq!(poll_once(tick), Poll::Ready(ms(100)));
}
