//! U0T: an advance wakes exactly the sleepers due by then, in order; nothing wakes without an
//! advance.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use polyzing_core::clock::{Clock, Sleep, UtcMillis};
use polyzing_testkit::clock::ManualClock;

const START: UtcMillis = UtcMillis::from_millis(1_000_000);

/// A waker that records its id each time it is woken.
struct Recorder {
    id: u32,
    log: Arc<Mutex<Vec<u32>>>,
}

impl Wake for Recorder {
    fn wake(self: Arc<Self>) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.id);
    }
}

fn recorder(id: u32, log: &Arc<Mutex<Vec<u32>>>) -> Waker {
    Waker::from(Arc::new(Recorder {
        id,
        log: Arc::clone(log),
    }))
}

fn poll_with(sleep: &mut Sleep, waker: &Waker) -> Poll<()> {
    sleep.as_mut().poll(&mut Context::from_waker(waker))
}

fn at(offset_ms: i64) -> UtcMillis {
    UtcMillis::from_millis(START.as_millis() + offset_ms)
}

fn woken(log: &Arc<Mutex<Vec<u32>>>) -> Vec<u32> {
    std::mem::take(&mut *log.lock().unwrap_or_else(PoisonError::into_inner))
}

#[test]
fn advance_wakes_exactly_the_due_sleepers_in_deadline_order() {
    let clock = ManualClock::new(START);
    let log = Arc::new(Mutex::new(Vec::new()));
    // Registered out of deadline order, with a tie between 2 and 3.
    let deadlines = [30, 10, 20, 20, 40];
    let mut sleeps: Vec<(Sleep, Waker)> = deadlines
        .iter()
        .zip(0..)
        .map(|(&offset, id)| (clock.sleep_until(at(offset)), recorder(id, &log)))
        .collect();
    for (sleep, waker) in &mut sleeps {
        assert_eq!(poll_with(sleep, waker), Poll::Pending);
    }
    assert_eq!(clock.pending_sleepers(), 5);
    assert!(woken(&log).is_empty());

    clock.advance(Duration::from_millis(20));
    assert_eq!(clock.now(), at(20));
    assert_eq!(
        woken(&log),
        [1, 2, 3],
        "due at 10, then the two at 20 by registration"
    );
    assert_eq!(clock.pending_sleepers(), 2);
    for id in [1, 2, 3] {
        let (sleep, waker) = &mut sleeps[id];
        assert_eq!(poll_with(sleep, waker), Poll::Ready(()));
    }

    clock.advance(Duration::from_millis(9));
    assert!(woken(&log).is_empty(), "nothing is due at 29");
    clock.advance(Duration::from_millis(1));
    assert_eq!(woken(&log), [0], "a deadline equal to the new time is due");
    clock.advance(Duration::from_millis(10));
    assert_eq!(woken(&log), [4]);
    assert_eq!(clock.pending_sleepers(), 0);
}

#[test]
fn a_reached_deadline_completes_on_first_poll_without_registering() {
    let clock = ManualClock::new(START);
    let log = Arc::new(Mutex::new(Vec::new()));
    let waker = recorder(0, &log);
    for mut sleep in [
        clock.sleep_until(START),
        clock.sleep_until(at(-1)),
        clock.sleep_until(UtcMillis::from_millis(i64::MIN)),
        clock.sleep(Duration::ZERO),
    ] {
        assert_eq!(poll_with(&mut sleep, &waker), Poll::Ready(()));
    }
    assert_eq!(clock.pending_sleepers(), 0);
    assert!(woken(&log).is_empty());
}

#[test]
fn advance_by_zero_wakes_nothing_pending() {
    let clock = ManualClock::new(START);
    let log = Arc::new(Mutex::new(Vec::new()));
    let waker = recorder(0, &log);
    let mut sleep = clock.sleep(Duration::from_millis(1));
    assert_eq!(poll_with(&mut sleep, &waker), Poll::Pending);
    clock.advance(Duration::ZERO);
    assert_eq!(clock.now(), START);
    assert!(woken(&log).is_empty());
    assert_eq!(poll_with(&mut sleep, &waker), Poll::Pending);
}

#[test]
fn sub_millisecond_advances_do_not_move_time() {
    let clock = ManualClock::new(START);
    clock.advance(Duration::from_micros(999));
    assert_eq!(clock.now(), START);
}

#[test]
fn dropping_a_sleep_cancels_it() {
    let clock = ManualClock::new(START);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut sleep = clock.sleep(Duration::from_secs(1));
    assert_eq!(poll_with(&mut sleep, &recorder(0, &log)), Poll::Pending);
    assert_eq!(clock.pending_sleepers(), 1);
    drop(sleep);
    assert_eq!(clock.pending_sleepers(), 0);
    clock.advance(Duration::from_secs(1));
    assert!(woken(&log).is_empty());
}

#[test]
fn an_unpolled_sleep_is_not_a_sleeper() {
    let clock = ManualClock::new(START);
    let sleep = clock.sleep(Duration::from_secs(1));
    assert_eq!(clock.pending_sleepers(), 0);
    drop(sleep);
}

#[test]
fn only_the_latest_waker_is_woken() {
    let clock = ManualClock::new(START);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut sleep = clock.sleep(Duration::from_secs(1));
    assert_eq!(poll_with(&mut sleep, &recorder(1, &log)), Poll::Pending);
    assert_eq!(poll_with(&mut sleep, &recorder(2, &log)), Poll::Pending);
    assert_eq!(
        clock.pending_sleepers(),
        1,
        "a re-poll does not register twice"
    );
    clock.advance(Duration::from_secs(1));
    assert_eq!(woken(&log), [2]);
}

#[test]
fn advance_saturates_at_the_latest_time() {
    let clock = ManualClock::new(UtcMillis::from_millis(i64::MAX - 5));
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut sleep = clock.sleep_until(UtcMillis::from_millis(i64::MAX));
    assert_eq!(poll_with(&mut sleep, &recorder(0, &log)), Poll::Pending);
    clock.advance(Duration::MAX);
    assert_eq!(clock.now(), UtcMillis::from_millis(i64::MAX));
    assert_eq!(woken(&log), [0]);
    clock.advance(Duration::from_secs(1));
    assert_eq!(clock.now(), UtcMillis::from_millis(i64::MAX));
}

#[test]
fn times_before_the_epoch_work() {
    let start = UtcMillis::from_millis(-10_000);
    let clock = ManualClock::new(start);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut sleep = clock.sleep(Duration::from_secs(5));
    assert_eq!(poll_with(&mut sleep, &recorder(0, &log)), Poll::Pending);
    clock.advance(Duration::from_millis(4_999));
    assert!(woken(&log).is_empty());
    clock.advance(Duration::from_millis(1));
    assert_eq!(clock.now(), UtcMillis::from_millis(-5_000));
    assert_eq!(woken(&log), [0]);
}

#[test]
fn clones_share_time_and_sleepers() {
    let clock = ManualClock::new(START);
    let other = clock.clone();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut sleep = clock.sleep(Duration::from_secs(1));
    assert_eq!(poll_with(&mut sleep, &recorder(0, &log)), Poll::Pending);
    assert_eq!(other.pending_sleepers(), 1);
    other.advance(Duration::from_secs(1));
    assert_eq!(clock.now(), at(1_000));
    assert_eq!(woken(&log), [0]);
}

#[tokio::test]
async fn nothing_wakes_without_an_advance() {
    let clock = ManualClock::new(START);
    let sleeper = clock.clone();
    let task = tokio::spawn(async move { sleeper.sleep(Duration::from_millis(1)).await });
    clock.wait_for_sleepers(1).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished());
    assert_eq!(clock.now(), START);
    clock.advance(Duration::from_millis(1));
    task.await.unwrap();
}

#[tokio::test]
async fn woken_tasks_run_in_deadline_order() {
    let clock = ManualClock::new(START);
    let order = Arc::new(Mutex::new(Vec::new()));
    let tasks: Vec<_> = [30, 10, 20, 40]
        .into_iter()
        .map(|offset| {
            let clock = clock.clone();
            let order = Arc::clone(&order);
            tokio::spawn(async move {
                clock.sleep_until(at(offset)).await;
                order.lock().unwrap().push(offset);
            })
        })
        .collect();
    clock.wait_for_sleepers(4).await;
    clock.advance(Duration::from_millis(30));
    let [a, b, c, late] = <[_; 4]>::try_from(tasks).unwrap();
    for task in [a, b, c] {
        task.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), [10, 20, 30]);
    assert!(!late.is_finished());
    assert_eq!(clock.pending_sleepers(), 1);
    late.abort();
}

#[tokio::test]
async fn wait_for_zero_sleepers_returns_at_once() {
    ManualClock::new(START).wait_for_sleepers(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_advance_from_an_os_thread_wakes_a_task() {
    let clock = ManualClock::new(START);
    let sleeper = clock.clone();
    let task = tokio::spawn(async move { sleeper.sleep(Duration::from_secs(60)).await });
    clock.wait_for_sleepers(1).await;
    let advancer = clock.clone();
    std::thread::spawn(move || advancer.advance(Duration::from_secs(60)))
        .join()
        .unwrap();
    task.await.unwrap();
    assert_eq!(clock.now(), at(60_000));
}

#[test]
fn interval_ticks_only_when_advanced() {
    let clock = ManualClock::new(START);
    let mut interval = clock.interval(Duration::from_secs(10));
    let log = Arc::new(Mutex::new(Vec::new()));
    let waker = recorder(0, &log);
    let mut cx = Context::from_waker(&waker);

    let mut tick = Box::pin(interval.tick());
    assert_eq!(tick.as_mut().poll(&mut cx), Poll::Pending);
    clock.advance(Duration::from_millis(9_999));
    assert_eq!(tick.as_mut().poll(&mut cx), Poll::Pending);
    clock.advance(Duration::from_millis(1));
    assert_eq!(tick.as_mut().poll(&mut cx), Poll::Ready(at(10_000)));
    drop(tick);

    // 15 s late for the tick at 20 s: the overrun tick is skipped, not replayed.
    clock.advance(Duration::from_secs(25));
    let mut tick = Box::pin(interval.tick());
    assert_eq!(tick.as_mut().poll(&mut cx), Poll::Ready(at(30_000)));
    drop(tick);
    let mut tick = Box::pin(interval.tick());
    assert_eq!(tick.as_mut().poll(&mut cx), Poll::Pending);
}
