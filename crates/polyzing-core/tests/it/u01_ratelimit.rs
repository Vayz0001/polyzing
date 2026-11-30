//! U01: token bucket refill edges and a clock going backwards.

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ratelimit::{Denied, TokenBucket};

fn ms(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(millis)
}

/// `n` for n >= 1.
fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::MIN.saturating_add(n - 1)
}

/// The API default: 50 per second, burst 100, starting at t = 1000.
fn api_bucket() -> TokenBucket {
    TokenBucket::new(nz(100), nz(50), Duration::from_secs(1), ms(1000))
}

fn retry(millis: u64) -> Result<(), Denied> {
    Err(Denied::RetryAfter(Duration::from_millis(millis)))
}

#[test]
fn a_new_bucket_is_full() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(1000), 1), retry(20));
}

#[test]
fn refill_is_due_exactly_at_the_retry_time() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(1019), 1), retry(1));
    assert_eq!(bucket.try_take(ms(1020), 1), Ok(()));
    assert_eq!(bucket.try_take(ms(1020), 1), retry(20));
    assert_eq!(bucket.try_take(ms(1020), 2), retry(40));
}

#[test]
fn a_refused_take_costs_nothing() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 90), Ok(()));
    assert_eq!(bucket.try_take(ms(1000), 11), retry(20));
    assert_eq!(bucket.try_take(ms(1000), 10), Ok(()));
}

#[test]
fn fractional_refill_rates_accumulate_exactly() {
    // 3 tokens per 10 ms: one token every 3.33 ms.
    let mut bucket = TokenBucket::new(nz(1), nz(3), Duration::from_millis(10), ms(0));
    assert_eq!(bucket.try_take(ms(0), 1), Ok(()));
    assert_eq!(bucket.try_take(ms(3), 1), retry(1));
    assert_eq!(bucket.try_take(ms(4), 1), Ok(()));
    // 0.33 of a token was dropped at the cap of 1, the next is due 3.33 ms later.
    assert_eq!(bucket.try_take(ms(7), 1), retry(1));
    assert_eq!(bucket.try_take(ms(8), 1), Ok(()));
}

#[test]
fn refill_stops_at_capacity() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(3_601_000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(3_601_000), 1), retry(20));
}

#[test]
fn zero_tokens_are_always_available() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(1000), 0), Ok(()));
}

#[test]
fn more_than_capacity_never_fits() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 101), Err(Denied::OverCapacity));
    assert_eq!(
        bucket.try_take(ms(1000), u32::MAX),
        Err(Denied::OverCapacity)
    );
    assert_eq!(
        bucket.try_take(ms(1000), 100),
        Ok(()),
        "the refusal cost nothing"
    );
}

#[test]
fn a_clock_going_backwards_adds_no_tokens() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(0), 1), retry(20));
    assert_eq!(bucket.try_take(ms(-50_000), 1), retry(20));
}

#[test]
fn a_clock_going_backwards_does_not_freeze_the_bucket() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    // An hour back, then 20 ms forward from there: one token, not a wait of an hour.
    assert_eq!(bucket.try_take(ms(1000 - 3_600_000), 1), retry(20));
    assert_eq!(bucket.try_take(ms(1020 - 3_600_000), 1), Ok(()));
    // Jumping forward to the old time again refills at most to capacity.
    assert_eq!(bucket.try_take(ms(1000), 100), Ok(()));
    assert_eq!(bucket.try_take(ms(1000), 1), retry(20));
}

#[test]
fn a_clock_going_backwards_keeps_the_tokens_left() {
    let mut bucket = api_bucket();
    assert_eq!(bucket.try_take(ms(1000), 60), Ok(()));
    assert_eq!(bucket.try_take(ms(500), 40), Ok(()));
    assert_eq!(bucket.try_take(ms(500), 1), retry(20));
}

#[test]
fn extreme_values_neither_overflow_nor_panic() {
    let mut bucket = TokenBucket::new(nz(u32::MAX), nz(u32::MAX), Duration::MAX, ms(i64::MIN));
    assert_eq!(bucket.try_take(ms(i64::MIN), u32::MAX), Ok(()));
    assert!(matches!(
        bucket.try_take(ms(i64::MIN), u32::MAX),
        Err(Denied::RetryAfter(_))
    ));
    assert_eq!(bucket.try_take(ms(i64::MAX), u32::MAX), Ok(()));
    let mut slow = TokenBucket::new(nz(u32::MAX), nz(1), Duration::MAX, ms(0));
    assert_eq!(slow.try_take(ms(0), u32::MAX), Ok(()));
    assert_eq!(
        slow.try_take(ms(0), u32::MAX),
        Err(Denied::RetryAfter(Duration::from_millis(u64::MAX)))
    );
}

#[test]
fn a_zero_period_counts_as_one_millisecond() {
    let mut bucket = TokenBucket::new(nz(1), nz(1), Duration::ZERO, ms(0));
    assert_eq!(bucket.try_take(ms(0), 1), Ok(()));
    assert_eq!(bucket.try_take(ms(0), 1), retry(1));
    assert_eq!(bucket.try_take(ms(1), 1), Ok(()));
}
