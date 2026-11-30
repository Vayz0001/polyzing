//! Full-jitter backoff for connects and retries (A §3.11).
//!
//! After a failure the next attempt waits a random time between zero and a ceiling that doubles
//! with each failure ("full jitter"), so clients failing together spread their retries out. With
//! [`CONNECT`] the ceiling runs from 250 ms to 30 s; after 20 failures the target counts as down
//! and is tried every 30 s. The waiting itself is the caller's, through its `Clock`.
//!
//! Two per-host pacers share that state across connections: [`Stagger`] starts fresh connects
//! to one host at least [`STAGGER`] apart, and [`HostBackoff`] holds a host back after its
//! connects fail, whichever request or socket saw the failure.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};

/// The least time between the starts of two fresh connects to one host (A §3.11).
pub const STAGGER: Duration = Duration::from_millis(500);

/// How a [`Backoff`] spaces attempts at a failing target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// The ceiling of the wait after the first failure.
    pub base: Duration,
    /// The largest ceiling, however many failures.
    pub cap: Duration,
    /// Failures until the target counts as down; zero means down from the first failure.
    pub down_after: u32,
    /// The fixed wait between attempts once the target is down.
    pub down_every: Duration,
}

/// Every connect (A §3.11): 250 ms doubling to 30 s, down after 20 failures, then every 30 s.
pub const CONNECT: BackoffPolicy = BackoffPolicy {
    base: Duration::from_millis(250),
    cap: Duration::from_secs(30),
    down_after: 20,
    down_every: Duration::from_secs(30),
};

/// The failures at one target since its last success, and the wait each one earns.
#[derive(Debug)]
pub struct Backoff {
    policy: BackoffPolicy,
    failures: u32,
    jitter: Jitter,
}

impl Backoff {
    /// A backoff with no failures yet, drawing each wait uniformly from zero to its ceiling.
    #[must_use]
    pub fn full_jitter(policy: BackoffPolicy) -> Self {
        Self {
            policy,
            failures: 0,
            jitter: Jitter::new(),
        }
    }

    /// Records a failure and returns how long to wait before the next attempt.
    ///
    /// Before the target is down the wait is drawn from `0..=min(cap, base * 2^(n - 1))` for
    /// the n-th failure, in whole milliseconds; once it is down the wait is `down_every`.
    pub fn next_delay(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        if self.is_down() {
            return self.policy.down_every;
        }
        let doubled = 2_u64.saturating_pow(self.failures - 1);
        let ceiling = whole_millis(self.policy.base)
            .saturating_mul(doubled)
            .min(whole_millis(self.policy.cap));
        Duration::from_millis(self.jitter.up_to(ceiling))
    }

    /// Whether `down_after` failures have happened since the last success.
    #[must_use]
    pub const fn is_down(&self) -> bool {
        self.failures >= self.policy.down_after
    }

    /// The failures since the last success.
    #[must_use]
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    /// The policy this backoff follows.
    #[must_use]
    pub const fn policy(&self) -> BackoffPolicy {
        self.policy
    }

    /// Forgets the failures, after a success.
    pub const fn reset(&mut self) {
        self.failures = 0;
    }
}

/// Starts fresh connects to each host at least a gap apart (A §3.11), shared by everything that
/// connects to the hosts.
///
/// A start is claimed only when it is taken: a waiter sleeps until the host's next free start,
/// then checks again under the lock. So waiters woken late still go one at a time, and a waiter
/// that is cancelled while it sleeps leaves nothing reserved behind.
#[derive(Debug)]
pub struct Stagger {
    clock: Arc<dyn Clock>,
    gap: Duration,
    /// When each host's next connect may start; hosts whose start has passed are dropped.
    next_start: Mutex<HashMap<String, UtcMillis>>,
}

impl Stagger {
    /// Starts at least `gap` apart per host, timed by `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, gap: Duration) -> Self {
        Self {
            clock,
            gap,
            next_start: Mutex::new(HashMap::new()),
        }
    }

    /// Waits until a fresh connect to `host` may start, and takes that start.
    pub async fn wait_turn(&self, host: &str) {
        loop {
            let free_at = {
                let mut next_start = lock(&self.next_start);
                let now = self.clock.now();
                next_start.retain(|_, start| *start > now);
                match next_start.get(host) {
                    Some(start) => *start,
                    None => {
                        next_start.insert(host.to_owned(), now.saturating_add(self.gap));
                        return;
                    }
                }
            };
            self.clock.sleep_until(free_at).await;
        }
    }
}

/// The connect failures of each host, counted across every request and socket that reaches it,
/// and when each failing host may be tried again (A §3.11).
#[derive(Debug)]
pub struct HostBackoff {
    clock: Arc<dyn Clock>,
    policy: BackoffPolicy,
    /// Hosts with failures since their last success, and when each may be tried again.
    failing: Mutex<HashMap<String, (Backoff, UtcMillis)>>,
}

impl HostBackoff {
    /// Per-host backoff by `policy`, timed by `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, policy: BackoffPolicy) -> Self {
        Self {
            clock,
            policy,
            failing: Mutex::new(HashMap::new()),
        }
    }

    /// When `host` may be tried again, if its recent attempts failed and that time is ahead.
    #[must_use]
    pub fn retry_at(&self, host: &str) -> Option<UtcMillis> {
        let failing = lock(&self.failing);
        let now = self.clock.now();
        failing
            .get(host)
            .map(|(_, retry_at)| *retry_at)
            .filter(|retry_at| *retry_at > now)
    }

    /// Whether `host` has failed `down_after` times since its last success.
    #[must_use]
    pub fn is_down(&self, host: &str) -> bool {
        lock(&self.failing)
            .get(host)
            .is_some_and(|(backoff, _)| backoff.is_down())
    }

    /// Records a failed attempt at `host`: its next attempt waits out the backoff.
    pub fn failed(&self, host: &str) {
        let mut failing = lock(&self.failing);
        let now = self.clock.now();
        let (backoff, retry_at) = failing
            .entry(host.to_owned())
            .or_insert_with(|| (Backoff::full_jitter(self.policy), now));
        let resume = now.saturating_add(backoff.next_delay());
        *retry_at = (*retry_at).max(resume);
    }

    /// Records a success at `host`: its failures are forgotten.
    pub fn succeeded(&self, host: &str) {
        lock(&self.failing).remove(host);
    }
}

/// Locks `mutex`, which every update leaves consistent, so a poisoned one is still safe to use.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `duration` in whole milliseconds, saturating.
fn whole_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Random draws for jitter. Not for secrets: std's hasher keys are random per process, and
/// SipHash of a counter under them is unpredictable enough to keep clients apart.
#[derive(Debug)]
struct Jitter {
    keys: RandomState,
    draws: u64,
}

impl Jitter {
    fn new() -> Self {
        Self {
            keys: RandomState::new(),
            draws: 0,
        }
    }

    /// A draw from `0..=max`.
    fn up_to(&mut self, max: u64) -> u64 {
        self.draws = self.draws.wrapping_add(1);
        let bits = self.keys.hash_one(self.draws);
        // Multiply-shift maps 64 random bits onto 0..=max; the bias is below 2^-64 * max.
        let scaled = (u128::from(bits) * (u128::from(max) + 1)) >> 64;
        u64::try_from(scaled).unwrap_or(max)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use futures_util::FutureExt as _;
    use polyzing_testkit::clock::ManualClock;

    use super::*;

    const START: UtcMillis = UtcMillis::from_millis(1_700_000_000_000);

    #[test]
    fn a_hosts_failures_hold_it_back_until_a_success() {
        let clock = ManualClock::new(START);
        let policy = BackoffPolicy {
            base: Duration::from_millis(100),
            cap: Duration::from_secs(1),
            down_after: 2,
            down_every: Duration::from_secs(30),
        };
        let hosts = HostBackoff::new(Arc::new(clock.clone()), policy);
        assert_eq!(hosts.retry_at("a"), None);

        hosts.failed("a");
        assert!(
            hosts
                .retry_at("a")
                .is_none_or(|at| at <= START.saturating_add(Duration::from_millis(100)))
        );
        assert!(!hosts.is_down("a"));
        hosts.failed("a");
        assert!(hosts.is_down("a"));
        let every = Some(START.saturating_add(Duration::from_secs(30)));
        assert_eq!(hosts.retry_at("a"), every);
        // Another host is not held back.
        assert_eq!(hosts.retry_at("b"), None);

        // Down: one try per period, whoever makes it.
        clock.advance(Duration::from_secs(30));
        assert_eq!(hosts.retry_at("a"), None);
        hosts.failed("a");
        assert_eq!(
            hosts.retry_at("a"),
            Some(START.saturating_add(Duration::from_secs(60)))
        );

        hosts.succeeded("a");
        assert_eq!(hosts.retry_at("a"), None);
        assert!(!hosts.is_down("a"));
    }

    #[test]
    fn a_turn_is_taken_only_when_a_connect_starts() {
        let clock = ManualClock::new(START);
        let stagger = Stagger::new(Arc::new(clock.clone()), STAGGER);
        assert_eq!(stagger.wait_turn("a").now_or_never(), Some(()));
        // A waiter that gives up takes nothing.
        assert_eq!(stagger.wait_turn("a").now_or_never(), None);
        assert_eq!(stagger.wait_turn("a").now_or_never(), None);
        // Other hosts are free.
        assert_eq!(stagger.wait_turn("b").now_or_never(), Some(()));
        clock.advance(STAGGER);
        assert_eq!(stagger.wait_turn("a").now_or_never(), Some(()));
        assert_eq!(stagger.wait_turn("a").now_or_never(), None);
    }

    #[test]
    fn waits_stay_under_a_ceiling_that_doubles_up_to_the_cap() {
        for _ in 0..200 {
            let mut backoff = Backoff::full_jitter(CONNECT);
            for failure in 1..CONNECT.down_after {
                let ceiling = (250_u64 << (failure - 1)).min(30_000);
                let wait = backoff.next_delay();
                assert!(
                    wait <= Duration::from_millis(ceiling),
                    "failure {failure}: {wait:?} over {ceiling} ms"
                );
                assert!(!backoff.is_down(), "failure {failure}");
            }
        }
    }

    #[test]
    fn waits_are_spread_out() {
        let firsts: HashSet<Duration> = (0..100)
            .map(|_| Backoff::full_jitter(CONNECT).next_delay())
            .collect();
        assert!(firsts.len() > 10, "{firsts:?}");
        let mut backoff = Backoff::full_jitter(CONNECT);
        let mut later = HashSet::new();
        for _ in 0..100 {
            backoff.reset();
            for _ in 0..10 {
                later.insert(backoff.next_delay());
            }
        }
        assert!(
            later.iter().any(|wait| *wait > Duration::from_secs(16)),
            "{later:?}"
        );
    }

    #[test]
    fn a_target_is_down_after_its_attempts_and_waits_the_fixed_period() {
        let mut backoff = Backoff::full_jitter(CONNECT);
        for _ in 1..CONNECT.down_after {
            backoff.next_delay();
        }
        assert!(!backoff.is_down());
        assert_eq!(backoff.next_delay(), Duration::from_secs(30));
        assert!(backoff.is_down());
        assert_eq!(backoff.failures(), 20);
        assert_eq!(backoff.next_delay(), Duration::from_secs(30));
    }

    #[test]
    fn a_success_starts_over() {
        let mut backoff = Backoff::full_jitter(CONNECT);
        for _ in 0..25 {
            backoff.next_delay();
        }
        backoff.reset();
        assert_eq!(backoff.failures(), 0);
        assert!(!backoff.is_down());
        assert!(backoff.next_delay() <= Duration::from_millis(250));
    }

    #[test]
    fn extreme_policies_neither_overflow_nor_wait_wrongly() {
        let huge = BackoffPolicy {
            base: Duration::MAX,
            cap: Duration::MAX,
            down_after: u32::MAX,
            down_every: Duration::MAX,
        };
        let mut backoff = Backoff::full_jitter(huge);
        for _ in 0..100 {
            backoff.next_delay();
        }
        let zero = BackoffPolicy {
            base: Duration::ZERO,
            cap: Duration::ZERO,
            down_after: 3,
            down_every: Duration::ZERO,
        };
        let mut backoff = Backoff::full_jitter(zero);
        assert_eq!(backoff.next_delay(), Duration::ZERO);
        let at_once = BackoffPolicy {
            down_after: 0,
            ..CONNECT
        };
        let mut backoff = Backoff::full_jitter(at_once);
        assert!(backoff.is_down());
        assert_eq!(backoff.next_delay(), CONNECT.down_every);
    }

    #[test]
    fn draws_cover_both_ends() {
        let mut jitter = Jitter::new();
        assert_eq!(jitter.up_to(0), 0);
        let draws: HashSet<u64> = (0..2_000).map(|_| jitter.up_to(3)).collect();
        assert_eq!(draws, HashSet::from([0, 1, 2, 3]));
        let full_range: HashSet<u64> = (0..100).map(|_| jitter.up_to(u64::MAX)).collect();
        assert!(full_range.len() > 90, "{full_range:?}");
    }
}
