//! Full-jitter backoff for connects and retries (A §3.11).
//!
//! After a failure the next attempt waits a random time between zero and a ceiling that doubles
//! with each failure ("full jitter"), so clients failing together spread their retries out. With
//! [`CONNECT`] the ceiling runs from 250 ms to 30 s; after 20 failures the target counts as down
//! and is tried every 30 s. The waiting itself is the caller's, through its `Clock`.

use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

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

    use super::*;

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
