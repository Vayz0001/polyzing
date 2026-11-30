//! Retry schedules per destination kind and the disable rules (A §7.3).
//!
//! A destination kind's [`KindPolicy`] says how many requests one destination may have in flight,
//! how long a row may wait before it expires, when a failed row is tried again and when a
//! destination that keeps failing is disabled. Delivery actors apply it; senders only report what
//! each attempt came to.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::ids::DeliveryId;
use polyzing_store::outbox::FailureStreak as StoredStreak;

/// How deliveries to destinations of one kind are paced, retried, expired and given up on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindPolicy {
    /// Requests one destination may have in flight at once.
    pub in_flight: NonZeroU32,
    /// How long after it was queued (committed, or replayed) a row may still be sent
    /// (`max_delivery_delay`); an older one expires.
    pub max_delivery_delay: Duration,
    /// When a row is tried again after a failed attempt.
    pub retries: RetrySchedule,
    /// When a destination that keeps failing is disabled; `None` for kinds that only a
    /// permanent failure the sender reports disables.
    pub disable_after: Option<FailureLimit>,
}

/// Webhooks: 4 in flight, retries 5 s, 5 min, 30 min, 2 h, 5 h and 10 h after the failures
/// before them with 20% jitter, expired after 24 h, disabled after 24 h of failing with 20
/// consecutive failures (A §7.3).
pub const WEBHOOK: KindPolicy = KindPolicy {
    in_flight: at_least_one(4),
    max_delivery_delay: Duration::from_secs(24 * 3_600),
    retries: RetrySchedule {
        waits: &[
            Duration::from_secs(5),
            Duration::from_secs(5 * 60),
            Duration::from_secs(30 * 60),
            Duration::from_secs(2 * 3_600),
            Duration::from_secs(5 * 3_600),
            Duration::from_secs(10 * 3_600),
        ],
        jitter_percent: 20,
    },
    disable_after: Some(FailureLimit {
        failures: 20,
        failing_for: Duration::from_secs(24 * 3_600),
    }),
};

/// Discord webhooks and bot channels: 1 in flight per channel or webhook, 5 tries within
/// 10 min, expired after 10 min; 401, 403 and 404 disable, which the sender reports as a
/// destination failure (A §7.3).
pub const DISCORD: KindPolicy = KindPolicy {
    in_flight: NonZeroU32::MIN,
    max_delivery_delay: Duration::from_secs(10 * 60),
    retries: RetrySchedule {
        waits: &[
            Duration::from_secs(10),
            Duration::from_secs(30),
            Duration::from_secs(2 * 60),
            Duration::from_secs(5 * 60),
        ],
        jitter_percent: 0,
    },
    disable_after: None,
};

/// `n` as a non-zero count; `n` is a non-zero constant in every caller.
const fn at_least_one(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}

impl KindPolicy {
    /// The policy of destinations of `kind`.
    #[must_use]
    pub const fn of(kind: DestinationKind) -> Self {
        match kind {
            DestinationKind::Webhook => WEBHOOK,
            DestinationKind::DiscordWebhook | DestinationKind::DiscordBotChannel => DISCORD,
        }
    }

    /// When a row queued at `queued_at` (`ClaimedDelivery::queued_at`) expires:
    /// `max_delivery_delay` later.
    #[must_use]
    pub fn expires_at(&self, queued_at: UtcMillis) -> UtcMillis {
        queued_at.saturating_add(self.max_delivery_delay)
    }

    /// Whether a row queued at `queued_at` has expired at `now`: from its expiry instant on, so
    /// a retry the actor schedules at that instant (when the receiver's or the schedule's time
    /// lands later) expires then.
    #[must_use]
    pub fn is_expired(&self, queued_at: UtcMillis, now: UtcMillis) -> bool {
        now >= self.expires_at(queued_at)
    }
}

/// When a row is tried again after a failed attempt (A §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetrySchedule {
    /// The wait after each failed attempt, the first attempt's first. After a failure past the
    /// last wait the row has had all its tries.
    pub waits: &'static [Duration],
    /// How far, in percent, each wait may move either way, so rows that failed together do not
    /// retry together. At most 100.
    pub jitter_percent: u8,
}

impl RetrySchedule {
    /// The most requests a row gets: the first and one after each wait.
    #[must_use]
    pub const fn tries(&self) -> usize {
        self.waits.len() + 1
    }

    /// How long `delivery` waits after its attempt number `attempt` (1 for the first) failed,
    /// or `None` when that attempt was its last try.
    ///
    /// The jitter is drawn from the row's id and the attempt number rather than a random source:
    /// rows that failed together still spread out, and the wait needs no state.
    #[must_use]
    pub fn after_failure(&self, delivery: DeliveryId, attempt: u32) -> Option<Duration> {
        let index = usize::try_from(attempt.checked_sub(1)?).ok()?;
        let wait = *self.waits.get(index)?;
        Some(self.jittered(wait, delivery, attempt))
    }

    /// How long `delivery` waits after its `limited`-th 429 (1 for the first) when the receiver
    /// gave no `Retry-After`: the schedule's wait at that step, then its last wait for every later
    /// one. A 429 uses none of the row's tries (A §7.3), so this never runs out.
    #[must_use]
    pub fn after_rate_limit(&self, delivery: DeliveryId, limited: u32) -> Duration {
        let step = usize::try_from(limited.saturating_sub(1)).unwrap_or(usize::MAX);
        let last = self.waits.len().saturating_sub(1);
        self.waits
            .get(step.min(last))
            .map_or(Duration::ZERO, |wait| {
                self.jittered(*wait, delivery, limited)
            })
    }

    /// `wait` moved by up to `jitter_percent` either way, in whole milliseconds.
    fn jittered(&self, wait: Duration, delivery: DeliveryId, attempt: u32) -> Duration {
        let percent = u128::from(self.jitter_percent.min(100));
        if percent == 0 {
            return wait;
        }
        let mut hasher = DefaultHasher::new();
        (delivery, attempt).hash(&mut hasher);
        let draw = u128::from(hasher.finish()) % (2 * percent + 1);
        let millis = wait.as_millis() * (100 - percent + draw) / 100;
        Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
    }
}

/// When a destination that keeps failing is disabled: after this many consecutive failed
/// attempts, the first of them at least this long ago.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailureLimit {
    /// Consecutive failed attempts.
    pub failures: u32,
    /// How long the destination has been failing.
    pub failing_for: Duration,
}

/// A destination's failed attempts since its last accepted one: the store's durable streak as a
/// claim handed it over (`ClaimedDelivery::failure_streak`), extended the way the store extends
/// it by the outcomes recorded since, and when the latest-sent failure it counts was sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureStreak(Option<(StoredStreak, UtcMillis)>);

impl From<Option<StoredStreak>> for FailureStreak {
    /// The store keeps no time past the streak's start, so a taken-over streak's latest failure
    /// is its first until the actor counts another.
    fn from(stored: Option<StoredStreak>) -> Self {
        Self(stored.map(|stored| (stored, stored.since)))
    }
}

impl FailureStreak {
    /// Records a failed attempt sent at `at`: the streak runs from its earliest failed attempt,
    /// whatever order their outcomes come in.
    pub fn failed(&mut self, at: UtcMillis) {
        self.0 = Some(match self.0 {
            None => (
                StoredStreak {
                    since: at,
                    failures: NonZeroU32::MIN,
                },
                at,
            ),
            Some((streak, latest)) => (
                StoredStreak {
                    since: streak.since.min(at),
                    failures: streak.failures.saturating_add(1),
                },
                latest.max(at),
            ),
        });
    }

    /// Records an accepted attempt: the streak ends.
    pub fn succeeded(&mut self) {
        self.0 = None;
    }

    /// Failures in the streak.
    #[must_use]
    pub const fn failures(&self) -> u32 {
        match self.0 {
            Some((streak, _)) => streak.failures.get(),
            None => 0,
        }
    }

    /// Whether the streak has reached `limit` at `now`: enough failures, failing from its start
    /// to `now` or to its latest-sent failure, whichever is later, so a failure sent before
    /// another but counted after it does not move the end back.
    #[must_use]
    pub fn reached(&self, limit: FailureLimit, now: UtcMillis) -> bool {
        self.0.is_some_and(|(streak, latest)| {
            streak.failures.get() >= limit.failures
                && now.max(latest).saturating_duration_since(streak.since) >= limit.failing_for
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn delivery(n: i64) -> DeliveryId {
        polyzing_core::ids::fact_id(&format!("delivery {n}"))
    }

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[test]
    fn webhook_rows_get_seven_tries_with_waits_within_twenty_percent() {
        let schedule = WEBHOOK.retries;
        assert_eq!(schedule.tries(), 7);
        let nominal = [5, 300, 1_800, 7_200, 18_000, 36_000];
        for n in 0..200 {
            for (attempt, seconds) in (1..).zip(nominal) {
                let wait = schedule.after_failure(delivery(n), attempt).unwrap();
                let (low, high) = (secs(seconds) * 4 / 5, secs(seconds) * 6 / 5);
                assert!(
                    (low..=high).contains(&wait),
                    "attempt {attempt}: {wait:?} outside {low:?}..={high:?}"
                );
            }
            assert_eq!(schedule.after_failure(delivery(n), 7), None);
            assert_eq!(schedule.after_failure(delivery(n), u32::MAX), None);
        }
    }

    #[test]
    fn jitter_spreads_rows_and_attempts_and_repeats_for_one_row() {
        let schedule = WEBHOOK.retries;
        let waits: HashSet<Duration> = (0..100)
            .filter_map(|n| schedule.after_failure(delivery(n), 2))
            .collect();
        assert!(waits.len() > 20, "{waits:?}");
        assert!(waits.iter().any(|wait| *wait < secs(300)));
        assert!(waits.iter().any(|wait| *wait > secs(300)));
        assert_eq!(
            schedule.after_failure(delivery(1), 3),
            schedule.after_failure(delivery(1), 3)
        );
    }

    #[test]
    fn discord_rows_get_five_tries_within_their_ten_minutes() {
        let schedule = DISCORD.retries;
        assert_eq!(schedule.tries(), 5);
        let waits: Vec<Duration> = (1..=4)
            .map(|attempt| schedule.after_failure(delivery(1), attempt).unwrap())
            .collect();
        assert_eq!(waits, [secs(10), secs(30), secs(120), secs(300)]);
        // Five attempts, each allowed its 10 s timeout, still fit the 10 min delay.
        let total: Duration = waits.iter().sum::<Duration>() + secs(10) * 5;
        assert!(total < DISCORD.max_delivery_delay, "{total:?}");
        assert_eq!(schedule.after_failure(delivery(1), 5), None);
    }

    #[test]
    fn attempt_zero_has_no_wait_and_extreme_jitter_stays_in_range() {
        assert_eq!(WEBHOOK.retries.after_failure(delivery(1), 0), None);
        let wild = RetrySchedule {
            waits: &[Duration::MAX, Duration::ZERO],
            jitter_percent: u8::MAX,
        };
        for n in 0..50 {
            assert!(wild.after_failure(delivery(n), 1).is_some());
            assert_eq!(wild.after_failure(delivery(n), 2), Some(Duration::ZERO));
        }
    }

    #[test]
    fn rows_expire_at_the_end_of_their_delay() {
        let created = T0;
        let end = created.saturating_add(secs(600));
        assert_eq!(DISCORD.expires_at(created), end);
        assert!(!DISCORD.is_expired(created, created));
        let just_before = end.saturating_sub(Duration::from_millis(1));
        assert!(!DISCORD.is_expired(created, just_before));
        assert!(DISCORD.is_expired(created, end));
        let day = created.saturating_add(secs(24 * 3_600));
        assert_eq!(WEBHOOK.expires_at(created), day);
        assert!(!WEBHOOK.is_expired(created, day.saturating_sub(Duration::from_millis(1))));
        assert!(WEBHOOK.is_expired(created, day));
        // A clock behind the commit time never expires a row.
        assert!(!DISCORD.is_expired(created, created.saturating_sub(secs(3_600))));
        let latest = UtcMillis::from_millis(i64::MAX);
        assert_eq!(DISCORD.expires_at(latest), latest);
    }

    #[test]
    fn rate_limits_wait_longer_each_time_and_never_run_out() {
        let waits: Vec<Duration> = (1..=7)
            .map(|limited| DISCORD.retries.after_rate_limit(delivery(1), limited))
            .collect();
        let expected = [10, 30, 120, 300, 300, 300, 300].map(secs);
        assert_eq!(waits, expected);
        assert_eq!(
            DISCORD.retries.after_rate_limit(delivery(1), u32::MAX),
            secs(300)
        );
        // The first 429 waits like the first failure; 0 is read as the first.
        assert_eq!(DISCORD.retries.after_rate_limit(delivery(1), 0), secs(10));
        for n in 0..100 {
            let wait = WEBHOOK.retries.after_rate_limit(delivery(n), 9);
            assert!((secs(28_800)..=secs(43_200)).contains(&wait), "{wait:?}");
        }
        let none = RetrySchedule {
            waits: &[],
            jitter_percent: 20,
        };
        assert_eq!(none.after_rate_limit(delivery(1), 3), Duration::ZERO);
    }

    #[test]
    fn a_streak_reaches_its_limit_only_with_enough_failures_over_enough_time() {
        let limit = WEBHOOK.disable_after.unwrap();
        let mut streak = FailureStreak::default();
        assert!(!streak.reached(limit, T0.saturating_add(secs(10 * 24 * 3_600))));
        for _ in 0..19 {
            streak.failed(T0);
        }
        let day_later = T0.saturating_add(secs(24 * 3_600));
        assert!(!streak.reached(limit, day_later), "19 failures");
        streak.failed(T0.saturating_add(secs(60)));
        assert_eq!(streak.failures(), 20);
        assert!(!streak.reached(limit, day_later.saturating_sub(Duration::from_millis(1))));
        assert!(streak.reached(limit, day_later));
        streak.succeeded();
        assert_eq!(streak, FailureStreak::default());
        assert!(!streak.reached(limit, day_later));
    }

    #[test]
    fn a_streak_continues_the_stored_one_from_its_earliest_failure() {
        let limit = WEBHOOK.disable_after.unwrap();
        let day_later = T0.saturating_add(secs(24 * 3_600));
        let stored = StoredStreak {
            since: T0.saturating_add(secs(60)),
            failures: NonZeroU32::new(19).unwrap(),
        };
        let mut streak = FailureStreak::from(Some(stored));
        assert_eq!(streak.failures(), 19);
        assert!(!streak.reached(limit, day_later.saturating_add(secs(60))));
        // An outcome of an earlier request that arrives late moves the start back.
        streak.failed(T0);
        assert_eq!(streak.failures(), 20);
        assert!(streak.reached(limit, day_later));
        assert_eq!(FailureStreak::from(None), FailureStreak::default());
        let mut most = FailureStreak::from(Some(StoredStreak {
            since: T0,
            failures: NonZeroU32::MAX,
        }));
        most.failed(day_later);
        assert_eq!(most.failures(), u32::MAX);
    }

    #[test]
    fn a_failure_counted_after_a_later_sent_one_keeps_the_later_end() {
        let limit = WEBHOOK.disable_after.unwrap();
        let day = secs(24 * 3_600);
        let mut streak = FailureStreak::from(Some(StoredStreak {
            since: T0,
            failures: NonZeroU32::new(18).unwrap(),
        }));
        streak.failed(T0.saturating_add(day).saturating_add(secs(10)));
        assert!(
            !streak.reached(limit, T0.saturating_add(day)),
            "19 failures"
        );
        // Sent before the one above, counted after it.
        let earlier = T0.saturating_add(day).saturating_sub(secs(10));
        streak.failed(earlier);
        assert_eq!(streak.failures(), 20);
        assert!(streak.reached(limit, earlier));
    }

    #[test]
    fn every_kind_has_a_policy() {
        assert_eq!(KindPolicy::of(DestinationKind::Webhook), WEBHOOK);
        assert_eq!(KindPolicy::of(DestinationKind::DiscordWebhook), DISCORD);
        assert_eq!(KindPolicy::of(DestinationKind::DiscordBotChannel), DISCORD);
        assert_eq!(WEBHOOK.in_flight.get(), 4);
        assert_eq!(DISCORD.in_flight.get(), 1);
    }
}
