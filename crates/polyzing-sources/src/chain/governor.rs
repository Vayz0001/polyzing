//! The CU governor: a keyless standby carries S1 only while projected compute units last over 10
//! days; otherwise S1 falls back to the Data API failover cadence with `system.feed_degraded` (A
//! §3.3, §3.10).
//!
//! dRPC's free tier bills 20 CU per call and per subscription notification against 50M CU per 30
//! days, so S1 alone (about 11 notifications a second) would spend it in under 3 days [rel P4].
//! The governor projects from what the provider was actually billed: the CU it spent over the
//! last [`WINDOW`], calls and notifications alike, against what is left of the quota in the
//! current period.

use std::collections::VecDeque;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;

/// S1 may stay on a keyless standby only while the quota is projected to last more than this many
/// whole days.
pub const MIN_DAYS_LEFT: u32 = 10;

/// How far back the spending rate is measured.
pub const WINDOW: Duration = Duration::from_secs(60);

const DAY_MS: u128 = 24 * 60 * 60 * 1000;

/// What a provider bills in compute units, and its quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CuPlan {
    /// Units per call.
    pub per_call: u32,
    /// Units per subscription notification.
    pub per_notification: u32,
    /// Units allowed per `period`.
    pub quota: u32,
    /// The quota's period.
    pub period: Duration,
}

/// dRPC's free tier (A §3.10): 20 CU per call and per notification, 50M CU per 30 days.
pub const DRPC_FREE: CuPlan = CuPlan {
    per_call: 20,
    per_notification: 20,
    quota: 50_000_000,
    period: Duration::from_secs(30 * 24 * 60 * 60),
};

/// The projection for one provider's quota, from samples of the units it has spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuGovernor {
    plan: CuPlan,
    /// The start of the current quota period and the units spent by then.
    period: Option<(UtcMillis, u64)>,
    /// Samples of the units spent, oldest first, reaching back one [`WINDOW`].
    samples: VecDeque<(UtcMillis, u64)>,
}

impl CuGovernor {
    /// A governor for `plan` with no samples yet.
    #[must_use]
    pub const fn new(plan: CuPlan) -> Self {
        Self {
            plan,
            period: None,
            samples: VecDeque::new(),
        }
    }

    /// Records that the provider had spent `spent` units in all by `now`, and returns the whole
    /// days its quota lasts at the rate of the last [`WINDOW`]: `u32::MAX` when nothing was
    /// spent in it, and `None` until a whole window has been sampled.
    pub fn observe(&mut self, now: UtcMillis, spent: u64) -> Option<u32> {
        let period = match self.period {
            Some((start, at_start)) if now.saturating_duration_since(start) < self.plan.period => {
                (start, at_start)
            }
            _ => (now, spent),
        };
        self.period = Some(period);
        if self.samples.back().is_some_and(|(at, _)| *at > now) {
            // The clock went back: the samples no longer describe a rate.
            self.samples.clear();
        }
        self.samples.push_back((now, spent));
        let window_start = now.saturating_sub(WINDOW);
        while self
            .samples
            .get(1)
            .is_some_and(|(second, _)| *second <= window_start)
        {
            self.samples.pop_front();
        }
        let (oldest, spent_then) = *self.samples.front()?;
        if oldest > window_start {
            return None;
        }
        let elapsed = now.saturating_duration_since(oldest).as_millis();
        let burned = u128::from(spent.saturating_sub(spent_then));
        let used = spent.saturating_sub(period.1);
        let left = u128::from(u64::from(self.plan.quota).saturating_sub(used));
        if burned == 0 {
            return Some(u32::MAX);
        }
        let days = left.saturating_mul(elapsed) / burned.saturating_mul(DAY_MS);
        Some(u32::try_from(days).unwrap_or(u32::MAX))
    }
}

/// Whether S1 may run on a keyless standby whose quota is projected to last `days_left` whole
/// days: only a measured projection over [`MIN_DAYS_LEFT`] admits it (A §3.3), so neither an
/// unknown one nor exactly ten days does.
#[must_use]
pub fn allows_trades(days_left: Option<u32>) -> bool {
    days_left.is_some_and(|days| days > MIN_DAYS_LEFT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);

    fn at(seconds: u64) -> UtcMillis {
        START.saturating_add(Duration::from_secs(seconds))
    }

    /// Feeds one sample a second at `rate` units a second from `spent`, for `seconds` seconds.
    fn run(
        governor: &mut CuGovernor,
        from: u64,
        seconds: u64,
        spent: u64,
        rate: u64,
    ) -> Option<u32> {
        (0..=seconds).fold(None, |_, second| {
            governor.observe(at(from + second), spent + rate * second)
        })
    }

    #[test]
    fn no_projection_before_a_whole_window() {
        let mut governor = CuGovernor::new(DRPC_FREE);
        assert_eq!(run(&mut governor, 0, 59, 0, 20), None);
        assert!(governor.observe(at(60), 60 * 20).is_some());
    }

    #[test]
    fn s1_rates_project_under_three_days_and_probes_over_ten() {
        // S1: about 11 notifications a second at 20 CU each.
        let mut busy = CuGovernor::new(DRPC_FREE);
        let days = run(&mut busy, 0, 120, 0, 220).unwrap();
        assert_eq!(days, 2);
        assert!(!allows_trades(Some(days)));
        // A probe every 5 s: 4 CU a second.
        let mut quiet = CuGovernor::new(DRPC_FREE);
        let days = run(&mut quiet, 0, 120, 0, 4).unwrap();
        assert_eq!(days, 144);
        assert!(allows_trades(Some(days)));
    }

    #[test]
    fn the_rate_follows_the_last_window_only() {
        let mut governor = CuGovernor::new(DRPC_FREE);
        run(&mut governor, 0, 300, 0, 220);
        // Idle for a whole window: nothing burned in it.
        let spent = 300 * 220;
        assert_eq!(run(&mut governor, 301, 60, spent, 0), Some(u32::MAX));
        assert!(governor.samples.len() <= 62);
    }

    #[test]
    fn spending_the_quota_leaves_zero_days() {
        let plan = CuPlan {
            quota: 1_000,
            ..DRPC_FREE
        };
        let mut governor = CuGovernor::new(plan);
        assert_eq!(run(&mut governor, 0, 60, 0, 20), Some(0));
        assert_eq!(governor.observe(at(61), 5_000), Some(0));
    }

    #[test]
    fn a_new_period_restores_the_quota() {
        let day = 24 * 60 * 60;
        let mut governor = CuGovernor::new(DRPC_FREE);
        governor.observe(at(0), 0);
        // 45M spent by day 29, now at 20 CU a second: under 3 days left.
        governor.observe(at(29 * day), 45_000_000);
        assert_eq!(governor.observe(at(29 * day + 60), 45_001_200), Some(2));
        // Day 30 starts a new period with the whole quota.
        governor.observe(at(30 * day), 45_002_000);
        assert_eq!(governor.observe(at(30 * day + 60), 45_003_200), Some(28));
    }

    #[test]
    fn only_a_measured_projection_over_ten_days_admits_s1() {
        assert!(!allows_trades(None));
        assert!(!allows_trades(Some(0)));
        assert!(!allows_trades(Some(9)));
        assert!(!allows_trades(Some(10)));
        assert!(allows_trades(Some(11)));
        assert!(allows_trades(Some(u32::MAX)));
    }

    #[test]
    fn a_quota_lasting_exactly_ten_days_projects_ten() {
        let plan = CuPlan {
            quota: 1_000,
            ..DRPC_FREE
        };
        let mut nine = CuGovernor::new(plan);
        nine.observe(at(0), 0);
        // 100 units in a day leave 900: nine days at that rate.
        assert_eq!(nine.observe(at(86_400), 100), Some(9));
        let mut exact = CuGovernor::new(CuPlan {
            quota: 1_100,
            ..plan
        });
        exact.observe(at(0), 0);
        assert_eq!(exact.observe(at(86_400), 100), Some(10));
        assert!(!allows_trades(exact.observe(at(86_400), 100)));
    }

    #[test]
    fn a_clock_stepping_back_restarts_the_window() {
        let mut governor = CuGovernor::new(DRPC_FREE);
        run(&mut governor, 100, 60, 0, 20);
        assert_eq!(governor.observe(at(10), 2_000), None);
        assert_eq!(governor.samples.len(), 1);
    }
}
