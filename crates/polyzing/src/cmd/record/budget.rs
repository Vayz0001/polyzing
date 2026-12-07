//! The budget check of `record`: a replay of the app's own limiter over the requests the tap saw.
//!
//! Each request budget family of `polyzing_net::budget` is a token bucket of its limit, refilled
//! evenly over 10 s, that starts full. The tap counts every Polymarket request as its client
//! starts sending it, after the app's own budget let it go, before anything is queued, so no drop
//! can hide one; it reads the clock while it holds the replay's lock, as the budget reads it under
//! its account lock, so requests are replayed in the order of their times. The replay feeds each
//! family's bucket with the same arithmetic as `polyzing_net::budget` (the level in tokens times
//! the period in milliseconds): a request that finds its bucket empty is more than the app's
//! limiter allows, a breach. A time earlier than the bucket's last, which a clock stepping back
//! can give, adds nothing and leaves the bucket's time where it was, so no refill is ever counted
//! twice. RPC compute units are budgeted per provider by the chain parts and are not replayed.
//!
//! The replay also keeps each family's busiest 10 s, as evidence; a full bucket lets up to twice
//! the limit through in some 10 s, so that alone is no breach.

use std::collections::VecDeque;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_net::budget::{self, Family};
use polyzing_net::tap::{BudgetWindow, HttpSource};

/// The period of every request family: its limit refills over this long.
const PERIOD: Duration = Duration::from_secs(10);

/// Which requests count against a budget family.
type Counts = fn(&HttpSource, &str) -> bool;

/// The request budget families of `polyzing_net::budget` with their limits per [`PERIOD`], which
/// the tests hold to the families' own buckets, and the requests each counts.
const FAMILIES: [(Family, u32, Counts); 5] = [
    (budget::DATA_API, 200, |source, path| {
        *source == HttpSource::DataApi && path.starts_with("/v2/")
    }),
    (budget::DATA_API_TRADES, 75, |source, path| {
        *source == HttpSource::DataApi && path == "/v2/trades"
    }),
    (budget::DATA_API_POSITIONS, 50, |source, path| {
        *source == HttpSource::DataApi && path == "/v2/positions"
    }),
    (budget::GAMMA_MARKETS, 75, |source, path| {
        *source == HttpSource::Gamma && path.starts_with("/markets")
    }),
    (budget::CLOB_BOOKS, 125, |source, path| {
        *source == HttpSource::ClobRest && path == "/books"
    }),
];

/// One family's bucket, as `polyzing_net::budget` keeps it, taking one request at a time.
#[derive(Debug)]
struct Bucket {
    amount: u32,
    /// [`PERIOD`] in milliseconds.
    period_ms: u64,
    /// Tokens times `period_ms`; below zero once a breach took more than there was.
    level: i128,
    last: UtcMillis,
}

impl Bucket {
    fn full(amount: u32, at: UtcMillis) -> Self {
        let period_ms = u64::try_from(PERIOD.as_millis()).unwrap_or(u64::MAX);
        Self {
            amount,
            period_ms,
            level: i128::from(amount) * i128::from(period_ms),
            last: at,
        }
    }

    /// Takes one request at `now`; false when the bucket did not hold it, which it then owes. A
    /// `now` before the bucket's last time adds nothing and does not move that time back.
    fn take(&mut self, now: UtcMillis) -> bool {
        if now > self.last {
            let elapsed = now.saturating_duration_since(self.last).as_millis();
            let added = i128::try_from(elapsed.saturating_mul(u128::from(self.amount)))
                .unwrap_or(i128::MAX);
            let cap = i128::from(self.amount) * i128::from(self.period_ms);
            self.level = self.level.saturating_add(added).min(cap);
            self.last = now;
        }
        let need = i128::from(self.period_ms);
        let held = self.level >= need;
        self.level = self.level.saturating_sub(need);
        held
    }
}

/// One family's replay and evidence.
#[derive(Debug)]
struct Tracked {
    family: Family,
    limit: u32,
    counts: Counts,
    bucket: Bucket,
    /// The start times of its requests within the last [`PERIOD`].
    recent: VecDeque<UtcMillis>,
    busiest: u64,
    breached: bool,
}

/// The replay of every family's bucket from the start of a recording.
#[derive(Debug)]
pub(super) struct BudgetReplay {
    families: Vec<Tracked>,
}

impl BudgetReplay {
    /// Every family full at `started_at`.
    pub(super) fn new(started_at: UtcMillis) -> Self {
        Self {
            families: FAMILIES
                .iter()
                .map(|(family, limit, counts)| Tracked {
                    family: *family,
                    limit: *limit,
                    counts: *counts,
                    bucket: Bucket::full(*limit, started_at),
                    recent: VecDeque::new(),
                    busiest: 0,
                    breached: false,
                })
                .collect(),
        }
    }

    /// Counts a request to `path` of `source` started at `at`; true when it found a family's
    /// bucket empty.
    pub(super) fn count(&mut self, source: &HttpSource, path: &str, at: UtcMillis) -> bool {
        let mut breached = false;
        for family in &mut self.families {
            if !(family.counts)(source, path) {
                continue;
            }
            if !family.bucket.take(at) {
                family.breached = true;
                breached = true;
            }
            while family
                .recent
                .front()
                .is_some_and(|first| first.saturating_add(PERIOD) <= at)
            {
                family.recent.pop_front();
            }
            family.recent.push_back(at);
            let in_period = u64::try_from(family.recent.len()).unwrap_or(u64::MAX);
            family.busiest = family.busiest.max(in_period);
        }
        breached
    }

    /// Whether any request found its bucket empty.
    pub(super) fn breached(&self) -> bool {
        self.families.iter().any(|family| family.breached)
    }

    /// Each family's evidence, for the manifest.
    pub(super) fn windows(&self) -> Vec<BudgetWindow> {
        self.families
            .iter()
            .map(|family| BudgetWindow {
                family: family.family.name().to_owned(),
                limit: family.limit,
                busiest: family.busiest,
                breached: family.breached,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use polyzing_core::clock::Clock;
    use polyzing_net::budget::{Budget, BudgetError};
    use polyzing_testkit::clock::ManualClock;

    use super::*;

    const T0: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

    fn at(ms: u64) -> UtcMillis {
        T0.saturating_add(Duration::from_millis(ms))
    }

    /// Whether `budget` gives `cost` of `family` without waiting.
    async fn at_once(budget: &Budget, family: &Family, cost: u32) -> bool {
        tokio::select! {
            biased;
            taken = budget.acquire(family, cost) => taken.is_ok(),
            () = std::future::ready(()) => false,
        }
    }

    #[tokio::test]
    async fn the_limits_are_the_budget_families_own_amounts() {
        let manual = ManualClock::new(T0);
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        for (family, limit, _) in FAMILIES {
            let budget = Budget::new(Arc::clone(&clock), [family]).unwrap();
            assert_eq!(
                budget.acquire(&family, limit + 1).await,
                Err(BudgetError::OverCapacity {
                    family: family.name(),
                    cost: limit + 1
                }),
                "{}",
                family.name()
            );
            assert_eq!(
                budget.acquire(&family, limit).await,
                Ok(()),
                "{}",
                family.name()
            );
            // A whole bucket refills over exactly the period.
            manual.advance(PERIOD - Duration::from_millis(1));
            assert!(!at_once(&budget, &family, limit).await, "{}", family.name());
            manual.advance(Duration::from_millis(1));
            assert!(at_once(&budget, &family, limit).await, "{}", family.name());
        }
    }

    fn trades(replay: &mut BudgetReplay, times: impl IntoIterator<Item = u64>) -> Vec<bool> {
        times
            .into_iter()
            .map(|ms| replay.count(&HttpSource::DataApi, "/v2/trades", at(ms)))
            .collect()
    }

    fn window<'a>(windows: &'a [BudgetWindow], name: &str) -> &'a BudgetWindow {
        windows.iter().find(|window| window.family == name).unwrap()
    }

    #[test]
    fn a_full_bucket_then_one_more_after_its_refill_is_no_breach() {
        let mut replay = BudgetReplay::new(T0);
        // 75 at once, then one 200 ms later: 1.5 tokens back by then.
        let mut times = vec![0; 75];
        times.push(200);
        assert!(trades(&mut replay, times).iter().all(|breach| !breach));
        assert!(!replay.breached());
        let windows = replay.windows();
        let trades_window = window(&windows, "data_api_trades");
        assert_eq!((trades_window.busiest, trades_window.breached), (76, false));
    }

    #[test]
    fn one_more_before_a_token_is_back_is_a_breach() {
        let mut replay = BudgetReplay::new(T0);
        // A token takes 133.3 ms to come back.
        let mut times = vec![0; 75];
        times.push(133);
        let breaches = trades(&mut replay, times);
        assert_eq!(breaches.iter().filter(|breach| **breach).count(), 1);
        assert_eq!(breaches.last(), Some(&true));
        assert!(replay.breached());
        let windows = replay.windows();
        assert!(window(&windows, "data_api_trades").breached);
        assert!(
            !window(&windows, "data_api").breached,
            "200 per 10 s holds 76"
        );
        let mut later = BudgetReplay::new(T0);
        let mut times = vec![0; 75];
        times.push(134);
        assert!(trades(&mut later, times).iter().all(|breach| !breach));
    }

    #[test]
    fn the_busiest_ten_seconds_straddle_any_boundary() {
        let mut replay = BudgetReplay::new(T0);
        // 40 just before 10 s and 40 just after: 80 within 10 s, though no bucket ran dry.
        let times: Vec<u64> = (0..40)
            .map(|n| 9_000 + n)
            .chain((0..40).map(|n| 10_500 + n))
            .collect();
        assert!(trades(&mut replay, times).iter().all(|breach| !breach));
        let windows = replay.windows();
        assert_eq!(window(&windows, "data_api_trades").busiest, 80);
        assert_eq!(window(&windows, "gamma_markets").busiest, 0);

        let mut spread = BudgetReplay::new(T0);
        trades(&mut spread, [0, 10_000, 20_000]);
        assert_eq!(window(&spread.windows(), "data_api_trades").busiest, 1);
    }

    #[test]
    fn a_clock_that_went_back_adds_nothing_and_never_moves_the_bucket_back() {
        let mut bucket = Bucket::full(1, at(1_000));
        assert!(bucket.take(at(1_000)));
        assert!(!bucket.take(at(0)), "going back refills nothing");
        assert_eq!(bucket.last, at(1_000), "nor moves the bucket's time back");
        // The debt of the request at 0 is paid from 1 s on: a token by 11 s, two by 21 s.
        assert!(!bucket.take(at(11_000)));
        assert!(bucket.take(at(31_000)));
    }

    #[test]
    fn a_late_earlier_time_credits_no_refill_twice() {
        let mut replay = BudgetReplay::new(T0);
        // In time order: 71 at 0 and 2 at 1 s leave 9.5 tokens, so the tenth of the last ten
        // at 1 s is one too many.
        let mut times = vec![0; 70];
        times.extend([1_000, 0, 1_000]);
        times.extend([1_000; 10]);
        let breaches = trades(&mut replay, times);
        assert_eq!(
            breaches.iter().filter(|breach| **breach).count(),
            1,
            "{breaches:?}"
        );
        assert_eq!(breaches.last(), Some(&true));
    }

    #[test]
    fn a_later_time_seen_first_makes_no_false_breach_for_an_earlier_burst() {
        // 75 at 10 s and one stamped 0 seen after them: the replay counts the late one at 10 s,
        // a 76th there, which is a breach; the tap avoids this by reading the clock under the
        // replay's lock, so times reach it in order. In order, the two bursts fit.
        let mut in_order = BudgetReplay::new(T0);
        let mut times = vec![0];
        times.extend([10_000; 75]);
        assert!(trades(&mut in_order, times).iter().all(|breach| !breach));

        let mut late = BudgetReplay::new(T0);
        let mut times = vec![10_000; 75];
        times.push(0);
        assert_eq!(trades(&mut late, times).last(), Some(&true));
    }
}
