//! The token bucket behind per-key API limits (A §8.4) and per-host request budgets (A §3.10).
//!
//! Pure: the caller passes the time from its `Clock`. The level is kept exactly, in units of
//! `1 / refill_period_ms` of a token, so rates like 75 per 10 s lose nothing to rounding.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::clock::UtcMillis;

/// A bucket of up to `capacity` tokens, refilled with `refill_tokens` every `refill_period`
/// and spread evenly over it. A new bucket is full.
///
/// When the clock goes backwards the bucket adds nothing and measures later refills from the
/// earlier time, so a host clock step never grants tokens and never freezes the bucket. A jump
/// forward refills at most to capacity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBucket {
    capacity: u32,
    refill_tokens: u32,
    /// Whole milliseconds, at least one.
    period_ms: u64,
    /// Tokens times `period_ms`.
    level: u128,
    last: UtcMillis,
}

/// Why [`TokenBucket::try_take`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Denied {
    /// Enough tokens will be there after this long, if nothing else takes any.
    RetryAfter(Duration),
    /// More tokens than the bucket holds: never satisfiable.
    OverCapacity,
}

impl TokenBucket {
    /// A full bucket at `now`. The period is truncated to whole milliseconds and is at least one.
    #[must_use]
    pub fn new(
        capacity: NonZeroU32,
        refill_tokens: NonZeroU32,
        refill_period: Duration,
        now: UtcMillis,
    ) -> Self {
        let period_ms = u64::try_from(refill_period.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        Self {
            capacity: capacity.get(),
            refill_tokens: refill_tokens.get(),
            period_ms,
            level: u128::from(capacity.get()) * u128::from(period_ms),
            last: now,
        }
    }

    /// Takes `n` tokens at `now` if the bucket holds them. Taking zero always succeeds.
    ///
    /// # Errors
    ///
    /// [`Denied::RetryAfter`] when the bucket holds too few, without taking any;
    /// [`Denied::OverCapacity`] when `n` exceeds the capacity.
    pub fn try_take(&mut self, now: UtcMillis, n: u32) -> Result<(), Denied> {
        self.refill(now);
        if n > self.capacity {
            return Err(Denied::OverCapacity);
        }
        let cost = u128::from(n) * u128::from(self.period_ms);
        if let Some(rest) = self.level.checked_sub(cost) {
            self.level = rest;
            return Ok(());
        }
        let missing = cost - self.level;
        let wait_ms = missing.div_ceil(u128::from(self.refill_tokens));
        Err(Denied::RetryAfter(Duration::from_millis(
            u64::try_from(wait_ms).unwrap_or(u64::MAX),
        )))
    }

    fn refill(&mut self, now: UtcMillis) {
        // Zero when the clock went backwards: nothing is added, and `last` moves back with it.
        let elapsed = now.saturating_duration_since(self.last).as_millis();
        let full = u128::from(self.capacity) * u128::from(self.period_ms);
        let added = elapsed.saturating_mul(u128::from(self.refill_tokens));
        self.level = self.level.saturating_add(added).min(full);
        self.last = now;
    }
}
