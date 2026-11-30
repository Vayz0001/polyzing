//! Usage metering per tenant and UTC day (A §11).
//!
//! Flows are counted inside the writer transaction that does the work (`BatchItem::Usage`,
//! delivery bookkeeping), so a counted delivery is a committed one.

use std::future::Future;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::usage::{MetricKind, UsageMetric};

use crate::error::StoreResult;

/// Milliseconds in a UTC day.
const DAY_MILLIS: i64 = 86_400_000;

/// A UTC day: the days since 1970-01-01, negative before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDay(i64);

impl UtcDay {
    /// The day that holds `at`.
    #[must_use]
    pub const fn of(at: UtcMillis) -> Self {
        Self(at.as_millis().div_euclid(DAY_MILLIS))
    }

    /// Day `number` since 1970-01-01.
    #[must_use]
    pub const fn from_number(number: i64) -> Self {
        Self(number)
    }

    /// The days since 1970-01-01, as stored.
    #[must_use]
    pub const fn number(self) -> i64 {
        self.0
    }

    /// The day's first millisecond, saturating at the ends of the time range.
    #[must_use]
    pub const fn start(self) -> UtcMillis {
        UtcMillis::from_millis(self.0.saturating_mul(DAY_MILLIS))
    }
}

/// A metric used where the other kind is required: a gauge as a flow increment, or the reverse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{metric} is not a {expected:?} metric")]
pub struct WrongMetricKind {
    /// The metric given.
    pub metric: UsageMetric,
    /// The kind required.
    pub expected: MetricKind,
}

/// Adds a count to one flow metric of one tenant on the UTC day of a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageIncrement {
    tenant: TenantId,
    metric: UsageMetric,
    at: UtcMillis,
    count: u32,
}

impl UsageIncrement {
    /// Adds `count` to `metric` of `tenant` on the day of `at`.
    ///
    /// # Errors
    ///
    /// [`WrongMetricKind`] when `metric` is a gauge.
    pub fn new(
        tenant: TenantId,
        metric: UsageMetric,
        at: UtcMillis,
        count: u32,
    ) -> Result<Self, WrongMetricKind> {
        expect_kind(metric, MetricKind::Flow)?;
        Ok(Self {
            tenant,
            metric,
            at,
            count,
        })
    }

    /// The tenant.
    #[must_use]
    pub const fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// The flow metric.
    #[must_use]
    pub const fn metric(&self) -> UsageMetric {
        self.metric
    }

    /// The day counted on.
    #[must_use]
    pub const fn day(&self) -> UtcDay {
        UtcDay::of(self.at)
    }

    /// The amount added.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }
}

/// One gauge's value for a tenant and UTC day; the row keeps the day's maximum (A §11, U24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GaugeSample {
    tenant: TenantId,
    metric: UsageMetric,
    at: UtcMillis,
    value: u32,
}

impl GaugeSample {
    /// `metric` of `tenant` measured `value` at `at`.
    ///
    /// # Errors
    ///
    /// [`WrongMetricKind`] when `metric` is a flow.
    pub fn new(
        tenant: TenantId,
        metric: UsageMetric,
        at: UtcMillis,
        value: u32,
    ) -> Result<Self, WrongMetricKind> {
        expect_kind(metric, MetricKind::Gauge)?;
        Ok(Self {
            tenant,
            metric,
            at,
            value,
        })
    }

    /// The tenant.
    #[must_use]
    pub const fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// The gauge metric.
    #[must_use]
    pub const fn metric(&self) -> UsageMetric {
        self.metric
    }

    /// The day sampled.
    #[must_use]
    pub const fn day(&self) -> UtcDay {
        UtcDay::of(self.at)
    }

    /// The value measured.
    #[must_use]
    pub const fn value(&self) -> u32 {
        self.value
    }
}

fn expect_kind(metric: UsageMetric, expected: MetricKind) -> Result<(), WrongMetricKind> {
    if metric.kind() == expected {
        Ok(())
    } else {
        Err(WrongMetricKind { metric, expected })
    }
}

/// One stored `(day, metric, value)` row of a tenant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageRow {
    /// The UTC day.
    pub day: UtcDay,
    /// The metric.
    pub metric: UsageMetric,
    /// A flow's sum or a gauge's largest sample that day.
    pub value: u64,
}

/// Usage counters outside the engine's batches, and their reads.
pub trait UsageStore: Send + Sync {
    /// Adds flow increments counted in memory outside any batch (API request counts flushed
    /// every few seconds), in one writer job.
    fn add(&self, increments: &[UsageIncrement]) -> impl Future<Output = StoreResult<()>> + Send;

    /// The tenant's rows for the UTC days that overlap `[from, to)`, oldest first.
    fn usage(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<UsageRow>>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_split_at_utc_midnight() {
        let midnight = UtcMillis::from_millis(20_000 * DAY_MILLIS);
        assert_eq!(UtcDay::of(midnight), UtcDay::from_number(20_000));
        assert_eq!(
            UtcDay::of(UtcMillis::from_millis(midnight.as_millis() - 1)),
            UtcDay::from_number(19_999)
        );
        assert_eq!(UtcDay::from_number(20_000).start(), midnight);
        assert_eq!(
            UtcDay::of(UtcMillis::from_millis(-1)),
            UtcDay::from_number(-1)
        );
    }

    #[test]
    fn increments_take_flows_and_samples_take_gauges() {
        let tenant = TenantId::new(UtcMillis::UNIX_EPOCH);
        let at = UtcMillis::UNIX_EPOCH;
        for metric in UsageMetric::ALL {
            let flow = metric.kind() == MetricKind::Flow;
            assert_eq!(
                UsageIncrement::new(tenant, metric, at, 1).is_ok(),
                flow,
                "{metric}"
            );
            assert_eq!(
                GaugeSample::new(tenant, metric, at, 1).is_ok(),
                !flow,
                "{metric}"
            );
        }
    }
}
