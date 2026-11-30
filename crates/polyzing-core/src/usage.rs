//! Usage metering (A §11).
//!
//! The variants are frozen (BUILD-PLAN 0.1). Flows are counted per tenant and UTC day inside the
//! writer transaction that does the work; gauges are sampled into the same table once a day (U24).
//! The snake_case names are the `usage_daily` and billing-export names.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A metered quantity of one tenant, stored per UTC day in `usage_daily`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageMetric {
    /// Flow: connector events accepted.
    EventsIngested,
    /// Flow: alerts created.
    AlertsCreated,
    /// Flow: deliveries sent.
    DeliveriesOk,
    /// Flow: deliveries that failed for good or expired.
    DeliveriesFailed,
    /// Flow: webhook requests sent, retries included.
    WebhookAttempts,
    /// Flow: API requests served.
    ApiRequests,
    /// Flow: rule evaluations, for a future evaluation-cost tier.
    RulesEvaluated,
    /// Gauge: the most wallets followed during the day.
    WalletsFollowedMax,
    /// Gauge: the most book tokens watched during the day.
    BookTokensMax,
    /// Gauge: the most active rules during the day.
    ActiveRulesMax,
}

/// How a metric accumulates over a day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetricKind {
    /// Counted up as work happens: the day's value is the sum.
    Flow,
    /// Sampled: the day's value is the largest sample.
    Gauge,
}

impl UsageMetric {
    /// Every metric, flows first.
    pub const ALL: [Self; 10] = [
        Self::EventsIngested,
        Self::AlertsCreated,
        Self::DeliveriesOk,
        Self::DeliveriesFailed,
        Self::WebhookAttempts,
        Self::ApiRequests,
        Self::RulesEvaluated,
        Self::WalletsFollowedMax,
        Self::BookTokensMax,
        Self::ActiveRulesMax,
    ];

    /// The storage and export name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EventsIngested => "events_ingested",
            Self::AlertsCreated => "alerts_created",
            Self::DeliveriesOk => "deliveries_ok",
            Self::DeliveriesFailed => "deliveries_failed",
            Self::WebhookAttempts => "webhook_attempts",
            Self::ApiRequests => "api_requests",
            Self::RulesEvaluated => "rules_evaluated",
            Self::WalletsFollowedMax => "wallets_followed_max",
            Self::BookTokensMax => "book_tokens_max",
            Self::ActiveRulesMax => "active_rules_max",
        }
    }

    /// Whether the metric is a flow or a gauge.
    #[must_use]
    pub const fn kind(self) -> MetricKind {
        match self {
            Self::EventsIngested
            | Self::AlertsCreated
            | Self::DeliveriesOk
            | Self::DeliveriesFailed
            | Self::WebhookAttempts
            | Self::ApiRequests
            | Self::RulesEvaluated => MetricKind::Flow,
            Self::WalletsFollowedMax | Self::BookTokensMax | Self::ActiveRulesMax => {
                MetricKind::Gauge
            }
        }
    }
}

impl fmt::Display for UsageMetric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A name that is not a [`UsageMetric`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown usage metric")]
pub struct UnknownMetric;

impl FromStr for UsageMetric {
    type Err = UnknownMetric;

    /// Exact snake_case names only.
    fn from_str(name: &str) -> Result<Self, UnknownMetric> {
        Self::ALL
            .into_iter()
            .find(|metric| metric.as_str() == name)
            .ok_or(UnknownMetric)
    }
}
