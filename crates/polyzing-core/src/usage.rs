//! Usage metering (A §11).
//!
//! Stub: U01 fills names and serde. The variants are frozen (BUILD-PLAN 0.1). Flows are
//! counted per tenant and UTC day inside the writer transaction that does the work; gauges are
//! sampled into the same table once a day (U24).

/// A metered quantity of one tenant, stored per UTC day in `usage_daily`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
