//! Retention: `POLYZING_RETENTION_*`, how long each kind of row is kept (A §10.4).
//!
//! Every variable is a whole number of days from 1 to 36500; an unset or blank one keeps its
//! default. An alert's delivery rows go with it, so the alerts period bounds the delivery history:
//! a deliveries period longer than the alerts period is refused. The tenant periods (alerts, events, deliveries, audit log) apply to every tenant; the
//! others are instance-wide. Seen public facts are kept 2 h, a horizon replay detection depends
//! on, so it has no variable. No value is a secret.
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::time::Duration;

use polyzing_store::retention::RetentionPeriods;

use super::limits::{non_blank, whole};
use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// Alerts and their transitions (default 90).
pub const ALERTS_DAYS: &str = "POLYZING_RETENTION_ALERTS_DAYS";
/// Connector and system events (default 30).
pub const EVENTS_DAYS: &str = "POLYZING_RETENTION_EVENTS_DAYS";
/// Delivery rows and digest windows (default 30).
pub const DELIVERIES_DAYS: &str = "POLYZING_RETENTION_DELIVERIES_DAYS";
/// The audit log (default 365).
pub const AUDIT_LOG_DAYS: &str = "POLYZING_RETENTION_AUDIT_LOG_DAYS";
/// Suppressions (default 7).
pub const SUPPRESSIONS_DAYS: &str = "POLYZING_RETENTION_SUPPRESSIONS_DAYS";
/// Daily rule counters (default 400).
pub const RULE_COUNTERS_DAYS: &str = "POLYZING_RETENTION_RULE_COUNTERS_DAYS";
/// Daily usage (default 400).
pub const USAGE_DAYS: &str = "POLYZING_RETENTION_USAGE_DAYS";
/// Public facts no alert references (default 90).
pub const PUBLIC_EVENTS_DAYS: &str = "POLYZING_RETENTION_PUBLIC_EVENTS_DAYS";

/// The longest period a variable takes: a hundred years.
const MAX_DAYS: u32 = 36_500;

const DAY_SECS: u64 = 86_400;

/// Retention periods.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionConfig {
    /// What the pruner applies.
    pub periods: RetentionPeriods,
}

/// A variable and the period it sets.
type PeriodField = (&'static str, fn(&mut RetentionPeriods) -> &mut Duration);

/// Every variable, in `config check` order.
const PERIODS: [PeriodField; 8] = [
    (ALERTS_DAYS, |periods| &mut periods.tenant.alerts),
    (EVENTS_DAYS, |periods| &mut periods.tenant.events),
    (DELIVERIES_DAYS, |periods| &mut periods.tenant.deliveries),
    (AUDIT_LOG_DAYS, |periods| &mut periods.tenant.audit_log),
    (SUPPRESSIONS_DAYS, |periods| {
        &mut periods.instance.suppressions
    }),
    (RULE_COUNTERS_DAYS, |periods| {
        &mut periods.instance.rule_counters
    }),
    (USAGE_DAYS, |periods| &mut periods.instance.usage),
    (PUBLIC_EVENTS_DAYS, |periods| {
        &mut periods.instance.public_events
    }),
];

impl RetentionConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let mut periods = RetentionPeriods::default();
        for (variable, field) in PERIODS {
            if let Some(text) = non_blank(env, variable) {
                let days = whole(text)
                    .filter(|days| (1..=MAX_DAYS).contains(days))
                    .ok_or_else(|| ConfigError::Invalid {
                        variable,
                        reason: format!("expected a whole number of days from 1 to {MAX_DAYS}"),
                    })?;
                *field(&mut periods) = Duration::from_secs(u64::from(days) * DAY_SECS);
            }
        }
        if periods.tenant.deliveries > periods.tenant.alerts {
            return Err(ConfigError::Invalid {
                variable: DELIVERIES_DAYS,
                reason: format!(
                    "must not be longer than {ALERTS_DAYS}: pruning an alert removes its delivery rows"
                ),
            });
        }
        Ok(Self { periods })
    }

    /// The section's variables for `polyzing config check`, in days. None is a secret.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let mut periods = self.periods.clone();
        PERIODS
            .iter()
            .map(|&(variable, field)| ConfigLine {
                variable,
                value: (field(&mut periods).as_secs() / DAY_SECS).to_string(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(pairs: &[(&str, &str)]) -> Result<RetentionConfig, ConfigError> {
        RetentionConfig::from_env(&Env::from_pairs(pairs.iter().copied()))
    }

    fn days(config: &RetentionConfig) -> Vec<(&'static str, String)> {
        config
            .redacted()
            .into_iter()
            .map(|line| (line.variable, line.value))
            .collect()
    }

    #[test]
    fn an_empty_environment_keeps_the_architecture_defaults() {
        let config = parsed(&[]).unwrap();
        assert_eq!(config, RetentionConfig::default());
        let expected: Vec<(&str, String)> = [
            (ALERTS_DAYS, "90"),
            (EVENTS_DAYS, "30"),
            (DELIVERIES_DAYS, "30"),
            (AUDIT_LOG_DAYS, "365"),
            (SUPPRESSIONS_DAYS, "7"),
            (RULE_COUNTERS_DAYS, "400"),
            (USAGE_DAYS, "400"),
            (PUBLIC_EVENTS_DAYS, "90"),
        ]
        .map(|(variable, value)| (variable, value.to_owned()))
        .to_vec();
        assert_eq!(days(&config), expected);
        assert_eq!(
            parsed(&[(ALERTS_DAYS, " "), (USAGE_DAYS, "")]).unwrap(),
            config
        );
    }

    #[test]
    fn every_variable_sets_its_own_period_and_parses_back() {
        let defaults = days(&RetentionConfig::default());
        for (n, &(variable, _)) in PERIODS.iter().enumerate() {
            // A day longer than the default, so the deliveries period stays within the alerts one.
            let value = (defaults[n].1.parse::<usize>().unwrap() + n + 1).to_string();
            let config = parsed(&[(variable, &value)]).unwrap();
            let shown = days(&config);
            for (m, (other, days)) in shown.iter().enumerate() {
                let default = days_of(&RetentionConfig::default(), m);
                let expected = if m == n { value.clone() } else { default };
                assert_eq!(days, &expected, "{variable} set, {other} shown");
            }
            assert_eq!(
                RetentionConfig::from_env(&Env::from_pairs(shown)).unwrap(),
                config
            );
        }
        let longest = parsed(&[(ALERTS_DAYS, "36500")]).unwrap();
        assert_eq!(
            longest.periods.tenant.alerts,
            Duration::from_secs(36_500 * DAY_SECS)
        );
    }

    fn days_of(config: &RetentionConfig, index: usize) -> String {
        days(config)[index].1.clone()
    }

    #[test]
    fn invalid_values_are_refused_naming_their_variable() {
        for &(variable, _) in &PERIODS {
            for bad in [
                "0",
                "-1",
                "+7",
                "7d",
                "1.5",
                "36501",
                "4294967296",
                "seven",
                "1 2",
            ] {
                let refused = match parsed(&[(variable, bad)]) {
                    Err(ConfigError::Invalid { variable, .. }) => Some(variable),
                    _ => None,
                };
                assert_eq!(refused, Some(variable), "{variable}={bad:?}");
            }
        }
    }
    #[test]
    fn a_deliveries_period_longer_than_the_alerts_period_is_refused() {
        // Pruning an alert takes its delivery rows with it, so the alert period bounds them.
        let refused = match parsed(&[(ALERTS_DAYS, "10"), (DELIVERIES_DAYS, "11")]) {
            Err(ConfigError::Invalid { variable, reason }) => Some((variable, reason)),
            _ => None,
        };
        let (variable, reason) = refused.unwrap();
        assert_eq!(variable, DELIVERIES_DAYS);
        assert!(reason.contains(ALERTS_DAYS), "{reason}");
        let shorter_alerts = parsed(&[(ALERTS_DAYS, "29")]);
        assert!(matches!(
            shorter_alerts,
            Err(ConfigError::Invalid {
                variable: DELIVERIES_DAYS,
                ..
            })
        ));
        let equal = parsed(&[(ALERTS_DAYS, "10"), (DELIVERIES_DAYS, "10")]).unwrap();
        assert_eq!(equal.periods.tenant.deliveries, equal.periods.tenant.alerts);
    }
}
