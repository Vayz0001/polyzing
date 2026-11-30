//! Severity and scope (A §4).
//!
//! Severity names are the API, rule and storage names: `info`, `warn`, `error`, `critical`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ids::TenantId;

/// How urgent an alert or event is.
///
/// Ordered `Info < Warn < Error < Critical`: `min_severity`, `spare_at`, `bypass_at` and
/// `silent_below` compare against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Info,
    /// Needs attention.
    Warn,
    /// Something failed.
    Error,
    /// Bypasses quiet hours and mutes by default.
    Critical,
}

impl Severity {
    /// Every severity, lowest first.
    pub const ALL: [Self; 4] = [Self::Info, Self::Warn, Self::Error, Self::Critical];

    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A severity name that is not one of `info`, `warn`, `error` or `critical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown severity: expected info, warn, error or critical")]
pub struct UnknownSeverity;

impl FromStr for Severity {
    type Err = UnknownSeverity;

    /// Exact lowercase names only.
    fn from_str(name: &str) -> Result<Self, UnknownSeverity> {
        Self::ALL
            .into_iter()
            .find(|severity| severity.as_str() == name)
            .ok_or(UnknownSeverity)
    }
}

/// Who an event belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Public market data, shared by every tenant; it reaches a tenant only through that
    /// tenant's rules (A §6.3).
    Public,
    /// One tenant's own data: its connector and system events.
    Tenant(TenantId),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_order_from_info_to_critical() {
        assert!(Severity::Info < Severity::Warn);
        assert!(Severity::Warn < Severity::Error);
        assert!(Severity::Error < Severity::Critical);
        let mut sorted = Severity::ALL;
        sorted.sort();
        assert_eq!(sorted, Severity::ALL);
    }

    #[test]
    fn severity_names_round_trip_through_text_and_serde() {
        for (severity, name) in Severity::ALL
            .into_iter()
            .zip(["info", "warn", "error", "critical"])
        {
            assert_eq!(severity.to_string(), name);
            assert_eq!(name.parse::<Severity>(), Ok(severity));
            assert_eq!(serde_json::to_value(severity).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<Severity>(name.into()).unwrap(),
                severity
            );
        }
    }

    #[test]
    fn unknown_severity_names_are_refused() {
        for name in ["", "Info", "INFO", "warning", "fatal", " info", "info "] {
            assert_eq!(name.parse::<Severity>(), Err(UnknownSeverity), "{name:?}");
            assert!(
                serde_json::from_value::<Severity>(name.into()).is_err(),
                "{name:?}"
            );
        }
    }
}
