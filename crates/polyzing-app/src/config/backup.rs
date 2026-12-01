//! The backup schedule: `POLYZING_BACKUP_AT` (default 03:30 UTC) and `POLYZING_BACKUP_KEEP`
//! (default 7) (A §10.5).
//!
//! `POLYZING_BACKUP_AT` is a UTC time of day as `HH:MM` (24-hour, two digits each).
//! `POLYZING_BACKUP_KEEP` is how many backups the daily run leaves in `data_dir/backups`, a
//! whole number from 1. An unset or blank variable keeps its default. Neither is a secret.
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use super::limits::{non_blank, whole};
use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// The daily backup time's variable.
pub const AT: &str = "POLYZING_BACKUP_AT";
/// The kept backups' variable.
pub const KEEP: &str = "POLYZING_BACKUP_KEEP";

/// The daily backup time when `POLYZING_BACKUP_AT` is unset: 03:30 UTC.
pub const DEFAULT_AT: TimeOfDay = TimeOfDay {
    hour: 3,
    minute: 30,
};

/// Backups kept when `POLYZING_BACKUP_KEEP` is unset.
pub const DEFAULT_KEEP: NonZeroU32 = match NonZeroU32::new(7) {
    Some(keep) => keep,
    None => NonZeroU32::MIN,
};

/// The backup schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupConfig {
    /// When the daily backup runs, in UTC.
    pub at: TimeOfDay,
    /// How many backups the daily run keeps, the newest.
    pub keep: NonZeroU32,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            at: DEFAULT_AT,
            keep: DEFAULT_KEEP,
        }
    }
}

/// A UTC time of day to the minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay {
    hour: u8,
    minute: u8,
}

impl TimeOfDay {
    /// `hour:minute`, or `None` past 23:59.
    #[must_use]
    pub const fn new(hour: u8, minute: u8) -> Option<Self> {
        if hour < 24 && minute < 60 {
            Some(Self { hour, minute })
        } else {
            None
        }
    }

    /// The time since midnight.
    #[must_use]
    pub fn since_midnight(self) -> Duration {
        Duration::from_secs((u64::from(self.hour) * 60 + u64::from(self.minute)) * 60)
    }

    /// Parses `HH:MM`.
    fn parse(text: &str) -> Option<Self> {
        let (hour, minute) = text.split_once(':')?;
        Self::new(two_digits(hour)?, two_digits(minute)?)
    }
}

/// Exactly two decimal digits.
fn two_digits(text: &str) -> Option<u8> {
    match text.as_bytes() {
        &[tens, ones] if tens.is_ascii_digit() && ones.is_ascii_digit() => {
            Some((tens - b'0') * 10 + (ones - b'0'))
        }
        _ => None,
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl BackupConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let at = match non_blank(env, AT) {
            None => DEFAULT_AT,
            Some(text) => TimeOfDay::parse(text).ok_or_else(|| ConfigError::Invalid {
                variable: AT,
                reason: "expected a UTC time of day as HH:MM, such as 03:30".to_owned(),
            })?,
        };
        let keep = match non_blank(env, KEEP) {
            None => DEFAULT_KEEP,
            Some(text) => {
                whole(text)
                    .and_then(NonZeroU32::new)
                    .ok_or_else(|| ConfigError::Invalid {
                        variable: KEEP,
                        reason: format!("expected a whole number from 1 to {}", u32::MAX),
                    })?
            }
        };
        Ok(Self { at, keep })
    }

    /// The section's variables for `polyzing config check`, secrets redacted. Neither is a
    /// secret.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        vec![
            ConfigLine {
                variable: AT,
                value: self.at.to_string(),
            },
            ConfigLine {
                variable: KEEP,
                value: self.keep.to_string(),
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(pairs: &[(&str, &str)]) -> Result<BackupConfig, ConfigError> {
        BackupConfig::from_env(&Env::from_pairs(pairs.iter().copied()))
    }

    #[test]
    fn an_empty_environment_backs_up_at_three_thirty_and_keeps_seven() {
        let config = parsed(&[]).unwrap();
        assert_eq!(config, BackupConfig::default());
        assert_eq!(config.at.to_string(), "03:30");
        assert_eq!(config.at.since_midnight(), Duration::from_secs(12_600));
        assert_eq!(config.keep.get(), 7);
        assert_eq!(parsed(&[(AT, " "), (KEEP, "")]).unwrap(), config);
    }

    #[test]
    fn every_variable_is_read() {
        let config = parsed(&[(AT, "23:59"), (KEEP, "1")]).unwrap();
        assert_eq!(config.at, TimeOfDay::new(23, 59).unwrap());
        assert_eq!(config.at.since_midnight(), Duration::from_secs(86_340));
        assert_eq!(config.keep.get(), 1);
        let midnight = parsed(&[(AT, "00:00"), (KEEP, "4294967295")]).unwrap();
        assert_eq!(midnight.at.since_midnight(), Duration::ZERO);
        assert_eq!(midnight.keep.get(), u32::MAX);
    }

    #[test]
    fn invalid_values_are_refused_naming_their_variable() {
        let cases = [
            (AT, "24:00"),
            (AT, "12:60"),
            (AT, "3:30"),
            (AT, "03:3"),
            (AT, "0330"),
            (AT, "03:30:00"),
            (AT, "-1:30"),
            (AT, "03:30Z"),
            (AT, "+3:30"),
            (KEEP, "0"),
            (KEEP, "-1"),
            (KEEP, "+7"),
            (KEEP, "seven"),
            (KEEP, "4294967296"),
        ];
        for (variable, value) in cases {
            let refused = match parsed(&[(variable, value)]) {
                Err(ConfigError::Invalid { variable, .. }) => Some(variable),
                _ => None,
            };
            assert_eq!(refused, Some(variable), "{variable}={value:?}");
        }
    }

    #[test]
    fn config_check_shows_both_variables_as_they_parse_back() {
        let config = parsed(&[(AT, "07:05"), (KEEP, "3")]).unwrap();
        let shown: Vec<(&str, String)> = config
            .redacted()
            .into_iter()
            .map(|line| (line.variable, line.value))
            .collect();
        assert_eq!(shown, [(AT, "07:05".to_owned()), (KEEP, "3".to_owned())]);
        let again = BackupConfig::from_env(&Env::from_pairs(shown)).unwrap();
        assert_eq!(again, config);
    }
}
