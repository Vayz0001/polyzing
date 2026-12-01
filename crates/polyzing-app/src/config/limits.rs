//! Tenant limits: `POLYZING_LIMIT_*`, the `Limits` every tenant gets on self-host (A §6.5, §11).
//! `run_with` gives every tenant the limits parsed here.
//!
//! A count is `unlimited` or a whole number, 0 included (0 turns the resource off). An unset or
//! blank variable keeps its default: unlimited, except `POLYZING_LIMIT_ANY_RULES` (200) and
//! `POLYZING_LIMIT_DETECTORS_PER_TOKEN` (16). `POLYZING_LIMIT_DESTINATION_KINDS` is `all` or a
//! comma-separated list of kinds by their API names. The API rate and burst are whole numbers
//! from 1. No value is a secret.
//!
//! Retention periods are `POLYZING_RETENTION_*` (`super::retention`), so this section keeps
//! the default ones. The instance-wide cap on `any` rules (A §6.5) has no variable yet: nothing
//! reads one.
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::num::NonZeroU32;

use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{ApiRate, Cap, DestinationKinds, Limits};

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// `Limits::rules`.
pub const RULES: &str = "POLYZING_LIMIT_RULES";
/// `Limits::any_rules`.
pub const ANY_RULES: &str = "POLYZING_LIMIT_ANY_RULES";
/// `Limits::wallets`.
pub const WALLETS: &str = "POLYZING_LIMIT_WALLETS";
/// `Limits::markets`.
pub const MARKETS: &str = "POLYZING_LIMIT_MARKETS";
/// `Limits::book_tokens`.
pub const BOOK_TOKENS: &str = "POLYZING_LIMIT_BOOK_TOKENS";
/// `Limits::detectors_per_token`.
pub const DETECTORS_PER_TOKEN: &str = "POLYZING_LIMIT_DETECTORS_PER_TOKEN";
/// `Limits::destinations`.
pub const DESTINATIONS: &str = "POLYZING_LIMIT_DESTINATIONS";
/// `Limits::destination_kinds`.
pub const DESTINATION_KINDS: &str = "POLYZING_LIMIT_DESTINATION_KINDS";
/// `Limits::sources`.
pub const SOURCES: &str = "POLYZING_LIMIT_SOURCES";
/// `Limits::members`.
pub const MEMBERS: &str = "POLYZING_LIMIT_MEMBERS";
/// `Limits::deliveries_per_day`.
pub const DELIVERIES_PER_DAY: &str = "POLYZING_LIMIT_DELIVERIES_PER_DAY";
/// `Limits::api_rate`'s requests per second.
pub const API_RATE: &str = "POLYZING_LIMIT_API_RATE";
/// `Limits::api_rate`'s burst.
pub const API_BURST: &str = "POLYZING_LIMIT_API_BURST";

/// What a count variable holds for no limit.
const UNLIMITED: &str = "unlimited";

/// What `POLYZING_LIMIT_DESTINATION_KINDS` holds for every kind.
const ALL_KINDS: &str = "all";

/// Every destination kind by its API name, which is its serde name.
const KINDS: [(DestinationKind, &str); 3] = [
    (DestinationKind::Webhook, "webhook"),
    (DestinationKind::DiscordWebhook, "discord_webhook"),
    (DestinationKind::DiscordBotChannel, "discord_bot_channel"),
];

/// Tenant limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitsConfig {
    /// The limits every tenant gets.
    pub limits: Limits,
}

/// A count variable and where its value goes.
type CapField = (&'static str, fn(&mut Limits) -> &mut Cap);

/// Every count variable, in `config check` order.
const CAPS: [CapField; 10] = [
    (RULES, |limits| &mut limits.rules),
    (ANY_RULES, |limits| &mut limits.any_rules),
    (WALLETS, |limits| &mut limits.wallets),
    (MARKETS, |limits| &mut limits.markets),
    (BOOK_TOKENS, |limits| &mut limits.book_tokens),
    (DETECTORS_PER_TOKEN, |limits| {
        &mut limits.detectors_per_token
    }),
    (DESTINATIONS, |limits| &mut limits.destinations),
    (SOURCES, |limits| &mut limits.sources),
    (MEMBERS, |limits| &mut limits.members),
    (DELIVERIES_PER_DAY, |limits| &mut limits.deliveries_per_day),
];

impl LimitsConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let mut limits = Limits::default();
        for (variable, field) in CAPS {
            if let Some(text) = non_blank(env, variable) {
                *field(&mut limits) = cap(variable, text)?;
            }
        }
        if let Some(text) = non_blank(env, DESTINATION_KINDS) {
            limits.destination_kinds = kinds(text)?;
        }
        if let Some(text) = non_blank(env, API_RATE) {
            limits.api_rate.per_second = positive(API_RATE, text)?;
        }
        if let Some(text) = non_blank(env, API_BURST) {
            limits.api_rate.burst = positive(API_BURST, text)?;
        }
        Ok(Self { limits })
    }

    /// The section's variables for `polyzing config check`, secrets redacted. None of them is a
    /// secret.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let mut limits = self.limits.clone();
        let mut lines: Vec<ConfigLine> = CAPS
            .iter()
            .map(|&(variable, field)| ConfigLine {
                variable,
                value: match *field(&mut limits) {
                    Cap::Unlimited => UNLIMITED.to_owned(),
                    Cap::AtMost(max) => max.to_string(),
                },
            })
            .collect();
        let kinds: Vec<&str> = KINDS
            .iter()
            .filter(|(kind, _)| self.limits.destination_kinds.allows(*kind))
            .map(|&(_, name)| name)
            .collect();
        let ApiRate { per_second, burst } = &self.limits.api_rate;
        lines.extend([
            ConfigLine {
                variable: DESTINATION_KINDS,
                value: kinds.join(","),
            },
            ConfigLine {
                variable: API_RATE,
                value: per_second.to_string(),
            },
            ConfigLine {
                variable: API_BURST,
                value: burst.to_string(),
            },
        ]);
        lines
    }
}

/// The value of `variable`, trimmed, unless it is unset or blank.
pub(super) fn non_blank<'e>(env: &'e Env, variable: &str) -> Option<&'e str> {
    env.get(variable)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn invalid(variable: &'static str, reason: &str) -> ConfigError {
    ConfigError::Invalid {
        variable,
        reason: reason.to_owned(),
    }
}

/// Plain decimal digits as a `u32`; no sign, no spaces inside.
pub(super) fn whole(text: &str) -> Option<u32> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

fn cap(variable: &'static str, text: &str) -> Result<Cap, ConfigError> {
    if text == UNLIMITED {
        return Ok(Cap::Unlimited);
    }
    whole(text).map(Cap::AtMost).ok_or_else(|| {
        invalid(
            variable,
            &format!("expected {UNLIMITED} or a whole number up to {}", u32::MAX),
        )
    })
}

fn positive(variable: &'static str, text: &str) -> Result<NonZeroU32, ConfigError> {
    whole(text).and_then(NonZeroU32::new).ok_or_else(|| {
        invalid(
            variable,
            &format!("expected a whole number from 1 to {}", u32::MAX),
        )
    })
}

/// `all`, or kinds by name separated by commas; a kind named twice counts once.
fn kinds(text: &str) -> Result<DestinationKinds, ConfigError> {
    if text == ALL_KINDS {
        return Ok(DestinationKinds::all());
    }
    text.split(',')
        .map(str::trim)
        .try_fold(DestinationKinds::none(), |allowed, name| {
            let kind = KINDS
                .iter()
                .find(|&&(_, known)| known == name)
                .map(|&(kind, _)| kind)
                .ok_or_else(|| {
                    let known: Vec<&str> = KINDS.iter().map(|&(_, known)| known).collect();
                    invalid(
                        DESTINATION_KINDS,
                        &format!("{name:?} is not {ALL_KINDS} or one of {}", known.join(", ")),
                    )
                })?;
            Ok(allowed.with(kind))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(pairs: &[(&str, &str)]) -> Result<Limits, ConfigError> {
        LimitsConfig::from_env(&Env::from_pairs(pairs.iter().copied())).map(|config| config.limits)
    }

    fn refused(pairs: &[(&str, &str)]) -> Option<&'static str> {
        match parsed(pairs) {
            Err(ConfigError::Invalid { variable, .. }) => Some(variable),
            _ => None,
        }
    }

    #[test]
    fn an_empty_environment_gives_the_self_host_defaults() {
        assert_eq!(parsed(&[]).unwrap(), Limits::default());
        let blank: Vec<(&str, &str)> = CAPS
            .iter()
            .map(|&(variable, _)| (variable, "  "))
            .chain([(DESTINATION_KINDS, ""), (API_RATE, ""), (API_BURST, " ")])
            .collect();
        assert_eq!(parsed(&blank).unwrap(), Limits::default());
    }

    #[test]
    fn every_variable_is_read() {
        let limits = parsed(&[
            (RULES, "10"),
            (ANY_RULES, "unlimited"),
            (WALLETS, "0"),
            (MARKETS, "4294967295"),
            (BOOK_TOKENS, " 7 "),
            (DETECTORS_PER_TOKEN, "1"),
            (DESTINATIONS, "3"),
            (SOURCES, "2"),
            (MEMBERS, "1"),
            (DELIVERIES_PER_DAY, "1000"),
            (DESTINATION_KINDS, "discord_webhook, webhook,webhook"),
            (API_RATE, "1"),
            (API_BURST, "4294967295"),
        ])
        .unwrap();
        assert_eq!(limits.rules, Cap::AtMost(10));
        assert_eq!(limits.any_rules, Cap::Unlimited);
        assert_eq!(limits.wallets, Cap::AtMost(0));
        assert_eq!(limits.markets, Cap::AtMost(u32::MAX));
        assert_eq!(limits.book_tokens, Cap::AtMost(7));
        assert_eq!(limits.detectors_per_token, Cap::AtMost(1));
        assert_eq!(limits.destinations, Cap::AtMost(3));
        assert_eq!(limits.sources, Cap::AtMost(2));
        assert_eq!(limits.members, Cap::AtMost(1));
        assert_eq!(limits.deliveries_per_day, Cap::AtMost(1000));
        let kinds = limits.destination_kinds;
        assert!(kinds.allows(DestinationKind::Webhook));
        assert!(kinds.allows(DestinationKind::DiscordWebhook));
        assert!(!kinds.allows(DestinationKind::DiscordBotChannel));
        assert_eq!(limits.api_rate.per_second.get(), 1);
        assert_eq!(limits.api_rate.burst.get(), u32::MAX);
        assert_eq!(limits.retention, Limits::default().retention);
    }

    #[test]
    fn invalid_values_are_refused_naming_their_variable() {
        let mut cases: Vec<(&str, &str)> = Vec::new();
        for &(variable, _) in &CAPS {
            for bad in [
                "-1",
                "+1",
                "1.5",
                "1e3",
                "4294967296",
                "Unlimited",
                "none",
                "1 2",
            ] {
                cases.push((variable, bad));
            }
        }
        cases.extend([
            (DESTINATION_KINDS, "fax"),
            (DESTINATION_KINDS, "All"),
            (DESTINATION_KINDS, "webhook,"),
            (DESTINATION_KINDS, "all,webhook"),
            (DESTINATION_KINDS, "Webhook"),
            (API_RATE, "0"),
            (API_RATE, "-5"),
            (API_RATE, "unlimited"),
            (API_BURST, "0"),
            (API_BURST, "4294967296"),
        ]);
        for (variable, value) in cases {
            assert_eq!(
                refused(&[(variable, value)]),
                Some(variable),
                "{variable}={value:?}"
            );
        }
    }

    #[test]
    fn the_kind_names_are_the_api_names() {
        for (kind, name) in KINDS {
            assert_eq!(serde_json::to_value(kind).unwrap(), name);
        }
    }

    #[test]
    fn config_check_shows_every_variable_as_it_parses_back() {
        let config = LimitsConfig::from_env(&Env::from_pairs([
            (RULES, "10"),
            (DESTINATION_KINDS, "webhook"),
            (API_BURST, "7"),
        ]))
        .unwrap();
        let shown: Vec<(&str, String)> = config
            .redacted()
            .into_iter()
            .map(|line| (line.variable, line.value))
            .collect();
        assert_eq!(
            shown,
            [
                (RULES, "10".to_owned()),
                (ANY_RULES, "200".to_owned()),
                (WALLETS, "unlimited".to_owned()),
                (MARKETS, "unlimited".to_owned()),
                (BOOK_TOKENS, "unlimited".to_owned()),
                (DETECTORS_PER_TOKEN, "16".to_owned()),
                (DESTINATIONS, "unlimited".to_owned()),
                (SOURCES, "unlimited".to_owned()),
                (MEMBERS, "unlimited".to_owned()),
                (DELIVERIES_PER_DAY, "unlimited".to_owned()),
                (DESTINATION_KINDS, "webhook".to_owned()),
                (API_RATE, "50".to_owned()),
                (API_BURST, "7".to_owned()),
            ]
        );
        let again = LimitsConfig::from_env(&Env::from_pairs(
            config
                .redacted()
                .into_iter()
                .map(|line| (line.variable, line.value)),
        ))
        .unwrap();
        assert_eq!(again, config);
    }
}
