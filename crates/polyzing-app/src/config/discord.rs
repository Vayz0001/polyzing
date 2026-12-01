//! Discord: `POLYZING_DISCORD_PROXY`, the admin-only setting that sends every Discord request to
//! another origin, for tests against the fake Discord (A §7.4).
//!
//! The value is an origin, such as `http://127.0.0.1:18090`: a scheme of http or https, a host
//! and an optional port, and nothing else, so no credential or path can hide in it. Every Discord
//! request then goes to that origin instead of `https://discord.com`, with the same path; it is not
//! a forward proxy. It is the only place plain http reaches Discord. Unset or blank, requests go
//! to `https://discord.com`. The Discord component warns at startup while it is set.
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use polyzing_net::http::DiscordOrigin;

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// The variable naming the replacement origin.
pub const PROXY: &str = "POLYZING_DISCORD_PROXY";

/// Discord. Its `Debug` shows the origin, which holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscordConfig {
    /// Where Discord requests go: `https://discord.com` unless the admin replaced it.
    pub origin: DiscordOrigin,
}

impl Default for DiscordConfig {
    fn default() -> Self {
        Self {
            origin: DiscordOrigin::discord(),
        }
    }
}

impl DiscordConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let value = env.get(PROXY).unwrap_or_default().trim();
        if value.is_empty() {
            return Ok(Self::default());
        }
        let origin = DiscordOrigin::replacement(value).map_err(|error| ConfigError::Invalid {
            variable: PROXY,
            reason: error.to_string(),
        })?;
        Ok(Self { origin })
    }

    /// The section's variables for `polyzing config check`, secrets redacted: the replacement
    /// origin, which holds no secret, and empty when unset.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let value = if self.origin.is_replaced() {
            self.origin.to_string()
        } else {
            String::new()
        };
        vec![ConfigLine {
            variable: PROXY,
            value,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(value: &str) -> Result<DiscordConfig, ConfigError> {
        DiscordConfig::from_env(&Env::from_pairs([(PROXY, value)]))
    }

    #[test]
    fn unset_or_blank_sends_to_discord() {
        let unset = DiscordConfig::from_env(&Env::default()).unwrap();
        assert_eq!(unset.origin, DiscordOrigin::discord());
        for blank in ["", "  ", "\t"] {
            assert_eq!(
                parsed(blank).unwrap().origin,
                DiscordOrigin::discord(),
                "{blank:?}"
            );
        }
    }

    #[test]
    fn an_origin_replaces_discord() {
        let config = parsed(" http://127.0.0.1:18090/ ").unwrap();
        assert!(config.origin.is_replaced());
        assert_eq!(config.origin.to_string(), "http://127.0.0.1:18090");
        assert_eq!(
            parsed("https://discord-proxy.internal")
                .unwrap()
                .origin
                .to_string(),
            "https://discord-proxy.internal"
        );
    }

    #[test]
    fn anything_but_an_origin_is_refused_naming_the_variable_without_echoing_it() {
        for value in [
            "127.0.0.1:18090",
            "socks5://127.0.0.1:1080",
            "http://user:s3cr3t@127.0.0.1:18090",
            "http://127.0.0.1:18090/api",
            "http://127.0.0.1:18090/?token=s3cr3t",
            "http://",
        ] {
            let error = parsed(value).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Invalid {
                        variable: PROXY,
                        ..
                    }
                ),
                "{value:?}: {error:?}"
            );
            let shown = error.to_string();
            assert!(shown.starts_with(PROXY), "{shown}");
            assert!(!shown.contains("s3cr3t"), "{shown}");
        }
    }

    #[test]
    fn config_check_shows_the_replacement_origin_only() {
        assert_eq!(
            parsed("http://127.0.0.1:18090").unwrap().redacted(),
            [ConfigLine {
                variable: PROXY,
                value: "http://127.0.0.1:18090".to_owned(),
            }]
        );
        assert_eq!(
            DiscordConfig::default().redacted(),
            [ConfigLine {
                variable: PROXY,
                value: String::new(),
            }]
        );
    }
}
