//! Configuration from the environment only (A §14).
//!
//! [`Env`] is the process environment's `POLYZING_*` variables, read once at the edge.
//! [`Config`] holds the core section, which every component reads, and that environment; every
//! other section belongs to its component and is parsed from [`Env`] by `run_with` before any
//! component starts, and only while the module's `BUILT` is true, so a section whose unit has not
//! filled it yet is never parsed. An invalid value aborts startup with a [`ConfigError`] naming
//! its variable, and `polyzing config check` prints [`Config::redacted`].
//!
//! Filled by U00b3 except the sections, which their units fill: `core` (U25a), `limits` and
//! `backup` (U25b), `webhooks` (U16), `discord` (U17), `discord_bot` (U17b), `retention` (U24)
//! and `sources` (U45).

pub mod backup;
pub mod core;
pub mod discord;
pub mod discord_bot;
pub mod limits;
pub mod retention;
pub mod sources;
pub mod webhooks;

use std::collections::BTreeMap;
use std::io;

use self::backup::BackupConfig;
use self::core::CoreConfig;
use self::discord::DiscordConfig;
use self::discord_bot::DiscordBotConfig;
use self::limits::LimitsConfig;
use self::retention::RetentionConfig;
use self::sources::SourcesConfig;
use self::webhooks::WebhooksConfig;

/// The prefix of every PolyZing variable.
pub const PREFIX: &str = "POLYZING_";

/// The `POLYZING_*` variables of the environment, read once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Env {
    vars: BTreeMap<String, String>,
}

impl Env {
    /// The process environment's `POLYZING_*` variables. Other variables are left out.
    ///
    /// # Errors
    ///
    /// [`ConfigError::NotUnicode`] for a `POLYZING_*` variable whose value is not UTF-8.
    pub fn from_process() -> Result<Self, ConfigError> {
        let mut vars = BTreeMap::new();
        for (name, value) in std::env::vars_os() {
            let name = name.to_string_lossy();
            if !name.starts_with(PREFIX) {
                continue;
            }
            let value = value.into_string().map_err(|_| ConfigError::NotUnicode {
                variable: name.clone().into_owned(),
            })?;
            vars.insert(name.into_owned(), value);
        }
        Ok(Self { vars })
    }

    /// An environment of exactly `pairs`, for tests and in-process runs.
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            vars: pairs
                .into_iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
        }
    }

    /// The value of `name`, if it is set. An empty value is set.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }
}

/// Why the configuration was refused. Every variant names the variable.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The variable's value is invalid.
    #[error("{variable}: {reason}")]
    Invalid {
        /// The variable.
        variable: &'static str,
        /// What is wrong, without echoing a secret.
        reason: String,
    },
    /// The file a `*_FILE` variable names could not be read.
    #[error("{variable}: cannot read the file: {source}")]
    Unreadable {
        /// The variable.
        variable: &'static str,
        /// The read error.
        #[source]
        source: io::Error,
    },
    /// A `POLYZING_*` variable whose value is not UTF-8.
    #[error("{variable}: the value is not UTF-8")]
    NotUnicode {
        /// The variable.
        variable: String,
    },
}

/// One variable as `polyzing config check` prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigLine {
    /// The variable.
    pub variable: &'static str,
    /// Its effective value, a secret shown only as set or unset.
    pub value: String,
}

/// The configuration: the core section and the environment the other sections parse from.
#[derive(Clone, Debug)]
pub struct Config {
    /// The core section: data directory, bind address, public URL, roles, admin password file
    /// and log filter.
    pub core: CoreConfig,
    /// The environment, for the sections of built components.
    pub env: Env,
}

impl Config {
    /// Parses the core section of `env` and keeps `env` for the other sections.
    ///
    /// # Errors
    ///
    /// The core section's [`ConfigError`].
    pub fn from_env(env: Env) -> Result<Self, ConfigError> {
        Ok(Self {
            core: CoreConfig::from_env(&env)?,
            env,
        })
    }

    /// Every variable of the core section and of each built section, secrets redacted, for
    /// `polyzing config check`.
    ///
    /// # Errors
    ///
    /// The first section's [`ConfigError`].
    pub fn redacted(&self) -> Result<Vec<ConfigLine>, ConfigError> {
        let env = &self.env;
        let mut lines = self.core.redacted();
        if limits::BUILT {
            lines.extend(LimitsConfig::from_env(env)?.redacted());
        }
        if backup::BUILT {
            lines.extend(BackupConfig::from_env(env)?.redacted());
        }
        if webhooks::BUILT {
            lines.extend(WebhooksConfig::from_env(env)?.redacted());
        }
        if discord::BUILT {
            lines.extend(DiscordConfig::from_env(env)?.redacted());
        }
        if discord_bot::BUILT {
            lines.extend(DiscordBotConfig::from_env(env)?.redacted());
        }
        if retention::BUILT {
            lines.extend(RetentionConfig::from_env(env)?.redacted());
        }
        if sources::BUILT {
            lines.extend(SourcesConfig::from_env(env)?.redacted());
        }
        Ok(lines)
    }
}
