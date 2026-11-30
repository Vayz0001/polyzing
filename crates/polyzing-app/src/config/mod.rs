//! Configuration from the environment only (A §14).
//!
//! [`Env`] is the process environment's `POLYZING_*` variables, read once at the edge.
//! [`Config::from_env`] parses the core section, which every component reads, and every built
//! section, once, into typed values; a section whose module's `BUILT` is false is `None` and
//! never parsed, so a section whose unit has not filled it yet never runs. An invalid value aborts
//! startup with a [`ConfigError`] naming its variable, and `polyzing config check` prints
//! [`Config::redacted`].
//!
//! Values never reach logs: [`Env`]'s `Debug` prints variable names only, and every section's
//! `Debug` must keep its secrets and URLs out, as RPC URLs can carry keys.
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
use std::fmt;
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

/// The `POLYZING_*` variables of the environment, read once. Its `Debug` shows names only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Env {
    vars: BTreeMap<String, String>,
}

/// What [`Env`]'s `Debug` prints in place of every value.
const REDACTED: &str = "<redacted>";

impl fmt::Debug for Env {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.vars.keys().map(|name| (name, REDACTED)))
            .finish()
    }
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

/// The configuration: the core section and every built section, parsed once.
#[derive(Clone, Debug)]
pub struct Config {
    /// The core section: data directory, bind address, public URL, roles, admin password file
    /// and log filter.
    pub core: CoreConfig,
    /// Tenant limits and the instance capacity; `None` while not built, and every tenant then
    /// gets `Limits::default()`.
    pub limits: Option<LimitsConfig>,
    /// The backup schedule; `None` while not built.
    pub backup: Option<BackupConfig>,
    /// Webhook egress; `None` while not built.
    pub webhooks: Option<WebhooksConfig>,
    /// Discord; `None` while not built.
    pub discord: Option<DiscordConfig>,
    /// The Discord bot; `None` while not built.
    pub discord_bot: Option<DiscordBotConfig>,
    /// Retention; `None` while not built.
    pub retention: Option<RetentionConfig>,
    /// The Polymarket sources; `None` while not built.
    pub sources: Option<SourcesConfig>,
}

/// `parse(env)` when its section is `built`, `None` otherwise.
fn section<T>(
    built: bool,
    env: &Env,
    parse: fn(&Env) -> Result<T, ConfigError>,
) -> Result<Option<T>, ConfigError> {
    if built {
        parse(env).map(Some)
    } else {
        Ok(None)
    }
}

impl Config {
    /// Parses the core section and every built section of `env`.
    ///
    /// # Errors
    ///
    /// The first section's [`ConfigError`], naming its variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        Ok(Self {
            core: CoreConfig::from_env(env)?,
            limits: section(limits::BUILT, env, LimitsConfig::from_env)?,
            backup: section(backup::BUILT, env, BackupConfig::from_env)?,
            webhooks: section(webhooks::BUILT, env, WebhooksConfig::from_env)?,
            discord: section(discord::BUILT, env, DiscordConfig::from_env)?,
            discord_bot: section(discord_bot::BUILT, env, DiscordBotConfig::from_env)?,
            retention: section(retention::BUILT, env, RetentionConfig::from_env)?,
            sources: section(sources::BUILT, env, SourcesConfig::from_env)?,
        })
    }

    /// Every variable of the core section and of each built section, secrets redacted, for
    /// `polyzing config check`.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let mut lines = self.core.redacted();
        let built = [
            self.limits.as_ref().map(LimitsConfig::redacted),
            self.backup.as_ref().map(BackupConfig::redacted),
            self.webhooks.as_ref().map(WebhooksConfig::redacted),
            self.discord.as_ref().map(DiscordConfig::redacted),
            self.discord_bot.as_ref().map(DiscordBotConfig::redacted),
            self.retention.as_ref().map(RetentionConfig::redacted),
            self.sources.as_ref().map(SourcesConfig::redacted),
        ];
        lines.extend(built.into_iter().flatten().flatten());
        lines
    }
}
