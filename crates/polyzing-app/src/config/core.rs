//! The core section: `POLYZING_DATA_DIR` (default `./data`), `POLYZING_BIND` (default
//! `127.0.0.1:18080`), `POLYZING_PUBLIC_URL`, `POLYZING_ROLES` (default `all`),
//! `POLYZING_ADMIN_PASSWORD_FILE` and `POLYZING_LOG` (A §14). Every component reads it, so it
//! has no `BUILT` flag.
//!
//! The files PolyZing keeps in the data directory are named here, so the server and the CLI agree
//! on them: the database, the setup token, the instance lock (`crate::lock`) and the master key
//! (`crate::keys`).
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::net::SocketAddr;
use std::path::PathBuf;

use tracing_subscriber::EnvFilter;
use url::Url;

use super::{ConfigError, ConfigLine, Env};
use crate::start::Role;

/// The data directory's variable.
pub const DATA_DIR: &str = "POLYZING_DATA_DIR";
/// The listen address's variable.
pub const BIND: &str = "POLYZING_BIND";
/// The public URL's variable.
pub const PUBLIC_URL: &str = "POLYZING_PUBLIC_URL";
/// The roles' variable.
pub const ROLES: &str = "POLYZING_ROLES";
/// The variable naming the file that holds the Owner's first password.
pub const ADMIN_PASSWORD_FILE: &str = "POLYZING_ADMIN_PASSWORD_FILE";
/// The log filter's variable.
pub const LOG: &str = "POLYZING_LOG";

/// The data directory when `POLYZING_DATA_DIR` is unset.
pub const DEFAULT_DATA_DIR: &str = "./data";
/// The listen address when `POLYZING_BIND` is unset (A §9).
pub const DEFAULT_BIND: &str = "127.0.0.1:18080";
/// The log filter when `POLYZING_LOG` is unset.
pub const DEFAULT_LOG: &str = "info";

/// The database file in the data directory.
pub const DATABASE_FILE: &str = "polyzing.db";
/// The one-time setup token's file in the data directory (A §9).
pub const SETUP_TOKEN_FILE: &str = "setup-token";

/// The core section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreConfig {
    /// Where the database, the master key, the instance lock and the setup token live.
    pub data_dir: PathBuf,
    /// The address the web server listens on; port 0 picks a free one.
    pub bind: SocketAddr,
    /// The address users reach the instance at: an http or https URL without credentials, query
    /// or fragment.
    pub public_url: Option<Url>,
    /// The roles this process runs, each once, in [`Role::ALL`] order. This version runs every
    /// role in one process, so it is always all of them.
    pub roles: Vec<Role>,
    /// A file holding the Owner's first password, for installs without the setup link. Only its
    /// path is kept; the file is read once, at the first start without an Owner.
    pub admin_password_file: Option<PathBuf>,
    /// The `tracing` filter of the logs, in `EnvFilter` syntax.
    pub log: String,
}

impl CoreConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let data_dir = match env.get(DATA_DIR) {
            None => PathBuf::from(DEFAULT_DATA_DIR),
            Some("") => return Err(invalid(DATA_DIR, "must not be empty")),
            Some(dir) => PathBuf::from(dir),
        };
        let bind = env.get(BIND).unwrap_or(DEFAULT_BIND).parse().map_err(|_| {
            invalid(
                BIND,
                "expected an address and a port, such as 127.0.0.1:18080",
            )
        })?;
        let public_url = match env.get(PUBLIC_URL) {
            None | Some("") => None,
            Some(text) => Some(public_url(text)?),
        };
        let roles = roles(env.get(ROLES).unwrap_or("all"))?;
        let admin_password_file = match env.get(ADMIN_PASSWORD_FILE) {
            None => None,
            Some("") => return Err(invalid(ADMIN_PASSWORD_FILE, "must not be empty")),
            Some(path) => Some(PathBuf::from(path)),
        };
        let log = env.get(LOG).unwrap_or(DEFAULT_LOG).to_owned();
        EnvFilter::try_new(&log)
            .map_err(|error| invalid(LOG, &format!("not a log filter: {error}")))?;
        Ok(Self {
            data_dir,
            bind,
            public_url,
            roles,
            admin_password_file,
            log,
        })
    }

    /// The section's variables for `polyzing config check`, secrets redacted. None of them is a
    /// secret: the password file's path is shown, never its contents.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let path = |path: &Option<PathBuf>| {
            path.as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default()
        };
        let roles: Vec<&str> = self.roles.iter().map(|role| role.as_str()).collect();
        vec![
            ConfigLine {
                variable: DATA_DIR,
                value: self.data_dir.display().to_string(),
            },
            ConfigLine {
                variable: BIND,
                value: self.bind.to_string(),
            },
            ConfigLine {
                variable: PUBLIC_URL,
                value: self
                    .public_url
                    .as_ref()
                    .map(Url::to_string)
                    .unwrap_or_default(),
            },
            ConfigLine {
                variable: ROLES,
                value: roles.join(","),
            },
            ConfigLine {
                variable: ADMIN_PASSWORD_FILE,
                value: path(&self.admin_password_file),
            },
            ConfigLine {
                variable: LOG,
                value: self.log.clone(),
            },
        ]
    }

    /// The database file: `data_dir/polyzing.db`.
    #[must_use]
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join(DATABASE_FILE)
    }

    /// The setup token's file: `data_dir/setup-token`.
    #[must_use]
    pub fn setup_token_path(&self) -> PathBuf {
        self.data_dir.join(SETUP_TOKEN_FILE)
    }
}

fn invalid(variable: &'static str, reason: &str) -> ConfigError {
    ConfigError::Invalid {
        variable,
        reason: reason.to_owned(),
    }
}

/// An http or https URL with a host and no credentials, query or fragment.
fn public_url(text: &str) -> Result<Url, ConfigError> {
    let url =
        Url::parse(text).map_err(|error| invalid(PUBLIC_URL, &format!("not a URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(invalid(
            PUBLIC_URL,
            "expected an http or https URL with a host",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        // The reason never echoes the value: it held a credential.
        return Err(invalid(
            PUBLIC_URL,
            "must not carry a user name or password",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid(PUBLIC_URL, "must not have a query or a fragment"));
    }
    Ok(url)
}

/// `all`, or role names separated by commas, which must name every role: this version runs
/// them in one process (A §2).
fn roles(text: &str) -> Result<Vec<Role>, ConfigError> {
    if text.trim() == "all" {
        return Ok(Role::ALL.to_vec());
    }
    let mut named = Vec::new();
    for name in text.split(',').map(str::trim) {
        let role: Role = name.parse().map_err(|_| {
            invalid(
                ROLES,
                &format!("{name:?} is not all, ingest, web or delivery"),
            )
        })?;
        if !named.contains(&role) {
            named.push(role);
        }
    }
    if Role::ALL.iter().any(|role| !named.contains(role)) {
        return Err(invalid(
            ROLES,
            "this version runs every role in one process; set all",
        ));
    }
    Ok(Role::ALL.to_vec())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn parsed(pairs: &[(&str, &str)]) -> Result<CoreConfig, ConfigError> {
        CoreConfig::from_env(&Env::from_pairs(pairs.iter().copied()))
    }

    fn refused(pairs: &[(&str, &str)]) -> Option<&'static str> {
        match parsed(pairs) {
            Err(ConfigError::Invalid { variable, .. }) => Some(variable),
            _ => None,
        }
    }

    #[test]
    fn an_empty_environment_takes_the_defaults() {
        let config = parsed(&[]).unwrap();
        assert_eq!(config.data_dir, PathBuf::from("./data"));
        assert_eq!(
            config.bind,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18_080)
        );
        assert_eq!(config.public_url, None);
        assert_eq!(config.roles, Role::ALL);
        assert_eq!(config.admin_password_file, None);
        assert_eq!(config.log, "info");
        assert_eq!(config.database_path(), PathBuf::from("./data/polyzing.db"));
        assert_eq!(
            config.setup_token_path(),
            PathBuf::from("./data/setup-token")
        );
    }

    #[test]
    fn every_variable_is_read() {
        let config = parsed(&[
            (DATA_DIR, "/var/lib/polyzing"),
            (BIND, "[::1]:0"),
            (PUBLIC_URL, "https://alerts.example.com/"),
            (ROLES, "delivery, web,ingest,web"),
            (ADMIN_PASSWORD_FILE, "/run/secrets/admin"),
            (LOG, "warn,polyzing_engine=debug"),
        ])
        .unwrap();
        assert_eq!(config.data_dir, PathBuf::from("/var/lib/polyzing"));
        assert_eq!(config.bind.port(), 0);
        assert!(config.bind.is_ipv6());
        assert_eq!(
            config.public_url.as_ref().map(Url::as_str),
            Some("https://alerts.example.com/")
        );
        assert_eq!(config.roles, Role::ALL);
        assert_eq!(
            config.admin_password_file,
            Some(PathBuf::from("/run/secrets/admin"))
        );
        assert_eq!(config.log, "warn,polyzing_engine=debug");
        assert_eq!(parsed(&[(PUBLIC_URL, "")]).unwrap().public_url, None);
    }

    #[test]
    fn invalid_values_are_refused_naming_their_variable() {
        let cases: &[(&str, &str)] = &[
            (DATA_DIR, ""),
            (BIND, ""),
            (BIND, "localhost:18080"),
            (BIND, "127.0.0.1"),
            (BIND, "127.0.0.1:65536"),
            (BIND, "127.0.0.1:-1"),
            (PUBLIC_URL, "alerts.example.com"),
            (PUBLIC_URL, "ftp://alerts.example.com/"),
            (PUBLIC_URL, "https://user:pw@alerts.example.com/"),
            (PUBLIC_URL, "https://alerts.example.com/?a=1"),
            (PUBLIC_URL, "https://alerts.example.com/#top"),
            (ROLES, ""),
            (ROLES, "All"),
            (ROLES, "web"),
            (ROLES, "ingest,web"),
            (ROLES, "all,web"),
            (ADMIN_PASSWORD_FILE, ""),
            (LOG, "info,=[="),
        ];
        for &(variable, value) in cases {
            assert_eq!(
                refused(&[(variable, value)]),
                Some(variable),
                "{variable}={value:?}"
            );
        }
    }

    #[test]
    fn a_refused_public_url_never_echoes_its_credentials() {
        let error = parsed(&[(PUBLIC_URL, "https://user:s3cr3t@alerts.example.com/")]).unwrap_err();
        assert!(!error.to_string().contains("s3cr3t"), "{error}");
    }

    #[test]
    fn config_check_shows_every_variable() {
        let config = parsed(&[
            (PUBLIC_URL, "http://127.0.0.1:18080/"),
            (ADMIN_PASSWORD_FILE, "/run/secrets/admin"),
        ])
        .unwrap();
        let shown: Vec<(&str, String)> = config
            .redacted()
            .into_iter()
            .map(|line| (line.variable, line.value))
            .collect();
        assert_eq!(
            shown,
            [
                (DATA_DIR, "./data".to_owned()),
                (BIND, "127.0.0.1:18080".to_owned()),
                (PUBLIC_URL, "http://127.0.0.1:18080/".to_owned()),
                (ROLES, "ingest,web,delivery".to_owned()),
                (ADMIN_PASSWORD_FILE, "/run/secrets/admin".to_owned()),
                (LOG, "info".to_owned()),
            ]
        );
    }
}
