//! `polyzing admin set-password` (from stdin) and `polyzing admin setup-url` (to this terminal
//! only) (A §9).
//!
//! `setup-url` reads the one-time token from `data_dir/setup-token`, which first boot writes, and
//! prints `<POLYZING_PUBLIC_URL or http://127.0.0.1:18080>/setup?token=<token>` to its own stdout.
//! It never contacts the server, so nothing about the link reaches the server's log. The file must
//! be what first boot writes: a regular file, mode 0600 or stricter, holding a token. Once setup is
//! done the file is gone and the command says so.
//!
//! `set-password` reads the Owner's password from stdin, never from a terminal (it would be shown
//! as typed): pipe it in, such as `polyzing admin set-password < password-file`. One trailing
//! newline is dropped, and it needs `MIN_PASSWORD_CHARS` (the setup page's) characters, as the
//! setup page does. It takes the instance lock, so it refuses while `serve` runs, and on a fresh
//! data directory it makes the master key and the database first, as `serve` would, for
//! unattended installs. It creates the Owner, deleting the setup token, or replaces the Owner's
//! password and ends every session. It refuses while migrations are pending.
//!
//! Frozen by U00b3: the signatures below.

use std::io::{self, IsTerminal as _, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use polyzing_app::config::Env;
use polyzing_app::config::core::{CoreConfig, DEFAULT_BIND};
use polyzing_app::keys::{self, KeyOrigin};
use polyzing_app::run::MIN_PASSWORD_CHARS;
use polyzing_app::start::backups::{exists, pending};
use polyzing_core::clock::{Clock as _, SystemClock};
use polyzing_core::crypto::{PasswordHash, SetupToken};
use polyzing_store::auth::{AuditActor, UserStore as _};
use polyzing_store::error::StoreError;
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use secrecy::SecretString;
use url::Url;
use zeroize::Zeroizing;

use super::config::{load, report, say};
use super::migrate::{held, lock};
use crate::cli::Exit;

/// The longest password read from stdin, in bytes.
const MAX_PASSWORD_BYTES: u64 = 1_024;

/// The longest setup token file read: a token is 43 characters and a newline.
const MAX_TOKEN_FILE_BYTES: u64 = 64;

/// Sets the Owner's password, read from stdin.
pub async fn set_password(env: Env) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    if io::stdin().is_terminal() {
        report(
            &"admin set-password reads the password from stdin and would show it as typed; pipe it in, such as: polyzing admin set-password < password-file",
        );
        return Exit::Failure;
    }
    let lock = match lock(&cfg.core.data_dir).await {
        Ok(lock) => lock,
        Err(error) => {
            report(&held(&error));
            return Exit::Failure;
        }
    };
    let outcome = match read_password().await {
        Ok(password) => replace_password(&cfg.core, password).await,
        Err(reason) => Err(reason),
    };
    drop(lock);
    match outcome {
        Ok(Changed::Created) => {
            say("The Owner was created with this password; sign in at the login page.")
        }
        Ok(Changed::Replaced { sessions }) => say(&format!(
            "The Owner's password was replaced; {sessions} session(s) were signed out."
        )),
        Err(reason) => {
            report(&reason);
            Exit::Failure
        }
    }
}

/// What `set-password` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Changed {
    /// There was no Owner: it was created.
    Created,
    /// The Owner's password was replaced and its sessions deleted.
    Replaced {
        /// Sessions deleted.
        sessions: u64,
    },
}

/// Reads the password from stdin and hashes it. The reason it is refused names no part of it.
async fn read_password() -> Result<PasswordHash, String> {
    tokio::task::spawn_blocking(|| {
        let mut bytes = Zeroizing::new(Vec::new());
        io::stdin()
            .lock()
            .take(MAX_PASSWORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("reading the password from stdin: {error}"))?;
        let password = password(&bytes)?;
        PasswordHash::hash(&password).map_err(|error| format!("hashing the password: {error}"))
    })
    .await
    .map_err(|error| format!("reading the password: {error}"))?
}

/// The password in `bytes`, one trailing newline dropped, checked against the setup page's
/// rules.
fn password(bytes: &[u8]) -> Result<SecretString, String> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PASSWORD_BYTES {
        return Err(format!(
            "the password is longer than {MAX_PASSWORD_BYTES} bytes"
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "the password is not UTF-8".to_owned())?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "the password needs at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    Ok(SecretString::from(text.to_owned()))
}

/// Opens the store, making the master key first on a fresh data directory, and sets the
/// Owner's password. The caller holds the instance lock.
async fn replace_password(core: &CoreConfig, password: PasswordHash) -> Result<Changed, String> {
    let data_dir = core.data_dir.clone();
    let origin = tokio::task::spawn_blocking(move || keys::load_or_create(&data_dir))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| format!("the master key: {error}"))?
        .1;
    if origin == KeyOrigin::Created {
        report(&format_args!(
            "created the master key at {}; back it up apart from the database",
            keys::master_key_path(&core.data_dir).display()
        ));
    }
    let database = core.database_path();
    let waiting = pending(&database)
        .await
        .map_err(|error| format!("cannot read the applied migrations: {error}"))?;
    if exists(&database).await.map_err(|error| error.to_string())? && !waiting.is_empty() {
        return Err("migrations are pending; run polyzing migrate first".to_owned());
    }
    let store = SqliteStore::open(&database, Arc::new(SystemClock))
        .await
        .map_err(|error| format!("opening the database: {error}"))?;
    let changed = owner(&store, &password).await;
    let closed = store.close().await;
    let changed = changed.map_err(|error| format!("setting the password: {error}"))?;
    closed.map_err(|error| format!("closing the database: {error}"))?;
    if changed == Changed::Created {
        remove_token(core.setup_token_path()).await;
    }
    Ok(changed)
}

/// Creates the default tenant's Owner with `password`, or replaces its password.
async fn owner(store: &SqliteStore, password: &PasswordHash) -> Result<Changed, StoreError> {
    let now = SystemClock.now();
    let tenant = store.ensure_default_tenant(now).await?;
    match store.owner_credentials(tenant).await? {
        Some(owner) => {
            let sessions = store
                .set_password(tenant, owner.user, password, AuditActor::System, now)
                .await?;
            Ok(Changed::Replaced { sessions })
        }
        None => {
            store
                .create_owner(tenant, password, AuditActor::System, now)
                .await?;
            Ok(Changed::Created)
        }
    }
}

/// Deletes the setup token file once the Owner exists; `/setup` refuses then anyway, so a
/// failure is only reported.
async fn remove_token(path: PathBuf) {
    let removed = tokio::task::spawn_blocking(move || match std::fs::remove_file(&path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", path.display()))
        }
        Ok(()) | Err(_) => Ok(()),
    })
    .await
    .map_err(|error| error.to_string())
    .and_then(|removed| removed);
    if let Err(error) = removed {
        report(&format_args!(
            "the setup token file could not be deleted: {error}"
        ));
    }
}

/// Prints `<PUBLIC_URL or http://127.0.0.1:18080>/setup?token=...` to stdout only.
pub async fn setup_url(env: Env) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    let path = cfg.core.setup_token_path();
    let shown = path.clone();
    let token = tokio::task::spawn_blocking(move || read_token(&path))
        .await
        .map_err(|error| TokenFileError::Unreadable(io::Error::other(error)))
        .and_then(|token| token);
    match token {
        Ok(token) => say(&setup_link(cfg.core.public_url.as_ref(), &token)),
        Err(error) => {
            report(&format_args!("{}: {error}", shown.display()));
            Exit::Failure
        }
    }
}

/// Why there is no setup link.
#[derive(Debug, thiserror::Error)]
enum TokenFileError {
    /// No file: setup is done, or `serve` never started on this data directory.
    #[error(
        "no setup token: setup is done, or polyzing serve has not started on this data directory yet"
    )]
    Missing,
    /// Not what first boot writes.
    #[error(
        "not a setup token file: it must be a regular file of mode 0600 that polyzing serve wrote"
    )]
    Unusable,
    /// It could not be read.
    #[error(transparent)]
    Unreadable(#[from] io::Error),
}

/// The token in the file at `path`, checked as `/setup` checks it. Blocking.
fn read_token(path: &Path) -> Result<SetupToken, TokenFileError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(TokenFileError::Missing);
        }
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() || metadata.mode() & 0o077 != 0 {
        return Err(TokenFileError::Unusable);
    }
    let mut text = Zeroizing::new(String::new());
    std::fs::File::open(path)?
        .take(MAX_TOKEN_FILE_BYTES)
        .read_to_string(&mut text)?;
    SetupToken::parse(text.strip_suffix('\n').unwrap_or(&text))
        .map_err(|_| TokenFileError::Unusable)
}

/// `<public_url or http://127.0.0.1:18080>/setup?token=<token>`. A token is base64url, which a
/// query carries as it is.
fn setup_link(public_url: Option<&Url>, token: &SetupToken) -> Zeroizing<String> {
    let base = public_url.map_or_else(
        || format!("http://{DEFAULT_BIND}"),
        |url| url.as_str().trim_end_matches('/').to_owned(),
    );
    Zeroizing::new(format!("{base}/setup?token={}", token.expose_secret()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn the_link_is_on_the_public_url_or_the_default_bind() {
        let token = SetupToken::parse(TOKEN).unwrap();
        let link = |url: Option<&str>| {
            let url = url.map(|url| Url::parse(url).unwrap());
            setup_link(url.as_ref(), &token).to_string()
        };
        assert_eq!(
            link(None),
            format!("http://127.0.0.1:18080/setup?token={TOKEN}")
        );
        for (public, wanted) in [
            (
                "https://alerts.example.com",
                "https://alerts.example.com/setup",
            ),
            (
                "https://alerts.example.com/",
                "https://alerts.example.com/setup",
            ),
            (
                "https://alerts.example.com/pz/",
                "https://alerts.example.com/pz/setup",
            ),
            ("http://[::1]:18090/pz", "http://[::1]:18090/pz/setup"),
        ] {
            assert_eq!(
                link(Some(public)),
                format!("{wanted}?token={TOKEN}"),
                "{public}"
            );
        }
    }

    #[test]
    fn the_password_drops_one_newline_and_needs_twelve_characters() {
        use secrecy::ExposeSecret as _;

        let read = |bytes: &[u8]| password(bytes).map(|secret| secret.expose_secret().to_owned());
        assert_eq!(read(b"twelve chars").unwrap(), "twelve chars");
        assert_eq!(read(b"twelve chars\n").unwrap(), "twelve chars");
        assert_eq!(read(b"twelve chars\r\n").unwrap(), "twelve chars");
        assert_eq!(read(b"twelve chars\n\n").unwrap(), "twelve chars\n");
        assert_eq!(
            read(
                "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"
                    .as_bytes()
            )
            .unwrap()
            .chars()
            .count(),
            12
        );
        for short in [&b""[..], b"\n", b"eleven char", b"eleven char\n"] {
            let error = password(short).unwrap_err();
            assert!(error.contains("12"), "{error}");
        }
        assert!(password(&[0xff; 20]).is_err());
        let longest = vec![b'a'; 1_024];
        assert!(password(&longest).is_ok());
        let error = password(&[b'a'; 1_025]).unwrap_err();
        assert!(!error.contains("aaaa"), "{error}");
    }
}
