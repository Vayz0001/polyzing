//! First-boot setup: `/setup` requires the one-time token from `data_dir/setup-token`, sets the
//! Owner's password and deletes the token (A §9).
//!
//! The link is `/setup?token=<token>`, as `polyzing admin setup-url` prints it. Every request
//! reads the token from its file (written 0600 at first boot) and compares it in constant time;
//! the token is never logged, only the file's path. Setup works once: when the Owner exists it is
//! refused, and the token file is deleted as soon as the Owner is created. The form posts the
//! token back in its body, and a cross-site post is refused by `crate::csrf::check_origin`.
//! After setup the browser goes to the login page.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::io;
use std::path::Path;

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, LOCATION};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use polyzing_core::crypto::{PasswordHash, SetupToken, Verdict};
use polyzing_core::ids::TenantId;
use polyzing_store::auth::{AuditAction, AuditActor, AuditEntry, AuditTarget};
use polyzing_store::error::StoreError;
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::auth::{audit, default_tenant, form_fields};
use crate::csrf;
use crate::ctx::{AppCtx, WebStore};
use crate::pages::login::page;

/// The fewest characters the Owner's password may have.
pub const MIN_PASSWORD_CHARS: usize = 12;

/// This module's routes:
/// - `GET /setup`
/// - `POST /setup`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/setup", get(show::<S>).post(submit::<S>))
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage<'a> {
    /// The token the form posts back; without one the page only says why setup is refused.
    token: Option<&'a str>,
    message: Option<&'a str>,
    min_chars: usize,
}

impl<'a> SetupPage<'a> {
    const fn form(token: &'a str, message: Option<&'a str>) -> Self {
        Self {
            token: Some(token),
            message,
            min_chars: MIN_PASSWORD_CHARS,
        }
    }
}

/// Why setup was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// A form with fields other than the setup form's: 400.
    Malformed,
    /// No token, a wrong one, or no usable token file: 403.
    BadToken,
    /// The Owner exists: 403.
    Done,
    /// The store could not be read, or the password could not be hashed: 503.
    Unavailable,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Malformed => (StatusCode::BAD_REQUEST, "The setup form was malformed."),
            Self::BadToken => (
                StatusCode::FORBIDDEN,
                "This page needs the setup link that polyzing admin setup-url prints on the server.",
            ),
            Self::Done => (StatusCode::FORBIDDEN, "PolyZing is set up already."),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "PolyZing cannot finish setup right now. Try again shortly.",
            ),
        };
        page(
            status,
            &SetupPage {
                token: None,
                message: Some(message),
                min_chars: MIN_PASSWORD_CHARS,
            },
        )
    }
}

/// `GET /setup?token=...`: the password form, when the token is the one in the file.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, uri: Uri) -> Response {
    let Some(token) = query_token(uri.query()) else {
        return Refusal::BadToken.into_response();
    };
    match admit(&ctx, &token).await {
        Ok(_) => page(StatusCode::OK, &SetupPage::form(&token, None)),
        Err(refusal) => refusal.into_response(),
    }
}

/// The non-empty `token` of a query that has no other parameter.
fn query_token(query: Option<&str>) -> Option<Zeroizing<String>> {
    let [token] = form_fields(query?.as_bytes(), ["token"])?;
    token.filter(|token| !token.is_empty())
}

/// `POST /setup`: creates the Owner with the posted password and deletes the token.
async fn submit<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(error) = csrf::check_origin(&headers, ctx.settings.public_url.as_ref()) {
        return error.into_response();
    }
    let Some([token, password, confirm]) =
        form_fields(&body, ["token", "password", "password_confirm"])
    else {
        return Refusal::Malformed.into_response();
    };
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return Refusal::BadToken.into_response();
    };
    let tenant = match admit(&ctx, &token).await {
        Ok(tenant) => tenant,
        Err(refusal) => return refusal.into_response(),
    };
    let retry = |message: &str| {
        page(
            StatusCode::UNPROCESSABLE_ENTITY,
            &SetupPage::form(&token, Some(message)),
        )
    };
    let (Some(mut password), Some(confirm)) = (password, confirm) else {
        return retry("Enter the password twice.");
    };
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return retry(&format!(
            "The password needs at least {MIN_PASSWORD_CHARS} characters."
        ));
    }
    if *password != *confirm {
        return retry("The two passwords differ.");
    }
    let Some(hash) = hash(SecretString::from(std::mem::take(&mut *password))).await else {
        return Refusal::Unavailable.into_response();
    };
    let now = ctx.clock.now();
    let user = match ctx.store.create_owner(tenant, &hash, now).await {
        Ok(user) => user,
        Err(StoreError::Conflict) => return Refusal::Done.into_response(),
        Err(error) => return unavailable(&error).into_response(),
    };
    delete_token(&ctx.settings.setup_token_path).await;
    let entry = AuditEntry {
        actor: AuditActor::User(user),
        action: AuditAction::Setup,
        target: Some(AuditTarget::User(user)),
        at: now,
    };
    audit(&*ctx.store, tenant, &entry).await;
    (
        StatusCode::SEE_OTHER,
        [(LOCATION, "/login"), (CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

/// Allows setup with `presented`: the default tenant exists without an Owner, and
/// `presented` is the token in the file. Returns the tenant.
async fn admit<S: WebStore>(ctx: &AppCtx<S>, presented: &str) -> Result<TenantId, Refusal> {
    let tenant = default_tenant(&*ctx.store)
        .await
        .map_err(|error| unavailable(&error))?
        // First boot creates the tenant before the web starts; without it there is no setup yet.
        .ok_or(Refusal::Unavailable)?;
    let owner = ctx
        .store
        .owner_credentials(tenant)
        .await
        .map_err(|error| unavailable(&error))?;
    if owner.is_some() {
        return Err(Refusal::Done);
    }
    let path = &ctx.settings.setup_token_path;
    let token = match read_token(path).await {
        Ok(token) => token,
        Err(error @ TokenFileError::Missing) => {
            tracing::debug!(path = %path.display(), %error, "setup refused");
            return Err(Refusal::BadToken);
        }
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "setup refused");
            return Err(Refusal::BadToken);
        }
    };
    match token.verify(presented) {
        Verdict::Match => Ok(tenant),
        Verdict::Mismatch => Err(Refusal::BadToken),
    }
}

/// Why the token file gave no token. Never carries the file's contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum TokenFileError {
    #[error("there is no setup token file")]
    Missing,
    #[error("the setup token file could not be read: {0}")]
    Unreadable(io::ErrorKind),
    #[error("the setup token file does not hold a token")]
    Malformed,
}

/// The token in the file at `path`, read on a blocking thread. One trailing newline is
/// allowed, as a file written by hand usually has one.
async fn read_token(path: &Path) -> Result<SetupToken, TokenFileError> {
    let owned = path.to_owned();
    let read =
        tokio::task::spawn_blocking(move || std::fs::read_to_string(owned).map(Zeroizing::new))
            .await;
    let text = match read {
        Ok(Ok(text)) => text,
        Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Err(TokenFileError::Missing);
        }
        Ok(Err(error)) => return Err(TokenFileError::Unreadable(error.kind())),
        Err(_) => return Err(TokenFileError::Unreadable(io::ErrorKind::Other)),
    };
    SetupToken::parse(text.strip_suffix('\n').unwrap_or(&text))
        .map_err(|_| TokenFileError::Malformed)
}

/// Deletes the token file once the Owner exists. A failure is logged: setup is refused from
/// now on whatever the file holds, but the file should not outlive its use.
async fn delete_token(path: &Path) {
    let owned = path.to_owned();
    match tokio::task::spawn_blocking(move || std::fs::remove_file(owned)).await {
        Ok(Ok(())) => {
            tracing::info!(path = %path.display(), "setup: the Owner was created and the setup token file deleted");
        }
        Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => {
            tracing::warn!(path = %path.display(), "setup: the Owner was created; the setup token file was already gone");
        }
        Ok(Err(error)) => {
            tracing::error!(path = %path.display(), %error, "setup: the setup token file could not be deleted; delete it by hand");
        }
        Err(error) => {
            tracing::error!(path = %path.display(), %error, "setup: deleting the setup token file did not finish; delete it by hand");
        }
    }
}

/// Hashes the new password on a blocking thread; `None` when argon2 could not run.
async fn hash(password: SecretString) -> Option<PasswordHash> {
    match tokio::task::spawn_blocking(move || PasswordHash::hash(&password)).await {
        Ok(Ok(hash)) => Some(hash),
        Ok(Err(error)) => {
            tracing::error!(%error, "setup: the password could not be hashed");
            None
        }
        Err(error) => {
            tracing::error!(%error, "setup: hashing the password did not finish");
            None
        }
    }
}

fn unavailable(error: &StoreError) -> Refusal {
    tracing::warn!(%error, "setup: the store could not be reached");
    Refusal::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_lone_non_empty_token_parameter_is_read() {
        let token = |query: Option<&str>| query_token(query).map(|token| token.to_string());
        assert_eq!(token(Some("token=abc")), Some("abc".to_owned()));
        assert_eq!(token(None), None);
        assert_eq!(token(Some("")), None);
        assert_eq!(token(Some("token=")), None);
        assert_eq!(token(Some("token=a&token=b")), None);
        assert_eq!(token(Some("token=a&next=/")), None);
    }

    #[test]
    fn the_form_carries_the_token_and_the_length_rule() {
        let html = SetupPage::form("tok-en_1", None).render().unwrap();
        assert!(html.contains("name=\"token\" value=\"tok-en_1\""), "{html}");
        assert!(html.contains("minlength=\"12\""), "{html}");
        assert!(html.contains("action=\"/setup\""), "{html}");
        let refused = SetupPage {
            token: None,
            message: Some("No."),
            min_chars: MIN_PASSWORD_CHARS,
        }
        .render()
        .unwrap();
        assert!(!refused.contains("<form"), "{refused}");
        assert!(refused.contains("No."));
    }
}
