//! The `Principal` extractor: a session or an API key with scopes, the tenant taken from the
//! credential only (A §8.3, §9, §11). CSRF for session principals is checked here, through
//! `crate::csrf`; API-key requests skip it and never read cookies.
//!
//! A request with an `Authorization` header is an API-key request: `Bearer pzk_...`, verified
//! in constant time, and nothing else is consulted, so a bad key is 401 even beside a live session
//! cookie. Any other request is a session request: the `__Host-pz_session` cookie, and for every
//! method but GET and HEAD the origin and token checks of `crate::csrf`. A session's idle expiry
//! moves forward at most once a minute (`crate::session::TOUCH_STEP`). A suspended tenant's
//! credentials get `/tenant-suspended` (A §11).

use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, LOCATION, WWW_AUTHENTICATE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{
    ApiKey, ApiKeyPepper, CryptoError, MasterKey, SessionTokenHash, Verdict,
};
use polyzing_core::ids::{ApiKeyId, TenantId, UserId};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, AuditActor, CsrfToken, KeyGrant, Role, SessionStore, UserStore,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::tenancy::{Tenant, TenantStatus, TenantStore};
use secrecy::{ExposeSecret as _, SecretBox};

use crate::csrf::{self, CsrfError};
use crate::ctx::AppCtx;
use crate::problem::Problem;
use crate::session;

/// Who a request acts for: the tenant, taken from the credential only, and the actor. Every
/// handler takes one, and only this extractor makes one.
#[derive(Clone, Debug)]
pub struct Principal {
    tenant: TenantId,
    actor: Actor,
}

/// Who acts.
#[derive(Clone, Debug)]
pub enum Actor {
    /// A user, through a session.
    User(UserActor),
    /// A connector API key.
    ApiKey(KeyActor),
}

/// A user signed in through a session.
#[derive(Clone, Debug)]
pub struct UserActor {
    user: UserId,
    role: Role,
    session: SessionTokenHash,
    csrf: CsrfToken,
}

impl UserActor {
    /// The user.
    #[must_use]
    pub const fn user(&self) -> UserId {
        self.user
    }

    /// The user's role in the tenant.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The session's CSRF token, for pages to send back in [`csrf::CSRF_HEADER`] on every
    /// request other than GET (with htmx: `hx-headers`).
    #[must_use]
    pub fn csrf_token(&self) -> String {
        csrf::encode(&self.csrf)
    }

    /// The session's token hash, which logout deletes.
    pub(crate) const fn session(&self) -> &SessionTokenHash {
        &self.session
    }
}

/// A connector API key.
#[derive(Clone, Copy, Debug)]
pub struct KeyActor {
    key: ApiKeyId,
    grant: KeyGrant,
}

impl KeyActor {
    /// The key id.
    #[must_use]
    pub const fn key(&self) -> ApiKeyId {
        self.key
    }

    /// Its scopes, and the source it writes events to (present exactly with `events:write`).
    #[must_use]
    pub const fn grant(&self) -> KeyGrant {
        self.grant
    }
}

impl Principal {
    /// The tenant every read and write of the request is for.
    #[must_use]
    pub const fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// Who acts.
    #[must_use]
    pub const fn actor(&self) -> &Actor {
        &self.actor
    }

    /// The actor, as the audit log records it.
    #[must_use]
    pub const fn audit_actor(&self) -> AuditActor {
        match &self.actor {
            Actor::User(user) => AuditActor::User(user.user),
            Actor::ApiKey(key) => AuditActor::ApiKey(key.key),
        }
    }

    /// Allows the request when it may use `scope`: an Owner's session may use every scope, a
    /// key the ones it was granted (A §8.3).
    ///
    /// # Errors
    ///
    /// [`Problem::ForbiddenScope`] for a key without `scope`.
    pub fn require(&self, scope: ApiScope) -> Result<(), Problem> {
        let allowed = match &self.actor {
            Actor::User(user) => match user.role {
                Role::Owner => true,
            },
            Actor::ApiKey(key) => key.grant.scopes().contains(scope),
        };
        if allowed {
            Ok(())
        } else {
            Err(Problem::ForbiddenScope)
        }
    }

    /// The Owner's session, for the endpoints only a session may use: sources, keys and tenant
    /// settings (A §8.1).
    ///
    /// # Errors
    ///
    /// [`Problem::ForbiddenScope`] for an API key.
    pub fn owner(&self) -> Result<&UserActor, Problem> {
        match &self.actor {
            Actor::User(user) => match user.role {
                Role::Owner => Ok(user),
            },
            Actor::ApiKey(_) => Err(Problem::ForbiddenScope),
        }
    }
}

/// Why a request has no principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthRejection {
    /// A page read (GET or HEAD outside `/v1`) without a live session: 303 to `/login`.
    LoginRequired,
    /// Any other request without a valid credential: `/unauthenticated` (401).
    Unauthenticated,
    /// A session request that failed the CSRF checks: 403.
    Csrf(CsrfError),
    /// The credential's tenant is suspended: `/tenant-suspended` (403).
    TenantSuspended,
    /// The credential could not be checked: `/unavailable` (503).
    Unavailable,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::LoginRequired => (
                StatusCode::SEE_OTHER,
                [(LOCATION, "/login"), (CACHE_CONTROL, "no-store")],
            )
                .into_response(),
            Self::Unauthenticated => {
                let mut response = Problem::Unauthenticated.into_response();
                response
                    .headers_mut()
                    .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                response
            }
            Self::Csrf(error) => error.into_response(),
            Self::TenantSuspended => Problem::TenantSuspended.into_response(),
            Self::Unavailable => Problem::Unavailable { retry_after: None }
                .response(Some("The credential could not be checked.")),
        }
    }
}

impl<S> FromRequestParts<AppCtx<S>> for Principal
where
    S: TenantStore + UserStore + SessionStore + ApiKeyStore + 'static,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, ctx: &AppCtx<S>) -> Result<Self, AuthRejection> {
        let now = ctx.clock.now();
        if parts.headers.contains_key(AUTHORIZATION) {
            key_principal(ctx, &parts.headers, now).await
        } else {
            session_principal(ctx, parts, now).await
        }
    }
}

/// The principal of a request with an API key; nothing but `Authorization` is read.
async fn key_principal<S>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    now: UtcMillis,
) -> Result<Principal, AuthRejection>
where
    S: TenantStore + ApiKeyStore,
{
    let key = bearer_key(headers).ok_or(AuthRejection::Unauthenticated)?;
    let stored = ctx
        .store
        .api_key(key.id(), now)
        .await
        .map_err(unavailable)?
        .ok_or(AuthRejection::Unauthenticated)?;
    let pepper = api_key_pepper(&ctx.api_key_pepper).map_err(|error| {
        tracing::error!(%error, "auth: the API key pepper could not be derived");
        AuthRejection::Unavailable
    })?;
    match key.verify(&pepper, &stored.mac) {
        Verdict::Match => {}
        Verdict::Mismatch => return Err(AuthRejection::Unauthenticated),
    }
    active(ctx.store.tenant(stored.tenant).await)?;
    Ok(Principal {
        tenant: stored.tenant,
        actor: Actor::ApiKey(KeyActor {
            key: stored.id,
            grant: stored.grant,
        }),
    })
}

/// The key of a single `Authorization: Bearer pzk_...` header, the scheme in any case.
fn bearer_key(headers: &HeaderMap) -> Option<ApiKey> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let (scheme, credential) = value.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    ApiKey::parse(credential).ok()
}

/// The principal of a request with a session cookie, after the CSRF checks its method needs.
async fn session_principal<S>(
    ctx: &AppCtx<S>,
    parts: &Parts,
    now: UtcMillis,
) -> Result<Principal, AuthRejection>
where
    S: TenantStore + UserStore + SessionStore,
{
    let checks_csrf = !csrf::is_safe(&parts.method);
    if checks_csrf {
        csrf::check_origin(&parts.headers, ctx.settings.public_url.as_ref())
            .map_err(AuthRejection::Csrf)?;
    }
    let missing = if is_page_read(parts) {
        AuthRejection::LoginRequired
    } else {
        AuthRejection::Unauthenticated
    };
    let token = session::token_from(&parts.headers).ok_or(missing)?;
    let hash = token.hash();
    let session = ctx
        .store
        .session(&hash, now)
        .await
        .map_err(unavailable)?
        .ok_or(missing)?;
    if checks_csrf {
        csrf::check_token(&parts.headers, &session.csrf).map_err(AuthRejection::Csrf)?;
    }
    let (role, tenant) = tokio::join!(
        ctx.store.role(session.tenant, session.user),
        ctx.store.tenant(session.tenant)
    );
    // A live session of a user who is no longer a member: the login page would send the browser
    // straight back, so it is refused outright.
    let role = role
        .map_err(unavailable)?
        .ok_or(AuthRejection::Unauthenticated)?;
    active(tenant)?;
    if session::needs_touch(&session, now) {
        match ctx.store.touch_session(session.tenant, &hash, now).await {
            // Ended in between; this request was checked against it while it was live.
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(error) => {
                tracing::warn!(%error, "auth: the session's idle expiry could not be moved");
            }
        }
    }
    Ok(Principal {
        tenant: session.tenant,
        actor: Actor::User(UserActor {
            user: session.user,
            role,
            session: hash,
            csrf: session.csrf,
        }),
    })
}

/// Whether the request is a page read, which a browser should follow to the login page.
fn is_page_read(parts: &Parts) -> bool {
    let path = parts.uri.path();
    let api = path == "/v1" || path.starts_with("/v1/");
    (parts.method == Method::GET || parts.method == Method::HEAD) && !api
}

/// Allows a credential of an active tenant only.
fn active(tenant: StoreResult<Option<Tenant>>) -> Result<(), AuthRejection> {
    match tenant.map_err(unavailable)? {
        Some(tenant) => match tenant.status {
            TenantStatus::Active => Ok(()),
            TenantStatus::Suspended => Err(AuthRejection::TenantSuspended),
        },
        None => Err(AuthRejection::Unauthenticated),
    }
}

fn unavailable(error: StoreError) -> AuthRejection {
    tracing::warn!(%error, "auth: the credential could not be checked");
    AuthRejection::Unavailable
}

/// The key API-key secrets are MAC'd and verified with, from the pepper subkey `AppCtx`
/// carries. Key creation uses it too, so the MACs it stores are the ones requests are checked
/// against.
///
/// # Errors
///
/// [`CryptoError::KeyDerivation`] when HKDF fails, which it cannot for 32 bytes.
pub fn api_key_pepper(subkey: &SecretBox<[u8; 32]>) -> Result<ApiKeyPepper, CryptoError> {
    // Core builds an `ApiKeyPepper` only through `MasterKey`'s HKDF, so the subkey goes through
    // it once more, under the pepper's label.
    MasterKey::from_bytes(subkey.expose_secret())
        .map_err(|_| CryptoError::KeyDerivation)?
        .api_key_pepper()
}

#[cfg(test)]
mod tests {
    use polyzing_store::auth::ApiScopes;

    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn owner() -> Principal {
        Principal {
            tenant: TenantId::new(NOW),
            actor: Actor::User(UserActor {
                user: UserId::new(NOW),
                role: Role::Owner,
                session: SessionTokenHash::from_bytes([1; 32]),
                csrf: CsrfToken::from_bytes([2; CsrfToken::LEN]),
            }),
        }
    }

    fn key(scopes: &[ApiScope]) -> Principal {
        let scopes: ApiScopes = scopes.iter().copied().collect();
        Principal {
            tenant: TenantId::new(NOW),
            actor: Actor::ApiKey(KeyActor {
                key: ApiKeyId::from_bytes([3; 10]),
                grant: KeyGrant::new(scopes, None).unwrap(),
            }),
        }
    }

    #[test]
    fn an_owner_session_has_every_scope_and_a_key_its_own() {
        let owner = owner();
        let reader = key(&[ApiScope::AlertsRead, ApiScope::RulesRead]);
        for scope in ApiScope::ALL {
            assert_eq!(owner.require(*scope), Ok(()), "{scope}");
            let expected = if matches!(scope, ApiScope::AlertsRead | ApiScope::RulesRead) {
                Ok(())
            } else {
                Err(Problem::ForbiddenScope)
            };
            assert_eq!(reader.require(*scope), expected, "{scope}");
        }
    }

    #[test]
    fn only_a_session_is_the_owner() {
        assert!(owner().owner().is_ok());
        assert_eq!(
            key(&[ApiScope::RulesWrite]).owner().err(),
            Some(Problem::ForbiddenScope)
        );
    }

    #[test]
    fn audit_actors_name_the_user_or_the_key() {
        let owner = owner();
        let Actor::User(user) = owner.actor() else {
            unreachable!("owner() is a user")
        };
        assert_eq!(owner.audit_actor(), AuditActor::User(user.user()));
        assert_eq!(
            key(&[ApiScope::AlertsRead]).audit_actor(),
            AuditActor::ApiKey(ApiKeyId::from_bytes([3; 10]))
        );
    }

    #[test]
    fn only_one_bearer_header_with_a_well_formed_key_is_read() {
        let api_key = ApiKey::generate().unwrap();
        let text = api_key.expose_secret();
        let read = |values: &[String]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
            }
            bearer_key(&headers).map(|key| key.id())
        };
        assert_eq!(read(&[format!("Bearer {text}")]), Some(api_key.id()));
        assert_eq!(read(&[format!("bearer {text}")]), Some(api_key.id()));
        assert_eq!(read(&[format!("BEARER {text}")]), Some(api_key.id()));
        for bad in [
            String::new(),
            text.to_owned(),
            format!("Basic {text}"),
            format!("Bearer  {text}"),
            format!("Bearer {text} "),
            format!("Bearer {}", &text[..text.len() - 1]),
            "Bearer pzk_".to_owned(),
        ] {
            assert_eq!(read(std::slice::from_ref(&bad)), None, "{bad:?}");
        }
        let twice = format!("Bearer {text}");
        assert_eq!(read(&[twice.clone(), twice]), None);
    }

    #[test]
    fn the_pepper_is_one_key_per_subkey() {
        let subkey = SecretBox::new(Box::new([7; 32]));
        let other = SecretBox::new(Box::new([8; 32]));
        let api_key = ApiKey::generate().unwrap();
        let mac = api_key.mac(&api_key_pepper(&subkey).unwrap());
        assert_eq!(
            api_key.verify(&api_key_pepper(&subkey).unwrap(), &mac),
            Verdict::Match
        );
        assert_eq!(
            api_key.verify(&api_key_pepper(&other).unwrap(), &mac),
            Verdict::Mismatch
        );
    }

    #[tokio::test]
    async fn rejections_answer_with_their_status() {
        let cases = [
            (AuthRejection::LoginRequired, StatusCode::SEE_OTHER),
            (AuthRejection::Unauthenticated, StatusCode::UNAUTHORIZED),
            (
                AuthRejection::Csrf(CsrfError::WrongToken),
                StatusCode::FORBIDDEN,
            ),
            (AuthRejection::TenantSuspended, StatusCode::FORBIDDEN),
            (AuthRejection::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
        ];
        for (rejection, status) in cases {
            assert_eq!(rejection.into_response().status(), status, "{rejection:?}");
        }
        let login = AuthRejection::LoginRequired.into_response();
        assert_eq!(login.headers().get(LOCATION).unwrap(), "/login");
        let unauthenticated = AuthRejection::Unauthenticated.into_response();
        assert_eq!(
            unauthenticated.headers().get(WWW_AUTHENTICATE).unwrap(),
            "Bearer"
        );
    }
}
