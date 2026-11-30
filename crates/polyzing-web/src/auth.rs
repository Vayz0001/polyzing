//! Login and logout: argon2id verification, lockout after 5 attempts per minute per IP and
//! account, a new session id on login (A §9).
//!
//! Self-host has one account, the default tenant's Owner, so the login form asks only for the
//! password, and a suspended tenant cannot log in. `routes` installs one `LoginLimiter` for the
//! app; it counts attempts before the password is checked, so concurrent guesses cannot slip past
//! it, and the per-account limit also caps how many argon2 checks run a minute. Failed logins and
//! lockouts are audited at most once a minute per account and once per lockout, never once per
//! refused request. Login and logout answer the browser with pages and redirects; a cross-site
//! post is refused by `crate::csrf::check_origin`. A request with an `Authorization` header is
//! an API-key request: these endpoints answer it without reading or changing the session cookie.
//! A session that cannot be deleted is never reported as ended.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequestParts as _, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, LOCATION, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Router};
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{PasswordHash, SessionTokenHash, Verdict};
use polyzing_core::ids::TenantId;
use polyzing_store::auth::{
    AuditAction, AuditActor, AuditEntry, AuditLog, AuditTarget, OwnerCredentials, SessionStore,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStatus, TenantStore};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::csrf;
use crate::ctx::{AppCtx, WebStore};
use crate::pages::login::{LoginState, login_page};
use crate::principal::{Actor, AuthRejection, Principal, key_principal};
use crate::problem::Problem;
use crate::session;

/// This module's routes:
/// - `POST /login`
/// - `POST /logout`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    let limiter = Arc::new(LoginLimiter::new());
    Router::new()
        .route("/login", post(login::<S>).layer(Extension(limiter)))
        .route("/logout", post(logout::<S>))
}

/// Attempts allowed per peer and per account in any [`ATTEMPT_WINDOW`] (A §9).
pub const MAX_ATTEMPTS: usize = 5;

/// The window attempts are counted in.
pub const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);

/// The first lockout's length; each further one doubles it, up to [`MAX_LOCKOUT`].
pub const FIRST_LOCKOUT: Duration = Duration::from_secs(60);

/// The longest lockout (A §9). A counter quiet this long is forgotten, lockouts included.
pub const MAX_LOCKOUT: Duration = Duration::from_secs(15 * 60);

/// Login attempts per peer and per account (A §9): at most [`MAX_ATTEMPTS`] in any
/// [`ATTEMPT_WINDOW`]. The next attempt locks that peer or account out, for [`FIRST_LOCKOUT`]
/// the first time and twice as long each time after, up to [`MAX_LOCKOUT`]. A successful login
/// forgets both. An IPv6 peer is counted by its /64, which one client usually holds whole.
///
/// Per-process state: [`routes`] creates one and hands it to `POST /login`.
#[derive(Debug, Default)]
pub(crate) struct LoginLimiter {
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    counters: HashMap<Subject, Counter>,
    /// When each account's next failed login may be audited.
    next_failure_audit: HashMap<TenantId, UtcMillis>,
}

/// What attempts are counted against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Subject {
    /// The peer's address, `None` when the server does not know it.
    Peer(Option<IpAddr>),
    /// The tenant's Owner.
    Account(TenantId),
}

impl Subject {
    fn peer(address: Option<IpAddr>) -> Self {
        Self::Peer(address.map(|address| match address.to_canonical() {
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
            v4 @ IpAddr::V4(_) => v4,
        }))
    }
}

#[derive(Debug, Default)]
struct Counter {
    /// Admitted attempts inside the window, oldest first.
    attempts: VecDeque<UtcMillis>,
    /// When the current lockout ends, if one was ever set.
    locked_until: Option<UtcMillis>,
    /// Lockouts so far, which set the next one's length.
    lockouts: u32,
    /// The latest attempt, or the end of the latest lockout, whichever is later.
    last_active: Option<UtcMillis>,
}

impl Counter {
    fn locked_at(&self, now: UtcMillis) -> Option<UtcMillis> {
        self.locked_until.filter(|until| *until > now)
    }

    fn expire(&mut self, now: UtcMillis) {
        while self
            .attempts
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= ATTEMPT_WINDOW)
        {
            self.attempts.pop_front();
        }
    }

    /// Starts the next lockout at `now`; returns when it ends.
    fn lock(&mut self, now: UtcMillis) -> UtcMillis {
        let doublings = self.lockouts.min(10);
        self.lockouts = self.lockouts.saturating_add(1);
        let length = FIRST_LOCKOUT
            .saturating_mul(1 << doublings)
            .min(MAX_LOCKOUT);
        let until = now.saturating_add(length);
        self.locked_until = Some(until);
        self.attempts.clear();
        self.last_active = Some(until);
        until
    }

    /// Quiet for [`MAX_LOCKOUT`] since its latest attempt or lockout ended.
    fn is_stale(&self, now: UtcMillis) -> bool {
        self.last_active
            .is_none_or(|active| now.saturating_duration_since(active) >= MAX_LOCKOUT)
    }
}

/// Whether a login attempt may go ahead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    /// It may: the password is checked.
    Admitted,
    /// It may not until `retry_after` has passed.
    Refused {
        /// How long the lockout still lasts.
        retry_after: Duration,
        /// Whether this attempt started the lockout.
        lockout: Lockout,
    },
}

/// Whether a refused attempt started its lockout, which is audited once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lockout {
    /// This attempt started it.
    Started,
    /// It was already in force.
    Ongoing,
}

impl LoginLimiter {
    /// A limiter that has seen no attempt.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, LimiterState> {
        // Every update is complete before the lock is released and nothing in it panics, so a
        // poisoned lock still guards consistent counters.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Admits a login attempt by `peer` on `account` at `now`, counting it, or refuses it.
    pub(crate) fn admit(
        &self,
        peer: Option<IpAddr>,
        account: TenantId,
        now: UtcMillis,
    ) -> Admission {
        let mut state = self.state();
        state.counters.retain(|_, counter| !counter.is_stale(now));
        let subjects = [Subject::peer(peer), Subject::Account(account)];
        let locked = subjects
            .iter()
            .filter_map(|subject| state.counters.get(subject))
            .filter_map(|counter| counter.locked_at(now))
            .max();
        if let Some(until) = locked {
            return Admission::Refused {
                retry_after: until.saturating_duration_since(now),
                lockout: Lockout::Ongoing,
            };
        }
        let mut lockout_ends = None;
        for subject in subjects {
            let counter = state.counters.entry(subject).or_default();
            counter.expire(now);
            if counter.attempts.len() >= MAX_ATTEMPTS {
                lockout_ends = lockout_ends.max(Some(counter.lock(now)));
            }
        }
        if let Some(until) = lockout_ends {
            return Admission::Refused {
                retry_after: until.saturating_duration_since(now),
                lockout: Lockout::Started,
            };
        }
        for subject in subjects {
            let counter = state.counters.entry(subject).or_default();
            counter.attempts.push_back(now);
            counter.last_active = counter.last_active.max(Some(now));
        }
        Admission::Admitted
    }

    /// Forgets `peer`'s and `account`'s attempts and lockouts after a successful login.
    pub(crate) fn succeeded(&self, peer: Option<IpAddr>, account: TenantId) {
        let mut state = self.state();
        state.counters.remove(&Subject::peer(peer));
        state.counters.remove(&Subject::Account(account));
    }

    /// Whether a failed login on `account` at `now` is audited: the first in any
    /// [`ATTEMPT_WINDOW`] is, the rest are not.
    pub(crate) fn audit_failure(&self, account: TenantId, now: UtcMillis) -> bool {
        let mut state = self.state();
        let next = state.next_failure_audit.entry(account).or_insert(now);
        if *next > now {
            return false;
        }
        *next = now.saturating_add(ATTEMPT_WINDOW);
        true
    }
}

/// `Cache-Control` of every answer that sets or clears the session cookie.
const NO_STORE: &str = "no-store";

/// `POST /login`: checks the Owner's password and starts a new session.
async fn login<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    Extension(limiter): Extension<Arc<LoginLimiter>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(answer) = refuse_api_key(&ctx, &headers).await {
        return answer;
    }
    if let Err(error) = csrf::check_origin(&headers, ctx.settings.public_url.as_ref()) {
        return error.into_response();
    }
    let Some([Some(mut password)]) = form_fields(&body, ["password"]) else {
        return login_page(
            StatusCode::BAD_REQUEST,
            LoginState::SetUp,
            Some("Enter your password."),
        );
    };
    let password = SecretString::from(std::mem::take(&mut *password));
    let now = ctx.clock.now();
    let tenant = match default_tenant(&*ctx.store).await {
        Ok(Some(tenant)) => match tenant.status {
            TenantStatus::Active => tenant.id,
            TenantStatus::Suspended => return suspended(),
        },
        Ok(None) => return not_set_up(),
        Err(error) => return unavailable(&error),
    };
    let peer = peer.map(|Extension(ConnectInfo(address))| address.ip());
    if let Admission::Refused {
        retry_after,
        lockout,
    } = limiter.admit(peer, tenant, now)
    {
        if lockout == Lockout::Started {
            let entry = unauthenticated_entry(AuditAction::LockedOut, now);
            audit(&*ctx.store, tenant, &entry).await;
        }
        return locked_out(retry_after);
    }
    let credentials = match ctx.store.owner_credentials(tenant).await {
        Ok(Some(credentials)) => credentials,
        Ok(None) => return not_set_up(),
        Err(error) => return unavailable(&error),
    };
    match verify(credentials.password.clone(), password).await {
        Some(Verdict::Match) => {}
        Some(Verdict::Mismatch) => {
            if limiter.audit_failure(tenant, now) {
                let entry = unauthenticated_entry(AuditAction::LoginFailed, now);
                audit(&*ctx.store, tenant, &entry).await;
            }
            return login_page(
                StatusCode::UNAUTHORIZED,
                LoginState::SetUp,
                Some("Wrong password."),
            );
        }
        None => return unavailable_page(),
    }
    limiter.succeeded(peer, tenant);
    start_session(&ctx, tenant, &credentials, &headers, now).await
}

/// Checks `password` against `hash` on a blocking thread, as argon2 fills 19 MiB and takes
/// tens of milliseconds; `None` when it could not run.
async fn verify(hash: PasswordHash, password: SecretString) -> Option<Verdict> {
    match tokio::task::spawn_blocking(move || hash.verify(&password)).await {
        Ok(Ok(verdict)) => Some(verdict),
        Ok(Err(error)) => {
            tracing::error!(%error, "login: the password could not be checked");
            None
        }
        Err(error) => {
            tracing::error!(%error, "login: the password check did not finish");
            None
        }
    }
}

/// Starts a session for the Owner whose password was just checked: ends the session the
/// browser had, if any, so a login never keeps an id someone else may know, and sets the new
/// cookie.
async fn start_session<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    credentials: &OwnerCredentials,
    headers: &HeaderMap,
    now: UtcMillis,
) -> Response {
    let (token, session) = match session::new_session(credentials.user, credentials.revision, now) {
        Ok(new) => new,
        Err(error) => {
            tracing::error!(%error, "login: no session token could be made");
            return unavailable_page();
        }
    };
    if let Some(old) = session::token_from(headers)
        && let Err(error) = end_session(&*ctx.store, tenant, &old.hash()).await
    {
        // The new session is not created beside an old one that may still work.
        return unavailable(&error);
    }
    match ctx.store.create_session(tenant, &session).await {
        Ok(()) => {}
        Err(StoreError::Conflict) => {
            return login_page(
                StatusCode::CONFLICT,
                LoginState::SetUp,
                Some("The password changed while you were logging in. Log in again."),
            );
        }
        Err(error) => return unavailable(&error),
    }
    let entry = AuditEntry {
        actor: AuditActor::User(credentials.user),
        action: AuditAction::Login,
        target: Some(AuditTarget::User(credentials.user)),
        at: now,
    };
    audit(&*ctx.store, tenant, &entry).await;
    let Some(cookie) = session::set_cookie(&token) else {
        tracing::error!("login: the session cookie is not a header value");
        return unavailable_page();
    };
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    headers.insert(LOCATION, HeaderValue::from_static("/"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    headers.insert(SET_COOKIE, cookie);
    response
}

/// `POST /logout`: ends the session and clears its cookie. Without a live session there is
/// nothing to end, and the cookie is cleared all the same. When the session cannot be deleted
/// the answer is 503 and the cookie stays, since the session still works.
async fn logout<S: WebStore>(State(ctx): State<AppCtx<S>>, request: Request) -> Response {
    let (mut parts, _body) = request.into_parts();
    if let Some(answer) = refuse_api_key(&ctx, &parts.headers).await {
        return answer;
    }
    let principal = match Principal::from_request_parts(&mut parts, &ctx).await {
        Ok(principal) => principal,
        Err(AuthRejection::Unauthenticated | AuthRejection::LoginRequired) => {
            return logged_out(&parts.headers);
        }
        Err(rejection) => return rejection.into_response(),
    };
    let Actor::User(user) = principal.actor() else {
        return Problem::ForbiddenScope.response(Some("Only a session can log out."));
    };
    if let Err(error) = end_session(&*ctx.store, principal.tenant(), user.session()).await {
        tracing::warn!(%error, "logout: the session could not be deleted");
        return Problem::Unavailable { retry_after: None }
            .response(Some("The session could not be ended. Try again."));
    }
    let entry = AuditEntry {
        actor: principal.audit_actor(),
        action: AuditAction::Logout,
        target: Some(AuditTarget::User(user.user())),
        at: ctx.clock.now(),
    };
    audit(&*ctx.store, principal.tenant(), &entry).await;
    logged_out(&parts.headers)
}

/// Deletes a session; one already gone counts as deleted.
async fn end_session<S: SessionStore>(
    store: &S,
    tenant: TenantId,
    token: &SessionTokenHash,
) -> StoreResult<()> {
    match store.delete_session(tenant, token).await {
        Ok(()) | Err(StoreError::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

/// The answer to a request with an `Authorization` header on an endpoint only a browser uses
/// (the login page, login, logout), or `None` without one. Such a request is an API-key
/// request, so its session cookie is neither read nor changed: an invalid key gets its 401, a
/// valid one 403.
pub(crate) async fn refuse_api_key<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
) -> Option<Response> {
    if !headers.contains_key(AUTHORIZATION) {
        return None;
    }
    let answer = match key_principal(ctx, headers, ctx.clock.now()).await {
        Ok(_) => Problem::ForbiddenScope.response(Some("API keys cannot use this endpoint.")),
        Err(rejection) => rejection.into_response(),
    };
    Some(answer)
}

/// Clears the cookie and sends the browser to the login page. An htmx request gets
/// `HX-Redirect`, which loads the page whole instead of swapping it into the old one.
fn logged_out(headers: &HeaderMap) -> Response {
    let htmx = headers
        .get("hx-request")
        .is_some_and(|value| value == "true");
    let (status, redirect) = if htmx {
        (StatusCode::OK, HeaderName::from_static("hx-redirect"))
    } else {
        (StatusCode::SEE_OTHER, LOCATION)
    };
    let mut response = status.into_response();
    let headers = response.headers_mut();
    headers.insert(redirect, HeaderValue::from_static("/login"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    headers.insert(SET_COOKIE, session::clear_cookie());
    response
}

/// The values of a URL-encoded form whose fields are among `names`, each sent at most once;
/// `None` for any other field or one sent twice. Values are wiped when dropped, as they may be
/// passwords or tokens.
pub(crate) fn form_fields<const N: usize>(
    body: &[u8],
    names: [&str; N],
) -> Option<[Option<Zeroizing<String>>; N]> {
    let mut values: [Option<Zeroizing<String>>; N] = std::array::from_fn(|_| None);
    for (name, value) in url::form_urlencoded::parse(body) {
        let index = names.iter().position(|known| *known == name)?;
        let slot = values.get_mut(index)?;
        if slot.replace(Zeroizing::new(value.into_owned())).is_some() {
            return None;
        }
    }
    Some(values)
}

/// The instance's default tenant, the one self-host logins and setup are for; `None` until
/// first boot creates it.
pub(crate) async fn default_tenant<S: TenantStore>(store: &S) -> StoreResult<Option<Tenant>> {
    Ok(store
        .tenants()
        .await?
        .into_iter()
        .find(|tenant| tenant.slug.as_str() == TenantSlug::DEFAULT))
}

/// Appends an audit entry. A failure is logged and does not undo what it records.
pub(crate) async fn audit<S: AuditLog>(store: &S, tenant: TenantId, entry: &AuditEntry) {
    if let Err(error) = store.append_audit(tenant, entry).await {
        tracing::warn!(%error, action = entry.action.as_str(), "auth: an audit entry could not be written");
    }
}

/// An audit entry for a refused login: nothing the request presented is kept.
const fn unauthenticated_entry(action: AuditAction, at: UtcMillis) -> AuditEntry {
    AuditEntry {
        actor: AuditActor::Unauthenticated,
        action,
        target: None,
        at,
    }
}

fn not_set_up() -> Response {
    login_page(StatusCode::FORBIDDEN, LoginState::NotSetUp, None)
}

fn suspended() -> Response {
    login_page(
        StatusCode::FORBIDDEN,
        LoginState::SetUp,
        Some("This PolyZing instance is suspended."),
    )
}

fn locked_out(retry_after: Duration) -> Response {
    let minutes = retry_after.as_secs().div_ceil(60).max(1);
    let message = format!(
        "Too many login attempts. Try again in {minutes} minute{}.",
        if minutes == 1 { "" } else { "s" }
    );
    let mut response = login_page(
        StatusCode::TOO_MANY_REQUESTS,
        LoginState::SetUp,
        Some(&message),
    );
    let seconds = u64::try_from(retry_after.as_millis().div_ceil(1000))
        .unwrap_or(u64::MAX)
        .max(1);
    response.headers_mut().insert(RETRY_AFTER, seconds.into());
    response
}

fn unavailable(error: &StoreError) -> Response {
    tracing::warn!(%error, "login: the store could not be reached");
    unavailable_page()
}

fn unavailable_page() -> Response {
    login_page(
        StatusCode::SERVICE_UNAVAILABLE,
        LoginState::SetUp,
        Some("PolyZing cannot check logins right now. Try again shortly."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
    const SECOND: Duration = Duration::from_secs(1);

    fn at(offset: Duration) -> UtcMillis {
        NOW.saturating_add(offset)
    }

    fn peer(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    fn refused(retry_after: Duration, lockout: Lockout) -> Admission {
        Admission::Refused {
            retry_after,
            lockout,
        }
    }

    #[test]
    fn five_attempts_a_minute_are_admitted_and_the_sixth_locks_out() {
        let limiter = LoginLimiter::new();
        let account = TenantId::new(NOW);
        let ip = peer("192.0.2.1");
        for i in 0..5 {
            assert_eq!(
                limiter.admit(ip, account, at(i * SECOND)),
                Admission::Admitted,
                "{i}"
            );
        }
        assert_eq!(
            limiter.admit(ip, account, at(5 * SECOND)),
            refused(FIRST_LOCKOUT, Lockout::Started)
        );
        assert_eq!(
            limiter.admit(ip, account, at(65 * SECOND - Duration::from_millis(1))),
            refused(Duration::from_millis(1), Lockout::Ongoing)
        );
        assert_eq!(
            limiter.admit(ip, account, at(65 * SECOND)),
            Admission::Admitted
        );
    }

    #[test]
    fn attempts_older_than_the_window_do_not_count() {
        let limiter = LoginLimiter::new();
        let account = TenantId::new(NOW);
        for i in 0..20 {
            assert_eq!(
                limiter.admit(None, account, at(i * 15 * SECOND)),
                Admission::Admitted,
                "{i}"
            );
        }
    }

    #[test]
    fn lockouts_double_up_to_fifteen_minutes_and_reset_after_a_quiet_spell() {
        let limiter = LoginLimiter::new();
        let account = TenantId::new(NOW);
        let mut now = NOW;
        for expected in [1, 2, 4, 8, 15, 15] {
            for _ in 0..MAX_ATTEMPTS {
                assert_eq!(limiter.admit(None, account, now), Admission::Admitted);
            }
            let length = Duration::from_secs(expected * 60);
            assert_eq!(
                limiter.admit(None, account, now),
                refused(length, Lockout::Started)
            );
            now = now.saturating_add(length);
        }
        now = now.saturating_add(MAX_LOCKOUT);
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(limiter.admit(None, account, now), Admission::Admitted);
        }
        assert_eq!(
            limiter.admit(None, account, now),
            refused(FIRST_LOCKOUT, Lockout::Started)
        );
    }

    #[test]
    fn the_account_locks_out_whichever_peers_try() {
        let limiter = LoginLimiter::new();
        let account = TenantId::new(NOW);
        for i in 0..5 {
            let ip = peer(&format!("198.51.100.{i}"));
            assert_eq!(limiter.admit(ip, account, NOW), Admission::Admitted);
        }
        let fresh = peer("203.0.113.9");
        assert_eq!(
            limiter.admit(fresh, account, NOW),
            refused(FIRST_LOCKOUT, Lockout::Started)
        );
        assert_eq!(
            limiter.admit(fresh, account, NOW),
            refused(FIRST_LOCKOUT, Lockout::Ongoing)
        );
    }

    #[test]
    fn a_locked_peer_is_refused_on_every_account() {
        let limiter = LoginLimiter::new();
        let ip = peer("192.0.2.1");
        for i in 0..5 {
            let account = TenantId::new(at(i * SECOND));
            assert_eq!(limiter.admit(ip, account, NOW), Admission::Admitted);
        }
        let other_account = TenantId::new(at(Duration::from_secs(3600)));
        assert_eq!(
            limiter.admit(ip, other_account, NOW),
            refused(FIRST_LOCKOUT, Lockout::Started)
        );
        assert_eq!(
            limiter.admit(peer("192.0.2.2"), other_account, NOW),
            Admission::Admitted,
            "another peer on an account that is not locked"
        );
    }

    #[test]
    fn an_ipv6_peer_is_counted_by_its_64() {
        let limiter = LoginLimiter::new();
        for i in 0..5 {
            let ip = peer(&format!("2001:db8:1:2::{i}"));
            assert_eq!(
                limiter.admit(ip, TenantId::new(at(i * SECOND)), NOW),
                Admission::Admitted
            );
        }
        let same_64 = peer("2001:db8:1:2:ffff::1");
        let other_64 = peer("2001:db8:1:3::1");
        let account = TenantId::new(at(Duration::from_secs(3600)));
        assert_eq!(
            limiter.admit(same_64, account, NOW),
            refused(FIRST_LOCKOUT, Lockout::Started)
        );
        assert_eq!(limiter.admit(other_64, account, NOW), Admission::Admitted);
        assert_eq!(
            Subject::peer(peer("::ffff:192.0.2.1")),
            Subject::peer(peer("192.0.2.1"))
        );
    }

    #[test]
    fn a_success_forgets_the_peer_and_the_account() {
        let limiter = LoginLimiter::new();
        let account = TenantId::new(NOW);
        let ip = peer("192.0.2.1");
        for _ in 0..4 {
            assert_eq!(limiter.admit(ip, account, NOW), Admission::Admitted);
        }
        limiter.succeeded(ip, account);
        for _ in 0..5 {
            assert_eq!(limiter.admit(ip, account, NOW), Admission::Admitted);
        }
    }

    #[test]
    fn quiet_counters_are_forgotten() {
        let limiter = LoginLimiter::new();
        for i in 0..100 {
            let ip = peer(&format!("192.0.2.{i}"));
            let _ = limiter.admit(ip, TenantId::new(NOW), NOW);
        }
        assert!(limiter.state().counters.len() > 2);
        let later = NOW.saturating_add(MAX_LOCKOUT.saturating_add(FIRST_LOCKOUT));
        assert_eq!(
            limiter.admit(None, TenantId::new(NOW), later),
            Admission::Admitted
        );
        assert_eq!(limiter.state().counters.len(), 2);
    }

    #[test]
    fn failed_logins_are_audited_once_a_minute_per_account() {
        let limiter = LoginLimiter::new();
        let account = TenantId::new(NOW);
        let other = TenantId::new(at(SECOND));
        assert!(limiter.audit_failure(account, NOW));
        assert!(!limiter.audit_failure(account, at(SECOND)));
        assert!(limiter.audit_failure(other, at(SECOND)));
        assert!(!limiter.audit_failure(account, at(59 * SECOND)));
        assert!(limiter.audit_failure(account, at(60 * SECOND)));
    }

    #[test]
    fn forms_take_known_fields_once_each() {
        let fields = |body: &str| {
            form_fields(body.as_bytes(), ["password", "token"])
                .map(|values| values.map(|value| value.map(|value| value.to_string())))
        };
        assert_eq!(fields(""), Some([None, None]));
        assert_eq!(
            fields("token=a&password=p+w%26d"),
            Some([Some("p w&d".to_owned()), Some("a".to_owned())])
        );
        assert_eq!(fields("password="), Some([Some(String::new()), None]));
        assert_eq!(fields("password=a&password=b"), None);
        assert_eq!(fields("password=a&other=b"), None);
    }
}
