//! Sessions: `__Host-pz_session` cookies (Secure, HttpOnly, SameSite=Strict), SHA-256 token hashes,
//! idle 8 h and absolute 7 d expiry (A §9).
//!
//! The cookie holds the 256-bit token; the store keeps only its SHA-256 (`SessionTokenHash`).
//! The `__Host-` prefix makes browsers refuse the cookie unless it is `Secure`, has `Path=/` and
//! no `Domain`, so no other host of the owner's domain can set or read it. Browsers treat
//! `http://localhost` and `http://127.0.0.1` as secure, so loopback access works without TLS;
//! remote access goes through a TLS reverse proxy (A §9).

use std::time::Duration;

use axum::http::header::COOKIE;
use axum::http::{HeaderMap, HeaderValue};
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{CryptoError, SessionToken};
use polyzing_core::ids::UserId;
use polyzing_store::auth::{CredentialRevision, NewSession, StoredSession, idle_expiry};

use crate::csrf;

/// The session cookie's name (A §9).
pub const SESSION_COOKIE: &str = "__Host-pz_session";

/// How long a session lives unused (A §9).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(8 * 3600);

/// How long a session lives however busy it is (A §9).
pub const ABSOLUTE_LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);

/// A request moves its session's idle expiry only when that gains at least this much, so a
/// busy session costs one write a minute rather than one per request.
pub const TOUCH_STEP: Duration = Duration::from_secs(60);

/// The session token in the request's `Cookie` headers: the first cookie named
/// [`SESSION_COOKIE`], when its value is a well-formed token.
#[must_use]
pub fn token_from(headers: &HeaderMap) -> Option<SessionToken> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .and_then(|(_, value)| SessionToken::parse(value).ok())
}

/// A fresh session for `user`, created at `now` from credentials at `revision`: the token for
/// the cookie, and the row to store.
///
/// # Errors
///
/// [`CryptoError::Random`] when the system random number generator fails.
pub fn new_session(
    user: UserId,
    revision: CredentialRevision,
    now: UtcMillis,
) -> Result<(SessionToken, NewSession), CryptoError> {
    let token = SessionToken::generate()?;
    let session = NewSession {
        token: token.hash(),
        user,
        credential_revision: revision,
        csrf: csrf::generate()?,
        created_at: now,
        idle_timeout: IDLE_TIMEOUT,
        absolute_expires_at: now.saturating_add(ABSOLUTE_LIFETIME),
    };
    Ok((token, session))
}

/// The `Set-Cookie` value that stores `token` for the session's absolute lifetime.
#[must_use]
pub fn set_cookie(token: &SessionToken) -> Option<HeaderValue> {
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Strict",
        token.expose_secret(),
        ABSOLUTE_LIFETIME.as_secs()
    );
    HeaderValue::from_str(&cookie).ok()
}

/// The `Set-Cookie` value that removes the session cookie.
#[must_use]
pub const fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-pz_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict",
    )
}

/// Whether a request at `now` should move `session`'s idle expiry: only when that gains at
/// least [`TOUCH_STEP`].
#[must_use]
pub fn needs_touch(session: &StoredSession, now: UtcMillis) -> bool {
    let next = idle_expiry(now, IDLE_TIMEOUT, session.absolute_expires_at);
    next.saturating_duration_since(session.idle_expires_at) >= TOUCH_STEP
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::TenantId;
    use polyzing_store::auth::CsrfToken;

    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn cookies(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(COOKIE, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn the_token_is_read_from_the_named_cookie_only() {
        let token = SessionToken::generate().unwrap();
        let text = token.expose_secret();
        let found = |values: &[&str]| token_from(&cookies(values)).map(|t| t.hash());
        assert_eq!(
            found(&[&format!("{SESSION_COOKIE}={text}")]),
            Some(token.hash())
        );
        assert_eq!(
            found(&[&format!("a=1; {SESSION_COOKIE}={text}; b=2")]),
            Some(token.hash())
        );
        assert_eq!(
            found(&["a=1", &format!("{SESSION_COOKIE}={text}")]),
            Some(token.hash())
        );
        assert_eq!(found(&[]), None);
        assert_eq!(found(&[&format!("pz_session={text}")]), None);
        assert_eq!(found(&[&format!("{SESSION_COOKIE}=")]), None);
        assert_eq!(found(&[&format!("{SESSION_COOKIE}={text}x")]), None);
        assert_eq!(found(&[&format!("{SESSION_COOKIE}=\"{text}\"")]), None);
        assert_eq!(
            found(&[&format!("{SESSION_COOKIE}=bad; {SESSION_COOKIE}={text}")]),
            None,
            "only the first cookie of the name counts"
        );
    }

    #[test]
    fn a_new_session_lives_eight_idle_hours_within_seven_days() {
        let user = UserId::new(NOW);
        let (token, session) = new_session(user, CredentialRevision::new(3), NOW).unwrap();
        assert_eq!(session.token, token.hash());
        assert_eq!(session.user, user);
        assert_eq!(session.credential_revision, CredentialRevision::new(3));
        assert_eq!(session.created_at, NOW);
        assert_eq!(
            session.idle_expires_at(),
            NOW.saturating_add(8 * Duration::from_secs(3600))
        );
        assert_eq!(
            session.absolute_expires_at,
            NOW.saturating_add(7 * 24 * Duration::from_secs(3600))
        );
        let (other_token, other) = new_session(user, CredentialRevision::new(3), NOW).unwrap();
        assert_ne!(other_token.hash(), token.hash());
        assert_ne!(other.csrf, session.csrf);
    }

    #[test]
    fn cookies_are_host_only_secure_http_only_and_strict() {
        let token = SessionToken::generate().unwrap();
        let set = set_cookie(&token).unwrap();
        let set = set.to_str().unwrap();
        assert_eq!(
            set,
            format!(
                "__Host-pz_session={}; Path=/; Max-Age=604800; Secure; HttpOnly; SameSite=Strict",
                token.expose_secret()
            )
        );
        let cleared = clear_cookie();
        assert!(
            cleared
                .to_str()
                .unwrap()
                .starts_with("__Host-pz_session=; ")
        );
        assert!(cleared.to_str().unwrap().contains("Max-Age=0"));
    }

    fn stored(idle_expires_at: UtcMillis, absolute_expires_at: UtcMillis) -> StoredSession {
        StoredSession {
            tenant: TenantId::new(NOW),
            user: UserId::new(NOW),
            csrf: CsrfToken::from_bytes([1; CsrfToken::LEN]),
            created_at: NOW,
            idle_expires_at,
            absolute_expires_at,
        }
    }

    #[test]
    fn a_session_is_touched_at_most_once_a_minute_and_never_past_its_end() {
        let far = NOW.saturating_add(ABSOLUTE_LIFETIME);
        let fresh = stored(NOW.saturating_add(IDLE_TIMEOUT), far);
        assert!(!needs_touch(&fresh, NOW));
        assert!(!needs_touch(
            &fresh,
            NOW.saturating_add(Duration::from_secs(59))
        ));
        assert!(needs_touch(&fresh, NOW.saturating_add(TOUCH_STEP)));
        let ending = stored(far, far);
        assert!(!needs_touch(
            &ending,
            far.saturating_sub(Duration::from_secs(1))
        ));
        let clock_stepped_back = stored(NOW.saturating_add(IDLE_TIMEOUT), far);
        assert!(!needs_touch(&clock_stepped_back, NOW.saturating_sub(HOUR)));
    }

    const HOUR: Duration = Duration::from_secs(3600);
}
