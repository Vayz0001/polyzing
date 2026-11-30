//! CSRF: a per-session synchronizer token on every non-GET request and an `Origin` /
//! `Sec-Fetch-Site` check; API-key requests are exempt (A §9).
//!
//! The [`Principal`](crate::principal::Principal) extractor runs both checks on every session
//! request whose method is not GET or HEAD, so a handler that takes a principal is covered
//! without a layer of its own; requests with an API key skip them. Login and setup, which have no
//! session yet, run [`check_origin`] themselves. The token travels in the [`CSRF_HEADER`]
//! header, never in a URL: pages set it on their htmx requests with `hx-headers`, from
//! [`UserActor::csrf_token`](crate::principal::UserActor::csrf_token). Together with the
//! SameSite=Strict cookie, a page on another site can neither send the cookie nor read the token.

use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use polyzing_core::crypto::{CryptoError, SessionToken};
use polyzing_store::auth::CsrfToken;
use url::Url;

use crate::problem::about_blank;

/// The request header that carries the session's CSRF token.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// The fetch metadata header browsers send with every request (Fetch Metadata).
const SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Characters in an encoded token: 32 bytes as unpadded base64url.
const ENCODED_LEN: usize = 43;

/// Why a request failed the CSRF checks. Every one answers 403.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CsrfError {
    /// Neither `Origin` nor `Sec-Fetch-Site` says where the request came from.
    #[error("the request does not say which site sent it")]
    UnknownOrigin,
    /// `Origin` or `Sec-Fetch-Site` names another site.
    #[error("the request came from another site")]
    CrossOrigin,
    /// The session's token is missing.
    #[error("the CSRF token is missing")]
    MissingToken,
    /// The token is not the session's.
    #[error("the CSRF token is wrong")]
    WrongToken,
}

impl IntoResponse for CsrfError {
    fn into_response(self) -> Response {
        about_blank(StatusCode::FORBIDDEN, Some(&format!("Refused: {self}.")))
    }
}

/// Whether `method` reads only, and so needs no CSRF checks: GET and HEAD.
#[must_use]
pub fn is_safe(method: &Method) -> bool {
    *method == Method::GET || *method == Method::HEAD
}

/// Checks that the request came from one of this site's pages: `Sec-Fetch-Site`, when sent,
/// is `same-origin`; `Origin`, when sent, is `public_url`'s origin or `Host` over http or
/// https; and at least one of the two is sent, as every current browser does on a POST.
///
/// # Errors
///
/// [`CsrfError::UnknownOrigin`] when neither header is sent, [`CsrfError::CrossOrigin`] when
/// one names another site.
pub fn check_origin(headers: &HeaderMap, public_url: Option<&Url>) -> Result<(), CsrfError> {
    let fetch_site = headers.get(SEC_FETCH_SITE);
    let origin = headers.get(ORIGIN);
    if fetch_site.is_none() && origin.is_none() {
        return Err(CsrfError::UnknownOrigin);
    }
    if fetch_site.is_some_and(|site| site != "same-origin") {
        return Err(CsrfError::CrossOrigin);
    }
    match origin {
        Some(origin) if !is_own_origin(origin, headers.get(HOST), public_url) => {
            Err(CsrfError::CrossOrigin)
        }
        _ => Ok(()),
    }
}

/// Whether `origin` is `public_url`'s origin, or names the `Host` the request was sent to.
/// The second covers loopback access and a proxy that keeps `Host`; the first covers a proxy
/// that rewrites it.
fn is_own_origin(
    origin: &HeaderValue,
    host: Option<&HeaderValue>,
    public_url: Option<&Url>,
) -> bool {
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    if public_url.is_some_and(|url| url.origin().ascii_serialization() == origin) {
        return true;
    }
    let Some(host) = host.and_then(|host| host.to_str().ok()) else {
        return false;
    };
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .is_some_and(|authority| !authority.is_empty() && authority.eq_ignore_ascii_case(host))
}

/// Checks that the request carries the session's token in [`CSRF_HEADER`], comparing in
/// constant time.
///
/// # Errors
///
/// [`CsrfError::MissingToken`] without the header, [`CsrfError::WrongToken`] for any other
/// value than `expected`, a malformed one, or the header sent twice.
pub fn check_token(headers: &HeaderMap, expected: &CsrfToken) -> Result<(), CsrfError> {
    let mut values = headers.get_all(CSRF_HEADER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(if headers.contains_key(CSRF_HEADER) {
            CsrfError::WrongToken
        } else {
            CsrfError::MissingToken
        });
    };
    let presented = decode(value.as_bytes()).ok_or(CsrfError::WrongToken)?;
    if presented == *expected {
        Ok(())
    } else {
        Err(CsrfError::WrongToken)
    }
}

/// The token as pages embed it and requests send it back: unpadded base64url.
#[must_use]
pub fn encode(token: &CsrfToken) -> String {
    URL_SAFE_NO_PAD.encode(token.as_bytes())
}

/// The token `text` encodes, when it is exactly one canonical encoding.
fn decode(text: &[u8]) -> Option<CsrfToken> {
    if text.len() != ENCODED_LEN {
        return None;
    }
    let mut bytes = [0u8; CsrfToken::LEN];
    match URL_SAFE_NO_PAD.decode_slice(text, &mut bytes) {
        Ok(CsrfToken::LEN) => Some(CsrfToken::from_bytes(bytes)),
        _ => None,
    }
}

/// A new random token, for a new session.
///
/// # Errors
///
/// [`CryptoError::Random`] when the system random number generator fails.
pub fn generate() -> Result<CsrfToken, CryptoError> {
    // Core hands out the operating system's randomness only inside its tokens. The SHA-256 of a
    // fresh 256-bit session token, which is then dropped, is 256 bits nobody can predict.
    let token = SessionToken::generate()?;
    Ok(CsrfToken::from_bytes(*token.hash().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn only_get_and_head_are_safe() {
        assert!(is_safe(&Method::GET));
        assert!(is_safe(&Method::HEAD));
        for method in [
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ] {
            assert!(!is_safe(&method), "{method}");
        }
    }

    #[test]
    fn the_origin_must_be_this_site() {
        let public = Url::parse("https://alerts.example.com/").unwrap();
        let check = |pairs: &[(&str, &str)], public_url: Option<&Url>| {
            check_origin(&headers(pairs), public_url)
        };
        let host = ("host", "127.0.0.1:18080");
        assert_eq!(
            check(&[host, ("origin", "http://127.0.0.1:18080")], None),
            Ok(())
        );
        assert_eq!(
            check(&[host, ("sec-fetch-site", "same-origin")], None),
            Ok(())
        );
        assert_eq!(
            check(
                &[
                    host,
                    ("origin", "http://127.0.0.1:18080"),
                    ("sec-fetch-site", "same-origin")
                ],
                None
            ),
            Ok(())
        );
        let proxied = ("host", "alerts.example.com");
        assert_eq!(
            check(&[proxied, ("origin", "https://alerts.example.com")], None),
            Ok(())
        );
        assert_eq!(
            check(
                &[host, ("origin", "https://alerts.example.com")],
                Some(&public)
            ),
            Ok(()),
            "a proxy that rewrites Host"
        );
        assert_eq!(
            check(&[host, ("origin", "http://127.0.0.1:18080")], Some(&public)),
            Ok(()),
            "loopback access while a public URL is set"
        );

        assert_eq!(check(&[host], None), Err(CsrfError::UnknownOrigin));
        assert_eq!(check(&[], Some(&public)), Err(CsrfError::UnknownOrigin));
        for (name, value) in [
            ("origin", "https://evil.example"),
            ("origin", "http://127.0.0.1:18081"),
            ("origin", "http://127.0.0.1"),
            ("origin", "null"),
            ("origin", "http://"),
            ("origin", "ftp://127.0.0.1:18080"),
            ("origin", "http://127.0.0.1:18080/"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-site", "none"),
        ] {
            assert_eq!(
                check(&[host, (name, value)], Some(&public)),
                Err(CsrfError::CrossOrigin),
                "{name}: {value}"
            );
        }
        assert_eq!(
            check(
                &[
                    host,
                    ("origin", "http://127.0.0.1:18080"),
                    ("sec-fetch-site", "cross-site")
                ],
                None
            ),
            Err(CsrfError::CrossOrigin),
            "both are checked"
        );
        assert_eq!(
            check(&[("origin", "http://127.0.0.1:18080")], None),
            Err(CsrfError::CrossOrigin),
            "no Host to compare with"
        );
    }

    #[test]
    fn the_token_must_be_the_sessions_in_one_header() {
        let token = generate().unwrap();
        let text = encode(&token);
        assert_eq!(text.len(), ENCODED_LEN);
        let check = |pairs: &[(&str, &str)]| check_token(&headers(pairs), &token);
        assert_eq!(check(&[(CSRF_HEADER, &text)]), Ok(()));
        assert_eq!(check(&[]), Err(CsrfError::MissingToken));
        let other = encode(&generate().unwrap());
        let padded = format!("{text}=");
        let short = &text[..ENCODED_LEN - 1];
        let mut last_bit = text.clone().into_bytes();
        if let Some(last) = last_bit.last_mut() {
            *last = if *last == b'A' { b'B' } else { b'A' };
        }
        let last_bit = String::from_utf8(last_bit).unwrap();
        for wrong in [
            "",
            "x",
            short,
            padded.as_str(),
            other.as_str(),
            last_bit.as_str(),
        ] {
            assert_eq!(
                check(&[(CSRF_HEADER, wrong)]),
                Err(CsrfError::WrongToken),
                "{wrong}"
            );
        }
        assert_eq!(
            check(&[(CSRF_HEADER, &text), (CSRF_HEADER, &text)]),
            Err(CsrfError::WrongToken),
            "sent twice"
        );
    }

    #[test]
    fn generated_tokens_differ() {
        assert_ne!(generate().unwrap(), generate().unwrap());
    }
}
