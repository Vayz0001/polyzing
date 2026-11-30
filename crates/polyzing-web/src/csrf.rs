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
use url::{Host, Url};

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
    /// `Origin` is not direct loopback access and no public URL is set to compare it with: a
    /// browser on another machine, which needs `POLYZING_PUBLIC_URL`, or another site.
    #[error(
        "the request came from another site or machine; remote access needs POLYZING_PUBLIC_URL"
    )]
    NoPublicUrl,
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

/// Checks that the request came from one of this site's pages. `Sec-Fetch-Site`, when sent,
/// must be `same-origin`. `Origin`, when sent, must be this site's: exactly `public_url`'s
/// origin, scheme included, or direct loopback access (`http://` and a loopback `Host`, such
/// as `http://127.0.0.1:18080`). `Origin: null`, which browsers send on their own form posts
/// under `Referrer-Policy: no-referrer`, passes only with `Sec-Fetch-Site: same-origin`. At
/// least one of the two headers must be sent, as every current browser does on a POST.
///
/// # Errors
///
/// [`CsrfError::UnknownOrigin`] when neither header is sent, [`CsrfError::CrossOrigin`] when
/// one names another site or a null origin has no fetch metadata to vouch for it, and
/// [`CsrfError::NoPublicUrl`] for any other origin than loopback while no public URL is set.
pub fn check_origin(headers: &HeaderMap, public_url: Option<&Url>) -> Result<(), CsrfError> {
    let same_origin_fetch = match headers.get(SEC_FETCH_SITE) {
        None => false,
        Some(site) if site == "same-origin" => true,
        Some(_) => return Err(CsrfError::CrossOrigin),
    };
    match headers.get(ORIGIN) {
        None if same_origin_fetch => Ok(()),
        None => Err(CsrfError::UnknownOrigin),
        Some(origin) if origin == "null" && same_origin_fetch => Ok(()),
        Some(origin) if origin == "null" => Err(CsrfError::CrossOrigin),
        Some(origin) if is_own_origin(origin, headers.get(HOST), public_url) => Ok(()),
        Some(_) if public_url.is_none() => Err(CsrfError::NoPublicUrl),
        Some(_) => Err(CsrfError::CrossOrigin),
    }
}

/// Whether `origin` is `public_url`'s origin exactly, or direct loopback access.
fn is_own_origin(
    origin: &HeaderValue,
    host: Option<&HeaderValue>,
    public_url: Option<&Url>,
) -> bool {
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    public_url.is_some_and(|url| url.origin().ascii_serialization() == origin)
        || is_loopback_origin(origin, host)
}

/// Whether `origin` is a browser on this machine reaching the server directly: `http://` and
/// the very `Host` the request was sent to, which names localhost or a loopback address.
/// PolyZing serves plain http, so that is how loopback access looks; any other origin must be
/// the configured public one, so an http page cannot pass for an https deployment and a rebound
/// hostname cannot pass for loopback.
fn is_loopback_origin(origin: &str, host: Option<&HeaderValue>) -> bool {
    let Some(host) = host.and_then(|host| host.to_str().ok()) else {
        return false;
    };
    let plain_authority = !host.is_empty() && !host.contains(['/', '\\', '@', '?', '#']);
    if !plain_authority || origin.strip_prefix("http://") != Some(host) {
        return false;
    }
    let Ok(url) = Url::parse(&format!("http://{host}/")) else {
        return false;
    };
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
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

    /// Request headers, the public URL, and what the case is about.
    type Case<'a> = (&'a [(&'a str, &'a str)], Option<&'a Url>, &'a str);

    /// A refused case: its headers, the public URL, the error expected, and what it is about.
    type Refused<'a> = (
        &'a [(&'a str, &'a str)],
        Option<&'a Url>,
        CsrfError,
        &'a str,
    );

    #[test]
    fn the_origin_must_be_this_site() {
        let public = Url::parse("https://alerts.example.com/").unwrap();
        let check = |pairs: &[(&str, &str)], public_url: Option<&Url>| {
            check_origin(&headers(pairs), public_url)
        };
        let loopback = ("host", "127.0.0.1:18080");
        let proxied = ("host", "alerts.example.com");
        let accepted: [Case<'_>; 9] = [
            (
                &[loopback, ("origin", "http://127.0.0.1:18080")],
                None,
                "loopback",
            ),
            (
                &[
                    ("host", "localhost:18080"),
                    ("origin", "http://localhost:18080"),
                ],
                None,
                "localhost",
            ),
            (
                &[("host", "[::1]:18080"), ("origin", "http://[::1]:18080")],
                None,
                "IPv6 loopback",
            ),
            (
                &[loopback, ("sec-fetch-site", "same-origin")],
                None,
                "fetch metadata alone",
            ),
            (
                &[
                    loopback,
                    ("origin", "http://127.0.0.1:18080"),
                    ("sec-fetch-site", "same-origin"),
                ],
                None,
                "both",
            ),
            (
                &[proxied, ("origin", "https://alerts.example.com")],
                Some(&public),
                "public",
            ),
            (
                &[loopback, ("origin", "https://alerts.example.com")],
                Some(&public),
                "Host rewritten",
            ),
            (
                &[loopback, ("origin", "http://127.0.0.1:18080")],
                Some(&public),
                "loopback too",
            ),
            (
                &[
                    proxied,
                    ("origin", "null"),
                    ("sec-fetch-site", "same-origin"),
                ],
                Some(&public),
                "null vouched for",
            ),
        ];
        for (pairs, public_url, case) in accepted {
            assert_eq!(check(pairs, public_url), Ok(()), "{case}");
        }

        assert_eq!(check(&[loopback], None), Err(CsrfError::UnknownOrigin));
        assert_eq!(check(&[], Some(&public)), Err(CsrfError::UnknownOrigin));
        let cross = CsrfError::CrossOrigin;
        let unset = CsrfError::NoPublicUrl;
        let refused: [Refused<'_>; 20] = [
            (
                &[proxied, ("origin", "http://alerts.example.com")],
                Some(&public),
                cross,
                "http on https",
            ),
            (
                &[loopback, ("origin", "http://alerts.example.com")],
                Some(&public),
                cross,
                "http, Host rewritten",
            ),
            (
                &[proxied, ("origin", "https://alerts.example.com:8443")],
                Some(&public),
                cross,
                "another port",
            ),
            (
                &[loopback, ("origin", "https://evil.example")],
                Some(&public),
                cross,
                "another site",
            ),
            (
                &[proxied, ("origin", "https://alerts.example.com")],
                None,
                unset,
                "no public URL set",
            ),
            (
                &[proxied, ("origin", "http://alerts.example.com")],
                None,
                unset,
                "plain LAN host",
            ),
            (
                &[loopback, ("origin", "https://127.0.0.1:18080")],
                None,
                unset,
                "https on loopback",
            ),
            (
                &[
                    ("host", "evil.example:18080"),
                    ("origin", "http://evil.example:18080"),
                ],
                None,
                unset,
                "rebound",
            ),
            (
                &[("host", "a.localhost"), ("origin", "http://a.localhost")],
                None,
                unset,
                "a localhost subdomain",
            ),
            (
                &[("host", "x@127.0.0.1"), ("origin", "http://x@127.0.0.1")],
                None,
                unset,
                "userinfo",
            ),
            (
                &[("host", "127.0.0.1/x"), ("origin", "http://127.0.0.1/x")],
                None,
                unset,
                "a path",
            ),
            (
                &[loopback, ("origin", "http://127.0.0.1:18081")],
                None,
                unset,
                "another loopback port",
            ),
            (
                &[loopback, ("origin", "http://127.0.0.1")],
                None,
                unset,
                "no port",
            ),
            (
                &[loopback, ("origin", "http://127.0.0.1:18080/")],
                None,
                unset,
                "a trailing slash",
            ),
            (
                &[("origin", "http://127.0.0.1:18080")],
                None,
                unset,
                "no Host to compare with",
            ),
            (&[loopback, ("origin", "null")], None, cross, "null alone"),
            (
                &[
                    loopback,
                    ("origin", "null"),
                    ("sec-fetch-site", "cross-site"),
                ],
                None,
                cross,
                "null, cross-site",
            ),
            (
                &[loopback, ("sec-fetch-site", "cross-site")],
                None,
                cross,
                "cross-site",
            ),
            (
                &[loopback, ("sec-fetch-site", "same-site")],
                None,
                cross,
                "same-site",
            ),
            (&[loopback, ("sec-fetch-site", "none")], None, cross, "none"),
        ];
        for (pairs, public_url, error, case) in refused {
            assert_eq!(check(pairs, public_url), Err(error), "{case}");
        }
        assert_eq!(
            check(
                &[
                    loopback,
                    ("origin", "http://127.0.0.1:18080"),
                    ("sec-fetch-site", "cross-site")
                ],
                None
            ),
            Err(CsrfError::CrossOrigin),
            "both are checked"
        );
    }

    #[tokio::test]
    async fn only_the_missing_public_url_refusal_names_it() {
        let detail = |error: CsrfError| async move {
            let body = axum::body::to_bytes(error.into_response().into_body(), 4096)
                .await
                .unwrap();
            String::from_utf8(body.to_vec()).unwrap()
        };
        let hint = "remote access needs POLYZING_PUBLIC_URL";
        assert!(detail(CsrfError::NoPublicUrl).await.contains(hint));
        for error in [
            CsrfError::UnknownOrigin,
            CsrfError::CrossOrigin,
            CsrfError::MissingToken,
            CsrfError::WrongToken,
        ] {
            assert!(
                !detail(error).await.contains("POLYZING_PUBLIC_URL"),
                "{error:?}"
            );
        }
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
