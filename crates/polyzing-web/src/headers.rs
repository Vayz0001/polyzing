//! Security headers: CSP `default-src 'self'` with no inline script, `frame-ancestors 'none'`,
//! nosniff, `Referrer-Policy: no-referrer`, and HSTS when `PUBLIC_URL` is https (A §9).

use axum::http::header::{
    CONTENT_SECURITY_POLICY, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue};
use url::Url;

/// The Content-Security-Policy of every response. Scripts and styles load only from this
/// origin's files (no inline code, no eval), no page may frame ours, and forms post only here.
pub const CSP: &str = "default-src 'self'; base-uri 'none'; form-action 'self'; \
                       frame-ancestors 'none'; object-src 'none'";

/// HSTS for one year. Without `includeSubDomains`: the instance usually lives on a host
/// of the owner's domain, whose other hosts it has no say over.
pub const HSTS: &str = "max-age=31536000";

/// Whether responses carry HSTS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Reached over plain http, such as loopback during setup: no HSTS.
    Plain,
    /// Reached over https through a TLS reverse proxy: HSTS.
    Https,
}

impl Transport {
    /// The transport `public_url`, `POLYZING_PUBLIC_URL`, names; plain when it is unset.
    #[must_use]
    pub fn of(public_url: Option<&Url>) -> Self {
        match public_url {
            Some(url) if url.scheme() == "https" => Self::Https,
            _ => Self::Plain,
        }
    }
}

/// Sets the security headers on a response's `headers`, replacing any a handler set.
pub fn apply(transport: Transport, headers: &mut HeaderMap) {
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    match transport {
        Transport::Https => {
            headers.insert(STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(HSTS));
        }
        Transport::Plain => {
            headers.remove(STRICT_TRANSPORT_SECURITY);
        }
    }
}
