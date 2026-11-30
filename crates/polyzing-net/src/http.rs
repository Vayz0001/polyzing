//! HTTP clients per kind (Polymarket, RPC, egress) with per-kind timeouts, every constructor
//! calling `tls::ensure_provider` first (A §3.10, §13).
//!
//! A send runs against one deadline on the caller's `Clock`, the kind's `total` from the start:
//! connecting, retries, the response and its body. A connect that fails, or a connection reset
//! before any response, is retried with full-jitter backoff (A §3.11) while the deadline allows;
//! the CloudFront hosts reset about half of fresh TLS handshakes. Redirects are never followed,
//! and reqwest errors are kept without their URL, since a webhook URL can carry a secret.
//!
//! Response bodies are capped per kind. An egress body over [`EGRESS_BODY_LIMIT`] is cut there
//! and marked truncated, because a webhook's answer only matters for its status; a Polymarket or
//! RPC body over [`API_BODY_LIMIT`] is an error, since a cut JSON document is useless.

use std::error::Error as StdError;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode, redirect};
use url::Url;

use crate::backoff::{Backoff, CONNECT};
use crate::egress::{EgressError, EgressPolicy, EgressResolver, Scheme};
use crate::tls::{TlsError, ensure_provider};

/// The most of an egress response body that is read (A §13).
pub const EGRESS_BODY_LIMIT: usize = 64 * 1024;

/// The largest Polymarket or RPC response body: a full `/v2/trades` page or an `eth_getLogs`
/// chunk fits with room to spare.
pub const API_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// Idle pooled connections are kept this long (A §3.11).
const POOL_IDLE: Duration = Duration::from_secs(90);

const USER_AGENT: &str = concat!("polyzing/", env!("CARGO_PKG_VERSION"));

/// What a client talks to; each kind has its own timeouts and body limit.
#[derive(Clone, Debug)]
pub enum ClientKind {
    /// Polymarket's public HTTP APIs: Data API, Gamma and CLOB REST.
    Polymarket,
    /// JSON-RPC to a Polygon provider.
    Rpc,
    /// Outbound webhooks to user-supplied URLs, through `policy` at every send.
    Egress(EgressPolicy),
}

/// A kind's timeouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// One connect: DNS, TCP and TLS.
    pub connect: Duration,
    /// The whole send, retries and body included.
    pub total: Duration,
}

impl ClientKind {
    /// The kind's timeouts. Webhooks get 5 s to connect and 15 s in all (A §7.3); RPC 5 s in
    /// all, since the free providers give up on a call after 2 s themselves (A §3.10).
    #[must_use]
    pub const fn timeouts(&self) -> Timeouts {
        match self {
            Self::Polymarket => Timeouts {
                connect: Duration::from_secs(5),
                total: Duration::from_secs(10),
            },
            Self::Rpc => Timeouts {
                connect: Duration::from_secs(3),
                total: Duration::from_secs(5),
            },
            Self::Egress(_) => Timeouts {
                connect: Duration::from_secs(5),
                total: Duration::from_secs(15),
            },
        }
    }

    /// The most of a response body the kind reads.
    #[must_use]
    pub const fn body_limit(&self) -> usize {
        match self {
            Self::Polymarket | Self::Rpc => API_BODY_LIMIT,
            Self::Egress(_) => EGRESS_BODY_LIMIT,
        }
    }

    const fn truncates(&self) -> bool {
        matches!(self, Self::Egress(_))
    }
}

/// A request for [`HttpClient::send`].
#[derive(Clone, Debug)]
pub struct Request {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
}

impl Request {
    /// A GET of `url`.
    #[must_use]
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    /// A POST of `body` to `url`, of type `content_type`.
    #[must_use]
    pub fn post(url: Url, content_type: HeaderValue, body: Vec<u8>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, content_type);
        Self {
            method: Method::POST,
            url,
            headers,
            body: Some(body),
        }
    }

    /// The request with `name` set to `value`, replacing an earlier value.
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// The URL.
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.url
    }
}

/// A response and its body.
#[derive(Clone, Debug)]
pub struct Response {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body, or its first [`ClientKind::body_limit`] bytes when `truncated`.
    pub body: Vec<u8>,
    /// Whether the body went on past the limit; only egress clients cut bodies.
    pub truncated: bool,
}

/// Why a send failed.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// The process-wide TLS provider is not PolyZing's.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// reqwest refused the client's configuration.
    #[error("building the HTTP client failed: {0}")]
    Build(reqwest::Error),
    /// The egress policy refused the target at send.
    #[error(transparent)]
    Egress(#[from] EgressError),
    /// Connecting kept failing until the deadline left no room for another attempt.
    #[error("connecting failed: {0}")]
    Connect(reqwest::Error),
    /// The request failed after connecting: a malformed or cut-off response.
    #[error("the request failed: {0}")]
    Request(reqwest::Error),
    /// No complete response within the kind's total timeout.
    #[error("no complete response within {0:?}")]
    Timeout(Duration),
    /// A Polymarket or RPC body over [`API_BODY_LIMIT`].
    #[error("the {status} response body is over {limit} bytes")]
    BodyTooLarge {
        /// The response's status.
        status: StatusCode,
        /// The limit it went over.
        limit: usize,
    },
}

/// An HTTP client of one [`ClientKind`]. Clones share connections.
#[derive(Clone, Debug)]
pub struct HttpClient {
    kind: ClientKind,
    clock: Arc<dyn Clock>,
    client: reqwest::Client,
    /// Egress only, with an allowlist: plain http, resolving to allowlisted addresses only.
    plain: Option<reqwest::Client>,
}

impl HttpClient {
    /// A client of `kind` whose waits run on `clock`. Installs the ring TLS provider first.
    ///
    /// # Errors
    ///
    /// [`HttpError::Tls`] when another TLS provider was installed first, and
    /// [`HttpError::Build`] when reqwest refuses the configuration.
    pub fn new(kind: ClientKind, clock: Arc<dyn Clock>) -> Result<Self, HttpError> {
        ensure_provider()?;
        let (client, plain) = match &kind {
            ClientKind::Polymarket | ClientKind::Rpc => (build(builder(&kind))?, None),
            ClientKind::Egress(policy) => {
                let https = builder(&kind)
                    .https_only(true)
                    .dns_resolver(EgressResolver::new(policy.clone(), Scheme::Https));
                let plain = if policy.allowlist().is_empty() {
                    None
                } else {
                    let http = builder(&kind)
                        .dns_resolver(EgressResolver::new(policy.clone(), Scheme::Http));
                    Some(build(http)?)
                };
                (build(https)?, plain)
            }
        };
        Ok(Self {
            kind,
            clock,
            client,
            plain,
        })
    }

    /// The client's kind.
    #[must_use]
    pub const fn kind(&self) -> &ClientKind {
        &self.kind
    }

    /// Sends `request` and reads the response, all within the kind's total timeout.
    ///
    /// # Errors
    ///
    /// [`HttpError`]: the egress policy refused the target, connecting kept failing, the
    /// response was malformed or too large, or the deadline passed.
    pub async fn send(&self, request: Request) -> Result<Response, HttpError> {
        let client = self.client_for(&request.url)?;
        let total = self.kind.timeouts().total;
        let deadline = self.clock.now().saturating_add(total);
        tokio::select! {
            biased;
            () = self.clock.sleep_until(deadline) => Err(HttpError::Timeout(total)),
            sent = self.send_with_retries(client, &request, deadline) => sent,
        }
    }

    fn client_for(&self, url: &Url) -> Result<&reqwest::Client, HttpError> {
        let ClientKind::Egress(policy) = &self.kind else {
            return Ok(&self.client);
        };
        match policy.check_before_send(url)? {
            Scheme::Https => Ok(&self.client),
            Scheme::Http => self
                .plain
                .as_ref()
                .ok_or(HttpError::Egress(EgressError::PlainHttp)),
        }
    }

    async fn send_with_retries(
        &self,
        client: &reqwest::Client,
        request: &Request,
        deadline: UtcMillis,
    ) -> Result<Response, HttpError> {
        let mut backoff = Backoff::full_jitter(CONNECT);
        loop {
            let failed = match self.attempt(client, request).await {
                Ok(response) => return Ok(response),
                Err(Failure::Final(err)) => return Err(err),
                Err(Failure::Connect(err)) => err,
            };
            let resume = self.clock.now().saturating_add(backoff.next_delay());
            if resume >= deadline {
                return Err(HttpError::Connect(failed));
            }
            tracing::debug!(error = %failed, attempt = backoff.failures(), "retrying a failed connect");
            self.clock.sleep_until(resume).await;
        }
    }

    async fn attempt(
        &self,
        client: &reqwest::Client,
        request: &Request,
    ) -> Result<Response, Failure> {
        let mut outgoing = client
            .request(request.method.clone(), request.url.clone())
            .headers(request.headers.clone());
        if let Some(body) = &request.body {
            outgoing = outgoing.body(body.clone());
        }
        let mut response = outgoing.send().await.map_err(classify)?;
        let status = response.status();
        let headers = std::mem::take(response.headers_mut());
        let limit = self.kind.body_limit();
        let too_large = Failure::Final(HttpError::BodyTooLarge { status, limit });
        let declared = response
            .content_length()
            .map(|length| usize::try_from(length).unwrap_or(usize::MAX));
        if !self.kind.truncates() && declared.is_some_and(|length| length > limit) {
            return Err(too_large);
        }
        let mut body = Vec::with_capacity(declared.unwrap_or(0).min(limit));
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| Failure::Final(HttpError::Request(err.without_url())))?
        {
            let room = limit.saturating_sub(body.len());
            if chunk.len() > room {
                if !self.kind.truncates() {
                    return Err(too_large);
                }
                body.extend_from_slice(chunk.get(..room).unwrap_or_default());
                return Ok(Response {
                    status,
                    headers,
                    body,
                    truncated: true,
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            status,
            headers,
            body,
            truncated: false,
        })
    }
}

/// How one attempt failed.
enum Failure {
    /// Before any response, in a way another attempt may fix.
    Connect(reqwest::Error),
    /// For good.
    Final(HttpError),
}

/// Sorts a failed send: an egress refusal, a connect failure or reset worth retrying, or
/// anything else.
fn classify(err: reqwest::Error) -> Failure {
    if let Some(refused) = find_cause::<EgressError>(&err) {
        return Failure::Final(HttpError::Egress(refused.clone()));
    }
    let err = err.without_url();
    let reset = find_cause::<io::Error>(&err).is_some_and(|io| {
        matches!(
            io.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        )
    });
    if err.is_connect() || reset {
        Failure::Connect(err)
    } else {
        Failure::Final(HttpError::Request(err))
    }
}

/// The first error of type `T` in `err`'s chain of causes.
fn find_cause<'a, T: StdError + 'static>(err: &'a (dyn StdError + 'static)) -> Option<&'a T> {
    let mut next = Some(err);
    while let Some(current) = next {
        if let Some(found) = current.downcast_ref::<T>() {
            return Some(found);
        }
        next = current.source();
    }
    None
}

/// What every kind shares: no proxy from the environment, so egress checks the address it
/// really connects to and tests stay on loopback, and no redirects.
fn builder(kind: &ClientKind) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(kind.timeouts().connect)
        .pool_idle_timeout(POOL_IDLE)
        .redirect(redirect::Policy::none())
        .no_proxy()
}

fn build(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, HttpError> {
    builder.build().map_err(HttpError::Build)
}
