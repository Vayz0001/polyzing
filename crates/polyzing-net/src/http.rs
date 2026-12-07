//! HTTP clients per kind (Polymarket, RPC, egress, Discord) with per-kind timeouts, every
//! constructor calling `tls::ensure_provider` first (A §3.10, §7.4, §13).
//!
//! A send runs against one deadline on the caller's `Clock`, the kind's `total` from the start:
//! waiting for the host, connecting, retries, the response and its body.
//!
//! Connect pacing is per host and shared by every request through one client (A §3.11). Fresh
//! connects to a host start at least [`STAGGER`] apart: reqwest asks the resolver only to open a
//! fresh connection, and when it is not the host's turn the resolver refuses at once, before
//! DNS, so the send waits for the turn on the `Clock`, outside reqwest's real-time connect
//! timeout, and tries again; a pooled connection may be free by then. Waiting for a turn is
//! queueing, never a failure. A host whose attempts fail is tried again only when its backoff
//! allows, so successive requests keep to its cadence, one try every 30 s once it counts as down;
//! failures within one stagger of each other count once, so requests failing together in one
//! outage are one failure. Hosts given as literal addresses, which reqwest connects to without
//! resolving, share the backoff but are not staggered.
//!
//! A failure before anything was sent (connect, TLS, connect timeout) is retried for every
//! method. A connection reset or closed after the request may have been written is retried only
//! for idempotent methods: a POST gets it back, so a delivery actor counts the attempt instead of
//! the client sending it again silently. Redirects are never followed and proxy variables are
//! ignored. Errors keep only a [`TransportError`] category, because reqwest's errors carry the
//! URL and the resolved peer, and either can be a secret.
//!
//! Response bodies are capped per kind. An egress body over [`EGRESS_BODY_LIMIT`] is cut there
//! and marked truncated, because a webhook's answer only matters for its status; a Polymarket or
//! RPC body over [`API_BODY_LIMIT`] is an error, since a cut JSON document is useless.
//!
//! A Discord client sends only to its [`DiscordOrigin`]: `https://discord.com`, or the origin the
//! admin setting `POLYZING_DISCORD_PROXY` names instead, the only place plain http reaches
//! Discord. It never retries: Discord's answers, 429 and its waits included, and every failure go
//! back to the delivery actor, which owns retries (A §7.3). Its body is cut at
//! [`DISCORD_BODY_LIMIT`], since only the message id at its start matters.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode, redirect};
use url::Url;

use crate::backoff::{CONNECT, HostBackoff, STAGGER, Stagger};
use crate::egress::{EgressError, EgressPolicy, EgressResolver, Scheme, masked_url};
use crate::tls::{TlsError, ensure_provider};

/// The most of an egress response body that is read (A §13).
pub const EGRESS_BODY_LIMIT: usize = 64 * 1024;

/// The most of a Discord response body that is read: a message with one full embed fits.
pub const DISCORD_BODY_LIMIT: usize = 64 * 1024;

/// The largest Polymarket or RPC response body: a full `/v2/trades` page or an `eth_getLogs`
/// chunk fits with room to spare.
pub const API_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// Idle pooled connections are kept this long (A §3.11).
const POOL_IDLE: Duration = Duration::from_secs(90);

const USER_AGENT: &str = concat!("polyzing/", env!("CARGO_PKG_VERSION"));

/// hyper's message for a connection that closed before the response was complete. hyper is not
/// a dependency this crate can name, so its error is recognised by this message; the lockfile
/// pins hyper, and the tests of a closed connection fail if the message changes.
const EARLY_CLOSE: &str = "connection closed before message completed";

/// What a client talks to; each kind has its own timeouts and body limit.
#[derive(Clone, Debug)]
pub enum ClientKind {
    /// Polymarket's public HTTP APIs: Data API, Gamma and CLOB REST.
    Polymarket,
    /// JSON-RPC to a Polygon provider.
    Rpc,
    /// Outbound webhooks to user-supplied URLs, through `policy` at every send.
    Egress(EgressPolicy),
    /// Discord's HTTP API at this origin, without retries.
    Discord(DiscordOrigin),
}

/// A kind's timeouts.
///
/// `total` runs on the client's `Clock`. `connect` is the one wait in this crate that does
/// not: reqwest enforces it on tokio's real-time timer and has no hook for another clock. It
/// covers DNS, TCP and TLS only, never the wait for a host's turn. The `total` deadline bounds
/// it in tests, and when it fires the send sees [`TransportError::Timeout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// One connect: DNS, TCP and TLS.
    pub connect: Duration,
    /// The whole send, waits and retries and body included.
    pub total: Duration,
}

impl ClientKind {
    /// The kind's timeouts. Webhooks get 5 s to connect and 15 s in all and Discord 10 s in all
    /// (A §7.3); RPC 5 s in all, since the free providers give up on a call after 2 s
    /// themselves (A §3.10).
    #[must_use]
    pub const fn timeouts(&self) -> Timeouts {
        match self {
            Self::Polymarket | Self::Discord(_) => Timeouts {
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
            Self::Discord(_) => DISCORD_BODY_LIMIT,
        }
    }

    const fn truncates(&self) -> bool {
        matches!(self, Self::Egress(_) | Self::Discord(_))
    }

    /// Whether a failed attempt may be made again within the send.
    const fn retries(&self) -> bool {
        !matches!(self, Self::Discord(_))
    }
}

/// Where a Discord client sends: `https://discord.com`, or a replacement origin the admin set
/// (`POLYZING_DISCORD_PROXY`), such as a fake Discord in tests. Only an origin: a scheme of
/// http or https, a host and a port; never a user name, password, path, query or fragment.
/// `Debug` and `Display` show the origin, which holds no secret.
#[derive(Clone, PartialEq, Eq)]
pub struct DiscordOrigin(Origin);

#[derive(Clone, PartialEq, Eq)]
enum Origin {
    Discord,
    Replacement(Url),
}

/// Why a text is not a [`DiscordOrigin`], or a path not one to send to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DiscordOriginError {
    /// Not an absolute URL.
    #[error("not an absolute URL")]
    NotAUrl,
    /// A scheme other than http or https.
    #[error("the scheme must be http or https")]
    Scheme,
    /// No host.
    #[error("a host is required")]
    NoHost,
    /// A user name or password.
    #[error("a user name or password is not allowed")]
    Credentials,
    /// More than an origin: a path, a query or a fragment.
    #[error("only an origin is allowed: no path, query or fragment")]
    NotAnOrigin,
    /// A request path that does not start with `/` or leaves the origin.
    #[error("the request path must start with / and stay on the origin")]
    Path,
}

impl DiscordOrigin {
    /// Discord's own origin.
    pub const DISCORD: &'static str = "https://discord.com";

    /// `https://discord.com`.
    #[must_use]
    pub const fn discord() -> Self {
        Self(Origin::Discord)
    }

    /// The replacement origin `text`, such as `http://127.0.0.1:18090`. A trailing `/` is the
    /// empty path and allowed.
    ///
    /// # Errors
    ///
    /// [`DiscordOriginError`] for anything but an http or https origin.
    pub fn replacement(text: &str) -> Result<Self, DiscordOriginError> {
        let url = Url::parse(text).map_err(|_| DiscordOriginError::NotAUrl)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(DiscordOriginError::Scheme);
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(DiscordOriginError::NoHost);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(DiscordOriginError::Credentials);
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(DiscordOriginError::NotAnOrigin);
        }
        Ok(Self(Origin::Replacement(url)))
    }

    /// Whether the admin replaced Discord's origin.
    #[must_use]
    pub const fn is_replaced(&self) -> bool {
        matches!(self.0, Origin::Replacement(_))
    }

    /// Whether `url` is on this origin: the same scheme, host and effective port. A Discord
    /// client refuses any other before resolving or connecting, so an http replacement origin
    /// never opens plain http to another host.
    #[must_use]
    pub fn admits(&self, url: &Url) -> bool {
        let (scheme, host, port) = match &self.0 {
            Origin::Discord => ("https", Some("discord.com"), Some(443)),
            Origin::Replacement(origin) => (
                origin.scheme(),
                origin.host_str(),
                origin.port_or_known_default(),
            ),
        };
        url.scheme() == scheme && url.host_str() == host && url.port_or_known_default() == port
    }

    /// Whether requests go over https: always for Discord's own origin.
    #[must_use]
    pub fn is_https(&self) -> bool {
        match &self.0 {
            Origin::Discord => true,
            Origin::Replacement(url) => url.scheme() == "https",
        }
    }

    /// A POST of the JSON `body` to `path_and_query` on this origin, such as
    /// `/api/v10/webhooks/1/token?wait=true`.
    ///
    /// # Errors
    ///
    /// [`DiscordOriginError::Path`] when `path_and_query` does not start with `/` or the URL
    /// it makes is not on this origin.
    pub fn post_json(
        &self,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<Request, DiscordOriginError> {
        if !path_and_query.starts_with('/') {
            return Err(DiscordOriginError::Path);
        }
        let origin = self.to_string();
        let url = Url::parse(&format!("{origin}{path_and_query}"))
            .map_err(|_| DiscordOriginError::Path)?;
        if url.origin().ascii_serialization() != origin {
            return Err(DiscordOriginError::Path);
        }
        Ok(Request::post(
            url,
            HeaderValue::from_static("application/json"),
            body,
        ))
    }
}

impl fmt::Display for DiscordOrigin {
    /// The origin, without a trailing `/`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Origin::Discord => f.write_str(Self::DISCORD),
            Origin::Replacement(url) => f.write_str(&url.origin().ascii_serialization()),
        }
    }
}

impl fmt::Debug for DiscordOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DiscordOrigin")
            .field(&format_args!("{self}"))
            .finish()
    }
}

/// A request for [`HttpClient::send`]. `Debug` shows only the origin of its URL
/// ([`masked_url`]): scheme, host and port. A keyed RPC provider's host can carry its key, so
/// RPC callers never format a request; nothing in [`HttpClient::send`] does either.
#[derive(Clone)]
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

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &format_args!("{}", masked_url(&self.url)))
            .field("headers", &self.headers)
            .field("body", &self.body)
            .finish()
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
    /// Whether the body went on past the limit; only egress clients cut bodies. For an egress body
    /// of unknown length that fills the limit exactly it means possibly truncated: reading on to
    /// find out could wait as long as the peer stalls.
    pub truncated: bool,
}

/// What failed on the wire, as a category only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum TransportError {
    /// No TCP connection: refused, unreachable, or the name did not resolve.
    #[error("connecting failed")]
    Connect,
    /// The TLS handshake failed or was cut off.
    #[error("the TLS handshake failed")]
    Tls,
    /// Connecting took longer than the kind's connect timeout.
    #[error("connecting timed out")]
    Timeout,
    /// The connection was reset or closed after the request may have been written, before the
    /// response head was complete.
    #[error("the connection closed before a response")]
    Reset,
    /// The response body was cut off or could not be read.
    #[error("the response body could not be read")]
    Body,
    /// The response was not valid HTTP.
    #[error("the response was not valid HTTP")]
    Status,
}

impl TransportError {
    /// Whether the failure came before any of the request was sent, so sending it again cannot
    /// deliver it twice.
    #[must_use]
    pub const fn before_sending(self) -> bool {
        matches!(self, Self::Connect | Self::Tls | Self::Timeout)
    }
}

/// Why a send failed.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// The process-wide TLS provider is not PolyZing's.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// reqwest refused the client's configuration, or a Discord client was given a request off
    /// its origin. Nothing was sent; the text never holds the URL.
    #[error("building the HTTP client failed: {0}")]
    Build(String),
    /// The egress policy refused the target at send.
    #[error(transparent)]
    Egress(#[from] EgressError),
    /// The last attempt failed on the wire, and no retry was allowed or left before the deadline.
    #[error(transparent)]
    Transport(TransportError),
    /// No complete response within the kind's total timeout.
    #[error("no complete response within {0:?}")]
    Timeout(Duration),
    /// Earlier attempts at the host failed, and it may not be tried again before the deadline.
    /// Nothing was sent.
    #[error("the host is backing off after failed connects; next try in {retry_in:?}")]
    BackingOff {
        /// How long until the host may be tried again.
        retry_in: Duration,
    },
    /// A Polymarket or RPC body over [`API_BODY_LIMIT`].
    #[error("the {status} response body is over {limit} bytes")]
    BodyTooLarge {
        /// The response's status.
        status: StatusCode,
        /// The limit it went over.
        limit: usize,
    },
}

impl HttpError {
    /// Whether the request certainly never reached the server, so it is not an attempt.
    #[must_use]
    pub const fn never_sent(&self) -> bool {
        match self {
            Self::Tls(_) | Self::Build(_) | Self::Egress(_) | Self::BackingOff { .. } => true,
            Self::Transport(failure) => failure.before_sending(),
            Self::Timeout(_) | Self::BodyTooLarge { .. } => false,
        }
    }
}

/// An HTTP client of one [`ClientKind`]. Clones share connections and connect pacing.
/// `Debug` shows its kind, never the hosts it paces, since an RPC provider's host can carry its
/// key.
#[derive(Clone)]
pub struct HttpClient {
    kind: ClientKind,
    clock: Arc<dyn Clock>,
    backoff: Arc<HostBackoff>,
    client: reqwest::Client,
    /// Egress only, with an allowlist: plain http, resolving to allowlisted addresses only.
    plain: Option<reqwest::Client>,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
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
        let stagger = Arc::new(Stagger::new(Arc::clone(&clock), STAGGER));
        let staggered = |inner: Arc<dyn Resolve>| StaggeredResolver {
            inner,
            stagger: Arc::clone(&stagger),
        };
        let (client, plain) = match &kind {
            ClientKind::Polymarket | ClientKind::Rpc => {
                let system = staggered(Arc::new(SystemResolver));
                (build(builder(&kind, system))?, None)
            }
            ClientKind::Discord(origin) => {
                let system = staggered(Arc::new(SystemResolver));
                let https_only = origin.is_https();
                // reqwest retries protocol NACKs such as HTTP/2 REFUSED_STREAM by default; a
                // Discord send is tried once and the actor decides what follows.
                let discord = builder(&kind, system)
                    .https_only(https_only)
                    .retry(reqwest::retry::never());
                (build(discord)?, None)
            }
            ClientKind::Egress(policy) => {
                let https_names = EgressResolver::new(policy.clone(), Scheme::Https);
                let https = builder(&kind, staggered(Arc::new(https_names))).https_only(true);
                let plain = if policy.allowlist().is_empty() {
                    None
                } else {
                    let http_names = EgressResolver::new(policy.clone(), Scheme::Http);
                    Some(build(builder(&kind, staggered(Arc::new(http_names))))?)
                };
                (build(https)?, plain)
            }
        };
        let backoff = Arc::new(HostBackoff::new(Arc::clone(&clock), CONNECT, STAGGER));
        Ok(Self {
            kind,
            clock,
            backoff,
            client,
            plain,
        })
    }

    /// The client's kind.
    #[must_use]
    pub const fn kind(&self) -> &ClientKind {
        &self.kind
    }

    /// The failed attempts at `host` (as a URL names it) since its last success, as this
    /// client's connect pacing counts them; for health reporting.
    #[must_use]
    pub fn host_failures(&self, host: &str) -> u32 {
        self.backoff.failures(host)
    }

    /// Sends `request` and reads the response, all within the kind's total timeout.
    ///
    /// # Errors
    ///
    /// [`HttpError`]: the egress policy refused the target, the host is backing off, the wire
    /// failed in a way that was not retried, the response was too large, or the deadline passed.
    pub async fn send(&self, request: Request) -> Result<Response, HttpError> {
        let client = self.client_for(&request.url)?;
        crate::tap::report_send(&self.clock, &self.kind, &request.url);
        let host = request.url.host_str().unwrap_or_default();
        let total = self.kind.timeouts().total;
        let deadline = self.clock.now().saturating_add(total);
        let sent = tokio::select! {
            biased;
            () = self.clock.sleep_until(deadline) => Err(HttpError::Timeout(total)),
            sent = self.send_with_retries(client, &request, host, deadline) => sent,
        };
        let body = request.body.as_deref();
        crate::tap::report_http(
            &self.clock,
            &self.kind,
            &request.method,
            &request.url,
            body,
            &sent,
        );
        sent
    }

    fn client_for(&self, url: &Url) -> Result<&reqwest::Client, HttpError> {
        let policy = match &self.kind {
            ClientKind::Polymarket | ClientKind::Rpc => return Ok(&self.client),
            ClientKind::Discord(origin) if origin.admits(url) => return Ok(&self.client),
            ClientKind::Discord(_) => {
                return Err(HttpError::Build(
                    "the request is not on the Discord client's origin".to_owned(),
                ));
            }
            ClientKind::Egress(policy) => policy,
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
        host: &str,
        deadline: UtcMillis,
    ) -> Result<Response, HttpError> {
        let mut last_failure = None;
        loop {
            if let Some(retry_at) = self.backoff.retry_at(host) {
                if retry_at >= deadline {
                    return Err(last_failure.map_or_else(
                        || HttpError::BackingOff {
                            retry_in: retry_at.saturating_duration_since(self.clock.now()),
                        },
                        HttpError::Transport,
                    ));
                }
                self.clock.sleep_until(retry_at).await;
                continue;
            }
            let failure = match self.attempt(client, request).await {
                Ok(response) => {
                    self.backoff.succeeded(host);
                    return Ok(response);
                }
                Err(Failure::Final(err)) => return Err(err),
                Err(Failure::NotYourTurn(free_at)) => {
                    // Queueing for the host's next fresh connect: nothing failed.
                    self.clock.sleep_until(free_at).await;
                    continue;
                }
                Err(Failure::Transport(failure)) => failure,
            };
            let retry = self.kind.retries()
                && (failure.before_sending()
                    || (failure == TransportError::Reset && request.method.is_idempotent()));
            if !retry {
                return Err(HttpError::Transport(failure));
            }
            self.backoff.failed(host);
            tracing::debug!(%failure, "retrying a failed request");
            last_failure = Some(failure);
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
        let mut response = outgoing.send().await.map_err(|err| classify(&err))?;
        let status = response.status();
        let headers = std::mem::take(response.headers_mut());
        let limit = self.kind.body_limit();
        let truncates = self.kind.truncates();
        let too_large = Failure::Final(HttpError::BodyTooLarge { status, limit });
        let declared = response
            .content_length()
            .map(|length| usize::try_from(length).unwrap_or(usize::MAX));
        let declared_over = declared.is_some_and(|length| length > limit);
        if declared_over && !truncates {
            return Err(too_large);
        }
        let mut body = Vec::with_capacity(declared.unwrap_or(0).min(limit));
        loop {
            // The declared length already proves the body goes on: waiting for more of it
            // could only delay the answer.
            if declared_over && body.len() >= limit {
                return Ok(Response {
                    status,
                    headers,
                    body,
                    truncated: true,
                });
            }
            let next = response
                .chunk()
                .await
                .map_err(|_| Failure::Final(HttpError::Transport(TransportError::Body)))?;
            let Some(chunk) = next else {
                break;
            };
            let room = limit.saturating_sub(body.len());
            if chunk.len() > room {
                if !truncates {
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
            // An egress body of unknown length that fills the cap may go on, and asking for more
            // could wait as long as the peer stalls: it counts as cut there. A client that needs
            // the whole body reads on to tell its end from one more byte.
            if truncates && declared.is_none() && body.len() >= limit {
                return Ok(Response {
                    status,
                    headers,
                    body,
                    truncated: true,
                });
            }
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
    /// It needed a fresh connection and the host's next turn is at this time.
    NotYourTurn(UtcMillis),
    /// On the wire, in a way another attempt may get past.
    Transport(TransportError),
    /// For good.
    Final(HttpError),
}

/// Sorts a failed send into a wait for the host's turn, an egress refusal or a wire failure,
/// keeping nothing of the error itself.
fn classify(err: &reqwest::Error) -> Failure {
    let causes = causes(err);
    if let Some(NotYourTurn(free_at)) = causes
        .iter()
        .find_map(|cause| cause.downcast_ref::<NotYourTurn>())
    {
        return Failure::NotYourTurn(*free_at);
    }
    if let Some(refused) = causes
        .iter()
        .find_map(|cause| cause.downcast_ref::<EgressError>())
    {
        return Failure::Final(HttpError::Egress(refused.clone()));
    }
    let cut_off = causes.iter().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            )
        })
    });
    let failure = if err.is_connect() {
        // TCP is up once anything reads or writes, so a cut-off connect is the TLS handshake.
        if cut_off || causes.iter().any(|cause| cause.is::<rustls::Error>()) {
            TransportError::Tls
        } else if err.is_timeout() {
            TransportError::Timeout
        } else {
            TransportError::Connect
        }
    } else if err.is_body() || err.is_decode() {
        TransportError::Body
    } else if cut_off || causes.iter().any(|cause| cause.to_string() == EARLY_CLOSE) {
        TransportError::Reset
    } else {
        TransportError::Status
    };
    Failure::Transport(failure)
}

/// `err` and its causes, looking inside `io::Error`s, whose `source` skips the error they wrap.
fn causes<'a>(err: &'a (dyn StdError + 'static)) -> Vec<&'a (dyn StdError + 'static)> {
    let mut causes = Vec::new();
    let mut next = Some(err);
    while let Some(cause) = next {
        causes.push(cause);
        next = match cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
        {
            Some(wrapped) => Some(wrapped),
            None => cause.source(),
        };
    }
    causes
}

/// Resolves through the system resolver (`tokio::net::lookup_host`, no hickory).
#[derive(Debug)]
struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Addrs = Box::new(
                tokio::net::lookup_host((host.as_str(), 0))
                    .await?
                    .collect::<Vec<SocketAddr>>()
                    .into_iter(),
            );
            Ok(addrs)
        })
    }
}

/// The resolver's answer when a fresh connect to the host is not its turn yet: the send waits
/// until this time, outside reqwest, and tries again.
#[derive(Debug, thiserror::Error)]
#[error("a fresh connect to the host must wait for its turn")]
struct NotYourTurn(UtcMillis);

/// Takes the host's turn, then resolves through `inner`; refuses at once when it is not the
/// host's turn. reqwest resolves only to open a fresh connection, so pooled ones never queue.
struct StaggeredResolver {
    inner: Arc<dyn Resolve>,
    stagger: Arc<Stagger>,
}

impl Resolve for StaggeredResolver {
    fn resolve(&self, name: Name) -> Resolving {
        match self.stagger.try_turn(name.as_str()) {
            Ok(()) => self.inner.resolve(name),
            Err(free_at) => Box::pin(async move { Err(NotYourTurn(free_at).into()) }),
        }
    }
}

/// What every kind shares: the staggered resolver, no proxy from the environment (so egress
/// checks the address it really connects to), and no redirects.
fn builder(kind: &ClientKind, resolver: StaggeredResolver) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(kind.timeouts().connect)
        .pool_idle_timeout(POOL_IDLE)
        .redirect(redirect::Policy::none())
        .no_proxy()
        // reqwest resends some protocol failures itself (HTTP/2 REFUSED_STREAM). The caller's
        // retry policy must be the only retry, or attempts are miscounted and a webhook can be
        // delivered twice outside the dedup window.
        .retry(reqwest::retry::never())
        .dns_resolver(resolver)
}

fn build(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, HttpError> {
    builder
        .build()
        .map_err(|err| HttpError::Build(err.without_url().to_string()))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use polyzing_testkit::clock::ManualClock;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn a_client_never_shows_the_hosts_it_backs_off() {
        let clock = ManualClock::new(UtcMillis::from_millis(1_700_000_000_000));
        let client = HttpClient::new(ClientKind::Rpc, Arc::new(clock)).unwrap();
        client.backoff.failed("hostcred0451.rpc.example");
        assert_eq!(client.host_failures("hostcred0451.rpc.example"), 1);
        let shown = format!("{client:?}");
        assert!(!shown.contains("hostcred0451"), "{shown}");
        assert!(shown.contains("Rpc"), "{shown}");
    }

    #[test]
    fn a_request_shows_only_the_origin_of_its_url() {
        let url = Url::parse("https://hooks.example.com:8443/services/T0/hook/a8Qk4Vn2?key=s3cr3t")
            .unwrap();
        let request = Request::post(
            url,
            HeaderValue::from_static("application/json"),
            Vec::new(),
        );
        let debug = format!("{request:?}");
        assert!(
            debug.contains("https://hooks.example.com:8443/\u{2026}?\u{2026}"),
            "{debug}"
        );
        for hidden in ["services", "a8Qk4Vn2", "s3cr3t"] {
            assert!(!debug.contains(hidden), "{debug}");
        }
    }

    const FRAME_SETTINGS: u8 = 4;
    const FRAME_HEADERS: u8 = 1;
    const FRAME_RST_STREAM: u8 = 3;
    const FLAG_ACK: u8 = 1;
    const FLAG_END_STREAM_AND_HEADERS: u8 = 0x5;
    const REFUSED_STREAM: u32 = 7;

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).unwrap();
        let mut out = Vec::from(&len.to_be_bytes()[1..]);
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// A cleartext HTTP/2 server that refuses the first request stream it sees with
    /// REFUSED_STREAM and answers every later one with 200. Returns its address and the number
    /// of request streams it received.
    async fn refusing_h2_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let counted = Arc::clone(&counted);
                tokio::spawn(async move {
                    let mut preface = [0_u8; 24];
                    if stream.read_exact(&mut preface).await.is_err()
                        || stream
                            .write_all(&frame(FRAME_SETTINGS, 0, 0, &[]))
                            .await
                            .is_err()
                    {
                        return;
                    }
                    loop {
                        let mut head = [0_u8; 9];
                        if stream.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                        let mut payload = vec![0_u8; len as usize];
                        if stream.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        let id = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
                        let reply = match head[3] {
                            FRAME_SETTINGS if head[4] & FLAG_ACK == 0 => {
                                frame(FRAME_SETTINGS, FLAG_ACK, 0, &[])
                            }
                            FRAME_HEADERS if counted.fetch_add(1, Ordering::SeqCst) == 0 => {
                                frame(FRAME_RST_STREAM, 0, id, &REFUSED_STREAM.to_be_bytes())
                            }
                            // HPACK static table entry 8 is `:status: 200`.
                            FRAME_HEADERS => {
                                frame(FRAME_HEADERS, FLAG_END_STREAM_AND_HEADERS, id, &[0x88])
                            }
                            _ => continue,
                        };
                        if stream.write_all(&reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, seen)
    }

    #[tokio::test]
    async fn no_client_kind_lets_reqwest_resend_a_refused_stream() {
        ensure_provider().unwrap();
        let clock: Arc<dyn Clock> =
            Arc::new(ManualClock::new(UtcMillis::from_millis(1_700_000_000_000)));
        let policy = EgressPolicy::new(Vec::new(), Arc::clone(&clock));
        for kind in [
            ClientKind::Polymarket,
            ClientKind::Rpc,
            ClientKind::Egress(policy),
        ] {
            let (addr, seen) = refusing_h2_server().await;
            let stagger = Arc::new(Stagger::new(Arc::clone(&clock), STAGGER));
            let resolver = StaggeredResolver {
                inner: Arc::new(SystemResolver),
                stagger,
            };
            let client = builder(&kind, resolver)
                .http2_prior_knowledge()
                .build()
                .unwrap();
            let outcome = client.get(format!("http://{addr}/")).send().await;
            assert!(outcome.is_err(), "{kind:?}: the refused stream was resent");
            assert_eq!(seen.load(Ordering::SeqCst), 1, "{kind:?}");
        }
    }

    /// Answers one request with a chunked body of `len` bytes, and ends it.
    async fn chunked_server(len: usize) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => head.extend_from_slice(&buf[..read]),
                }
            }
            let mut out = Vec::from(&b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"[..]);
            let mut left = len;
            while left > 0 {
                let size = left.min(1 << 20);
                out.extend_from_slice(format!("{size:x}\r\n").as_bytes());
                out.resize(out.len() + size, b'x');
                out.extend_from_slice(b"\r\n");
                left -= size;
            }
            out.extend_from_slice(b"0\r\n\r\n");
            // The client may stop reading early; that ends this connection only.
            drop(stream.write_all(&out).await);
        });
        addr
    }

    #[tokio::test]
    async fn an_unknown_length_body_exactly_at_an_api_limit_is_whole() {
        let clock = ManualClock::new(UtcMillis::from_millis(1_700_000_000_000));
        let client = HttpClient::new(ClientKind::Polymarket, Arc::new(clock)).unwrap();
        let url = |addr: SocketAddr| Url::parse(&format!("http://{addr}/")).unwrap();

        let exact = chunked_server(API_BODY_LIMIT).await;
        let response = client.send(Request::get(url(exact))).await.unwrap();
        assert_eq!(response.body.len(), API_BODY_LIMIT);
        assert!(!response.truncated);

        let over = chunked_server(API_BODY_LIMIT + 1).await;
        let refused = client.send(Request::get(url(over))).await.unwrap_err();
        assert!(
            matches!(
                refused,
                HttpError::BodyTooLarge {
                    limit: API_BODY_LIMIT,
                    ..
                }
            ),
            "{refused:?}"
        );
    }
    #[test]
    fn a_discord_origin_is_discord_or_an_admin_origin() {
        let discord = DiscordOrigin::discord();
        assert_eq!(discord.to_string(), "https://discord.com");
        assert!(discord.is_https() && !discord.is_replaced());
        for (text, shown) in [
            ("http://127.0.0.1:18090", "http://127.0.0.1:18090"),
            ("http://127.0.0.1:18090/", "http://127.0.0.1:18090"),
            (
                "https://discord-proxy.internal",
                "https://discord-proxy.internal",
            ),
            ("https://[::1]:8443/", "https://[::1]:8443"),
        ] {
            let origin = DiscordOrigin::replacement(text).unwrap();
            assert!(origin.is_replaced());
            assert_eq!(origin.to_string(), shown);
            assert_eq!(format!("{origin:?}"), format!("DiscordOrigin({shown})"));
        }
        assert!(
            !DiscordOrigin::replacement("http://127.0.0.1:1")
                .unwrap()
                .is_https()
        );
        for (text, error) in [
            ("", DiscordOriginError::NotAUrl),
            ("127.0.0.1:18090", DiscordOriginError::NotAUrl),
            ("localhost:18090", DiscordOriginError::Scheme),
            ("discord.com", DiscordOriginError::NotAUrl),
            ("ftp://127.0.0.1", DiscordOriginError::Scheme),
            ("file:///tmp/x", DiscordOriginError::Scheme),
            ("http://user:pw@127.0.0.1", DiscordOriginError::Credentials),
            ("http://user@127.0.0.1", DiscordOriginError::Credentials),
            ("http://127.0.0.1/api", DiscordOriginError::NotAnOrigin),
            ("http://127.0.0.1/?a=b", DiscordOriginError::NotAnOrigin),
            ("http://127.0.0.1/#x", DiscordOriginError::NotAnOrigin),
        ] {
            assert_eq!(DiscordOrigin::replacement(text), Err(error), "{text:?}");
        }
    }

    #[test]
    fn a_discord_request_stays_on_its_origin() {
        let origin = DiscordOrigin::replacement("http://127.0.0.1:18090").unwrap();
        let request = origin
            .post_json("/api/v10/webhooks/1/t0ken?wait=true", b"{}".to_vec())
            .unwrap();
        assert_eq!(
            request.url().as_str(),
            "http://127.0.0.1:18090/api/v10/webhooks/1/t0ken?wait=true"
        );
        assert!(!format!("{request:?}").contains("t0ken"));
        let discord = DiscordOrigin::discord()
            .post_json("/api/v10/webhooks/1/t0ken", Vec::new())
            .unwrap();
        assert_eq!(discord.url().host_str(), Some("discord.com"));
        assert_eq!(discord.url().scheme(), "https");
        for path in ["api/v10", "@evil.example/x", "", ".evil.example/"] {
            assert_eq!(
                origin.post_json(path, Vec::new()).unwrap_err(),
                DiscordOriginError::Path,
                "{path:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_discord_client_refuses_requests_off_its_origin_before_any_io() {
        let clock = ManualClock::new(UtcMillis::from_millis(1_700_000_000_000));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = DiscordOrigin::replacement(&format!("http://{addr}")).unwrap();
        let replaced =
            HttpClient::new(ClientKind::Discord(origin), Arc::new(clock.clone())).unwrap();
        let discord = HttpClient::new(
            ClientKind::Discord(DiscordOrigin::discord()),
            Arc::new(clock),
        )
        .unwrap();
        let other_port = addr.port().wrapping_add(1);
        let cases = [
            (
                &replaced,
                format!("http://127.0.0.2:{}/api/s3cr3t", addr.port()),
            ),
            (
                &replaced,
                format!("http://127.0.0.1:{other_port}/api/s3cr3t"),
            ),
            (&replaced, format!("https://{addr}/api/s3cr3t")),
            (
                &replaced,
                format!("http://localhost:{}/api/s3cr3t", addr.port()),
            ),
            (&replaced, "http://evil.example/api/s3cr3t".to_owned()),
            (&discord, "http://discord.com/api/s3cr3t".to_owned()),
            (&discord, "https://discord.com:8443/api/s3cr3t".to_owned()),
            (&discord, "https://cdn.discord.com/api/s3cr3t".to_owned()),
            (&discord, "https://127.0.0.1/api/s3cr3t".to_owned()),
        ];
        for (client, url) in cases {
            let request = Request::get(Url::parse(&url).unwrap());
            let refused = tokio::time::timeout(Duration::from_secs(5), client.send(request))
                .await
                .unwrap()
                .unwrap_err();
            assert!(matches!(refused, HttpError::Build(_)), "{url}: {refused:?}");
            assert!(refused.never_sent());
            for shown in [refused.to_string(), format!("{refused:?}")] {
                assert!(!shown.contains("s3cr3t"), "{shown}");
            }
        }
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "nothing connected");
    }

    #[tokio::test]
    async fn a_discord_client_never_retries_a_failed_connect() {
        let clock = ManualClock::new(UtcMillis::from_millis(1_700_000_000_000));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let origin = DiscordOrigin::replacement(&format!("http://{addr}")).unwrap();
        let client = HttpClient::new(ClientKind::Discord(origin.clone()), Arc::new(clock)).unwrap();
        let request = origin.post_json("/api/v10/x", Vec::new()).unwrap();
        // The clock never moves, so a client waiting to retry would never answer.
        let failed = tokio::time::timeout(Duration::from_secs(10), client.send(request))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(failed, HttpError::Transport(TransportError::Connect)),
            "{failed:?}"
        );
        assert_eq!(client.host_failures("127.0.0.1"), 0);
    }

    #[tokio::test]
    async fn a_discord_body_is_cut_at_its_limit() {
        let clock = ManualClock::new(UtcMillis::from_millis(1_700_000_000_000));
        let addr = chunked_server(DISCORD_BODY_LIMIT + 1).await;
        let origin = DiscordOrigin::replacement(&format!("http://{addr}")).unwrap();
        let client = HttpClient::new(ClientKind::Discord(origin.clone()), Arc::new(clock)).unwrap();
        let request = origin.post_json("/api/v10/x", Vec::new()).unwrap();
        let response = client.send(request).await.unwrap();
        assert_eq!(response.body.len(), DISCORD_BODY_LIMIT);
        assert!(response.truncated);
    }
}
