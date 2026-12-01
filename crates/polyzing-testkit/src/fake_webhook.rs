//! A loopback Standard Webhooks receiver that verifies signatures.
//!
//! [`FakeWebhook`] listens on 127.0.0.1 over plain http, which the egress policy admits only
//! through `POLYZING_WEBHOOK_ALLOWED_CIDRS`, and records every request it gets: method, path,
//! the three Standard Webhooks headers, the content type and the body. It verifies each signature
//! with `polyzing_core`'s verifier against the secrets it trusts, at its clock's time, and answers
//! as a receiver would: 204 when a trusted secret verifies the request, 401 otherwise. A test can
//! script the next answers instead: a status with headers, a body that stalls after some bytes,
//! or no answer. [`FakeWebhook::hold`] keeps every answer back until [`FakeWebhook::release`], so a
//! test can move its clock between a request and its answer.
//!
//! A server holding a [`Reply::Hang`] request never finishes it, so a test that used one drops
//! the fake instead of calling [`FakeWebhook::shutdown`], which waits for requests in flight.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt as _, stream};
use polyzing_core::clock::Clock;
use polyzing_core::crypto::KeyFormatError;
use polyzing_core::crypto::standard_webhooks::{self, SignedHeaders, VerifyError, WebhookSecret};
use tokio::sync::watch;

use crate::loopback::{LoopbackError, LoopbackServer, spawn_loopback_http};

/// The most of a request body the fake reads.
pub const BODY_LIMIT: usize = 1024 * 1024;

/// The largest chunk of a stalled body.
const CHUNK: usize = 32 * 1024;

/// How the fake answers one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// This status, with these headers and an empty body.
    Status {
        /// The status code.
        status: u16,
        /// Header names and values.
        headers: Vec<(String, String)>,
    },
    /// 200 with a body of unknown length (chunked) that sends `bytes` bytes and then never ends.
    StalledBody {
        /// What is sent before the stall.
        bytes: usize,
    },
    /// No answer at all: the request stays open until the client gives up.
    Hang,
}

impl Reply {
    /// `status` with no headers.
    #[must_use]
    pub const fn status(status: u16) -> Self {
        Self::Status {
            status,
            headers: Vec::new(),
        }
    }

    /// `status` with the header `name: value`.
    #[must_use]
    pub fn with_header(status: u16, name: &str, value: &str) -> Self {
        Self::Status {
            status,
            headers: vec![(name.to_owned(), value.to_owned())],
        }
    }
}

/// What the fake made of a request's signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A trusted secret verified it.
    Verified,
    /// No trusted secret verified it; the error the last one gave.
    Refused(VerifyError),
    /// A Standard Webhooks header was missing or not text.
    MissingHeaders,
    /// The fake trusts no secret.
    NoSecret,
}

/// One request the fake received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    /// The method.
    pub method: String,
    /// The path and query.
    pub path: String,
    /// `webhook-id`.
    pub id: Option<String>,
    /// `webhook-timestamp`.
    pub timestamp: Option<String>,
    /// `webhook-signature`.
    pub signature: Option<String>,
    /// `content-type`.
    pub content_type: Option<String>,
    /// The body.
    pub body: Vec<u8>,
    /// What the fake made of the signature.
    pub verdict: Verdict,
}

impl Received {
    /// Verifies the request with `secret` at the time `clock` reads.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] when it does not verify; [`VerifyError::BadId`] for a missing header.
    pub fn verify_with(
        &self,
        secret: &WebhookSecret,
        clock: &dyn Clock,
    ) -> Result<(), VerifyError> {
        let (Some(id), Some(timestamp), Some(signature)) =
            (&self.id, &self.timestamp, &self.signature)
        else {
            return Err(VerifyError::BadId);
        };
        let headers = SignedHeaders {
            id,
            timestamp,
            signature,
        };
        standard_webhooks::verify(secret, &headers, &self.body, clock.now())
    }

    /// The `v1` entries of `webhook-signature`.
    #[must_use]
    pub fn signature_count(&self) -> usize {
        self.signature.as_deref().map_or(0, |signature| {
            signature
                .split(' ')
                .filter(|entry| !entry.is_empty())
                .count()
        })
    }
}

/// Requests in flight, now and at most so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// In flight now.
    pub now: usize,
    /// The most in flight at once so far.
    pub max: usize,
}

/// A Standard Webhooks receiver on an ephemeral 127.0.0.1 port.
#[derive(Debug)]
pub struct FakeWebhook {
    server: LoopbackServer,
    shared: Arc<Shared>,
}

struct Shared {
    clock: Arc<dyn Clock>,
    trusted: Mutex<Vec<WebhookSecret>>,
    script: Mutex<VecDeque<Reply>>,
    received: watch::Sender<Vec<Received>>,
    load: watch::Sender<Load>,
    /// Whether answers wait for [`FakeWebhook::release`].
    held: watch::Sender<bool>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("trusted", &lock(&self.trusted).len())
            .field("received", &self.received.borrow().len())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update is a single push, pop or replace, so a poisoned lock still holds valid data.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FakeWebhook {
    /// Starts a receiver that checks timestamps against `clock` and trusts no secret yet.
    ///
    /// # Errors
    ///
    /// Binding the port failed.
    pub async fn spawn(clock: Arc<dyn Clock>) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            clock,
            trusted: Mutex::new(Vec::new()),
            script: Mutex::new(VecDeque::new()),
            received: watch::Sender::new(Vec::new()),
            load: watch::Sender::new(Load::default()),
            held: watch::Sender::new(false),
        });
        let router = Router::new()
            .fallback(receive)
            .with_state(Arc::clone(&shared));
        let server = spawn_loopback_http(router).await?;
        Ok(Self { server, shared })
    }

    /// `http://127.0.0.1:<port><path>`.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.http_url())
    }

    /// Trusts `secret`, a `whsec_` text, besides the secrets trusted already.
    ///
    /// # Errors
    ///
    /// [`KeyFormatError`] when `secret` is not a webhook secret.
    pub fn trust(&self, secret: &str) -> Result<(), KeyFormatError> {
        let secret = WebhookSecret::parse(secret)?;
        lock(&self.shared.trusted).push(secret);
        Ok(())
    }

    /// Trusts only `secret` from now on.
    ///
    /// # Errors
    ///
    /// [`KeyFormatError`] when `secret` is not a webhook secret; the trusted set is unchanged.
    pub fn trust_only(&self, secret: &str) -> Result<(), KeyFormatError> {
        let secret = WebhookSecret::parse(secret)?;
        *lock(&self.shared.trusted) = vec![secret];
        Ok(())
    }

    /// Answers the next requests with `replies`, in order, after the replies already scripted.
    /// A request with no scripted reply gets 204 when it verifies and 401 when it does not.
    pub fn reply(&self, replies: impl IntoIterator<Item = Reply>) {
        lock(&self.shared.script).extend(replies);
    }

    /// Every request received so far, oldest first.
    #[must_use]
    pub fn received(&self) -> Vec<Received> {
        self.shared.received.borrow().clone()
    }

    /// Waits until at least `count` requests have arrived and returns them all. Waits for ever
    /// if they never do, so tests bound it.
    pub async fn wait_for(&self, count: usize) -> Vec<Received> {
        let mut received = self.shared.received.subscribe();
        match received.wait_for(|received| received.len() >= count).await {
            Ok(received) => received.clone(),
            // The sender lives as long as the fake: unreachable while `self` is borrowed.
            Err(_) => self.received(),
        }
    }

    /// Requests in flight now and at most so far.
    #[must_use]
    pub fn load(&self) -> Load {
        *self.shared.load.borrow()
    }

    /// Waits until at least `count` requests are in flight at once. Waits for ever if they
    /// never are, so tests bound it.
    pub async fn wait_in_flight(&self, count: usize) {
        let mut load = self.shared.load.subscribe();
        // The sender lives as long as the fake, so the wait ends only by the condition.
        drop(load.wait_for(|load| load.now >= count).await);
    }

    /// Keeps every answer back, the request recorded and in flight, until [`release`](Self::release).
    pub fn hold(&self) {
        self.shared.held.send_replace(true);
    }

    /// Lets the answers kept back by [`hold`](Self::hold) go, and every later one at once.
    pub fn release(&self) {
        self.shared.held.send_replace(false);
    }

    /// Stops the server and waits for it, finishing requests in flight first.
    ///
    /// # Errors
    ///
    /// Whatever ended the server before the stop, or a panic in its task.
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        self.server.shutdown().await
    }
}

/// Counts a request in flight until dropped, which a cancelled request does too.
struct InFlight<'a>(&'a watch::Sender<Load>);

impl<'a> InFlight<'a> {
    fn enter(load: &'a watch::Sender<Load>) -> Self {
        load.send_modify(|load| {
            load.now += 1;
            load.max = load.max.max(load.now);
        });
        Self(load)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0
            .send_modify(|load| load.now = load.now.saturating_sub(1));
    }
}

impl Shared {
    /// The verdict on a request with `headers` and `body`.
    fn verdict(&self, headers: &HeaderMap, body: &[u8]) -> Verdict {
        let (Some(id), Some(timestamp), Some(signature)) = (
            text(headers, "webhook-id"),
            text(headers, "webhook-timestamp"),
            text(headers, "webhook-signature"),
        ) else {
            return Verdict::MissingHeaders;
        };
        let signed = SignedHeaders {
            id,
            timestamp,
            signature,
        };
        let now = self.clock.now();
        let mut verdict = Verdict::NoSecret;
        for secret in lock(&self.trusted).iter() {
            match standard_webhooks::verify(secret, &signed, body, now) {
                Ok(()) => return Verdict::Verified,
                Err(error) => verdict = Verdict::Refused(error),
            }
        }
        verdict
    }
}

/// A header's value as text.
fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Records the request, then answers it with the next scripted reply or by its verdict.
async fn receive(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let _in_flight = InFlight::enter(&shared.load);
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let verdict = shared.verdict(&parts.headers, &body);
    let owned = |name: &str| text(&parts.headers, name).map(str::to_owned);
    let received = Received {
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or_else(|| parts.uri.path().to_owned(), ToString::to_string),
        id: owned("webhook-id"),
        timestamp: owned("webhook-timestamp"),
        signature: owned("webhook-signature"),
        content_type: owned(CONTENT_TYPE.as_str()),
        body: body.to_vec(),
        verdict,
    };
    shared
        .received
        .send_modify(|received_so_far| received_so_far.push(received));
    let scripted = lock(&shared.script).pop_front();
    let mut held = shared.held.subscribe();
    // The sender lives as long as `shared`, which this request holds, so the wait ends only by
    // a release.
    drop(held.wait_for(|held| !*held).await);
    match scripted {
        None if verdict == Verdict::Verified => StatusCode::NO_CONTENT.into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
        Some(Reply::Status { status, headers }) => status_reply(status, &headers),
        Some(Reply::StalledBody { bytes }) => stalled_body(bytes),
        Some(Reply::Hang) => std::future::pending().await,
    }
}

/// `status` with `headers`; an invalid status or header is a test bug, answered 500.
fn status_reply(status: u16, headers: &[(String, String)]) -> Response {
    let Ok(status) = StatusCode::from_u16(status) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = status.into_response();
    for (name, value) in headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::try_from(name.as_str()),
            HeaderValue::try_from(value.as_str()),
        ) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        response.headers_mut().insert(name, value);
    }
    response
}

/// 200 with `bytes` bytes in chunks of at most [`CHUNK`], then a body that never ends.
fn stalled_body(bytes: usize) -> Response {
    let sizes = (0..bytes.div_ceil(CHUNK)).map(move |n| CHUNK.min(bytes - n * CHUNK));
    let chunks = sizes.map(|size| Ok::<_, Infallible>(Bytes::from(vec![b'x'; size])));
    let body = stream::iter(chunks).chain(stream::pending());
    Response::new(Body::from_stream(body))
}
