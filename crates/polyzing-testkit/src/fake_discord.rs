//! A fake Discord HTTP API, reached through `POLYZING_DISCORD_PROXY`.
//!
//! [`FakeDiscord`] listens on 127.0.0.1 over plain http and answers execute-webhook requests
//! (`POST /api/v10/webhooks/{id}/{token}`) as Discord does: 404 `Unknown Webhook` for a webhook
//! it does not know, 401 `Invalid Webhook Token` for a wrong token, 400 for a body that is not
//! JSON, and otherwise 204, or 200 with the new message when the query asks `wait=true`. Message
//! ids count up from [`FIRST_MESSAGE_ID`]. `Debug` never shows a webhook token. A test can script the next answers instead: a status
//! with headers and a body, or no answer at all. Every request is recorded: method, path and
//! query, content type and body.
//!
//! A server holding a [`Reply::Hang`] request never finishes it, so a test that used one drops
//! the fake instead of calling [`FakeDiscord::shutdown`], which waits for requests in flight.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::loopback::{LoopbackError, LoopbackServer, spawn_loopback_http};

/// The most of a request body the fake reads.
pub const BODY_LIMIT: usize = 1024 * 1024;

/// The id of the first message the fake makes; each next one is one more.
pub const FIRST_MESSAGE_ID: u64 = 1_300_000_000_000_000_001;

/// The path prefix of execute-webhook requests.
const WEBHOOKS: &str = "/api/v10/webhooks/";

/// How the fake answers one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// This status, with these headers and this body.
    Status {
        /// The status code.
        status: u16,
        /// Header names and values.
        headers: Vec<(String, String)>,
        /// The body; empty for none.
        body: String,
    },
    /// No answer at all: the request stays open until the client gives up.
    Hang,
}

impl Reply {
    /// `status` with no headers and no body.
    #[must_use]
    pub const fn status(status: u16) -> Self {
        Self::Status {
            status,
            headers: Vec::new(),
            body: String::new(),
        }
    }

    /// `status` with `headers` and no body.
    #[must_use]
    pub fn with_headers(status: u16, headers: &[(&str, &str)]) -> Self {
        Self::Status {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: String::new(),
        }
    }
}

/// One request the fake received. `Debug` shows the path with the webhook token masked.
#[derive(Clone, PartialEq, Eq)]
pub struct Received {
    /// The method.
    pub method: String,
    /// The path and query.
    pub path: String,
    /// `content-type`.
    pub content_type: Option<String>,
    /// The body.
    pub body: Vec<u8>,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received")
            .field("method", &self.method)
            .field("path", &masked(&self.path))
            .field("content_type", &self.content_type)
            .field("body", &String::from_utf8_lossy(&self.body))
            .finish()
    }
}

/// `path` with the segment after `webhooks/{id}`, the token, masked.
fn masked(path: &str) -> String {
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(path, query)| (path, Some(query)));
    let segments: Vec<&str> = path.split('/').collect();
    let mut shown: Vec<&str> = Vec::with_capacity(segments.len());
    for (at, segment) in segments.iter().enumerate() {
        let token = at >= 2 && segments.get(at - 2) == Some(&"webhooks");
        shown.push(if token { "***" } else { segment });
    }
    let shown = shown.join("/");
    query.map_or_else(|| shown.clone(), |query| format!("{shown}?{query}"))
}

impl Received {
    /// The body as JSON, or `Null` when it is not JSON.
    #[must_use]
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

/// A fake Discord on an ephemeral 127.0.0.1 port.
#[derive(Debug)]
pub struct FakeDiscord {
    server: LoopbackServer,
    shared: Arc<Shared>,
}

struct Shared {
    /// Known webhooks: id and token.
    webhooks: Mutex<Vec<(u64, String)>>,
    script: Mutex<VecDeque<Reply>>,
    next_message: Mutex<u64>,
    received: watch::Sender<Vec<Received>>,
    load: watch::Sender<Load>,
    /// Whether answers wait for [`FakeDiscord::release`].
    held: watch::Sender<bool>,
}

impl fmt::Debug for Shared {
    /// The known webhooks' ids only: their tokens are secrets in the tests that use them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let webhooks: Vec<u64> = lock(&self.webhooks).iter().map(|(id, _)| *id).collect();
        f.debug_struct("Shared")
            .field("webhooks", &webhooks)
            .field("received", &self.received.borrow().len())
            .finish_non_exhaustive()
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

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update is a single push, pop or replace, so a poisoned lock still holds valid data.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FakeDiscord {
    /// Starts a fake Discord that knows no webhook yet.
    ///
    /// # Errors
    ///
    /// Binding the port failed.
    pub async fn spawn() -> io::Result<Self> {
        let shared = Arc::new(Shared {
            webhooks: Mutex::new(Vec::new()),
            script: Mutex::new(VecDeque::new()),
            next_message: Mutex::new(FIRST_MESSAGE_ID),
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

    /// `http://127.0.0.1:<port>`, the value for `POLYZING_DISCORD_PROXY`.
    #[must_use]
    pub fn origin(&self) -> String {
        self.server.http_url()
    }

    /// Knows the webhook `id` with `token` from now on.
    pub fn add_webhook(&self, id: u64, token: &str) {
        lock(&self.shared.webhooks).push((id, token.to_owned()));
    }

    /// Forgets the webhook `id`, as when someone deletes it in Discord.
    pub fn delete_webhook(&self, id: u64) {
        lock(&self.shared.webhooks).retain(|(known, _)| *known != id);
    }

    /// Answers the next requests with `replies`, in order, after the replies already scripted.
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

/// Records the request, then answers it with the next scripted reply or as Discord would.
async fn receive(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let _in_flight = InFlight::enter(&shared.load);
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let received = Received {
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or_else(|| parts.uri.path().to_owned(), ToString::to_string),
        content_type: parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        body: body.to_vec(),
    };
    shared
        .received
        .send_modify(|received_so_far| received_so_far.push(received.clone()));
    let scripted = lock(&shared.script).pop_front();
    let mut held = shared.held.subscribe();
    // The sender lives as long as `shared`, which this request holds, so the wait ends only by
    // a release.
    drop(held.wait_for(|held| !*held).await);
    match scripted {
        Some(Reply::Status {
            status,
            headers,
            body,
        }) => status_reply(status, &headers, body),
        Some(Reply::Hang) => std::future::pending().await,
        None => execute(&shared, &parts.method, &received),
    }
}

/// Executes a webhook as Discord does.
fn execute(shared: &Shared, method: &Method, received: &Received) -> Response {
    let (path, query) = received
        .path
        .split_once('?')
        .unwrap_or((received.path.as_str(), ""));
    let target = path
        .strip_prefix(WEBHOOKS)
        .and_then(|rest| rest.split_once('/'))
        .filter(|_| method == Method::POST)
        .and_then(|(id, token)| Some((id.parse::<u64>().ok()?, token)));
    let Some((id, token)) = target else {
        return discord_error(StatusCode::NOT_FOUND, "404: Not Found", 0);
    };
    let known = lock(&shared.webhooks)
        .iter()
        .find(|(known, _)| *known == id)
        .map(|(_, known_token)| known_token == token);
    match known {
        None => return discord_error(StatusCode::NOT_FOUND, "Unknown Webhook", 10_015),
        Some(false) => {
            return discord_error(StatusCode::UNAUTHORIZED, "Invalid Webhook Token", 50_027);
        }
        Some(true) => {}
    }
    let Value::Object(mut message) = received.json() else {
        return discord_error(
            StatusCode::BAD_REQUEST,
            "Cannot send an empty message",
            50_006,
        );
    };
    if !query.split('&').any(|pair| pair == "wait=true") {
        return StatusCode::NO_CONTENT.into_response();
    }
    let message_id = {
        let mut next = lock(&shared.next_message);
        let id = *next;
        *next += 1;
        id
    };
    message.insert("id".to_owned(), message_id.to_string().into());
    message.insert("webhook_id".to_owned(), id.to_string().into());
    message.insert("type".to_owned(), 0.into());
    json_reply(StatusCode::OK, &Value::Object(message))
}

/// Discord's error body: `{"message": ..., "code": ...}`.
fn discord_error(status: StatusCode, message: &str, code: u32) -> Response {
    json_reply(status, &json!({"message": message, "code": code}))
}

fn json_reply(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// `status` with `headers` and `body`; an invalid status or header is a test bug, answered 500.
fn status_reply(status: u16, headers: &[(String, String)], body: String) -> Response {
    let Ok(status) = StatusCode::from_u16(status) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = (status, body).into_response();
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
