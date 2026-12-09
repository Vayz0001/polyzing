//! A fake Polygon RPC provider on loopback: JSON-RPC over plain http and ws, scripted answers per
//! method, `eth_subscription` notifications, freezes and dropped connections, and a record of
//! every call, so provider, pipeline and positions tests run without network.
//!
//! HTTP and the socket listen on two ports. `eth_subscribe` and `eth_unsubscribe` over the socket
//! are built in: a subscription lives until it is cancelled or its socket closes, and
//! [`FakeRpc::notify`] reaches it. A handler set with [`FakeRpc::on`] for `eth_subscribe` can refuse
//! a subscription by answering anything but a result. A frozen fake keeps its sockets open,
//! records what arrives and answers nothing: socket requests sent while frozen are never answered,
//! and HTTP requests wait for [`FakeRpc::thaw`]. A request answered [`RpcReply::Hang`] waits until
//! the fake shuts down and then gets a 503.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use polyzing_core::clock::{Clock, UtcMillis};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_websockets::{Message, WebSocketStream};

use crate::loopback::{LoopbackError, LoopbackServer, spawn_loopback_http, spawn_loopback_ws};

/// How long, on the fake's clock, a socket may take to accept a frame before the fake closes it:
/// a client that stops reading cannot hold the fake's socket task forever.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// What the fake answers one JSON-RPC call with.
#[derive(Clone, Debug, PartialEq)]
pub enum RpcReply {
    /// A `result`.
    Result(Value),
    /// A JSON-RPC `error`.
    Error {
        /// Its code, such as -32005 for a range a provider refuses.
        code: i64,
        /// Its message.
        message: String,
    },
    /// An HTTP status without a JSON-RPC body, such as 429 or 503.
    Status {
        /// The status.
        status: u16,
        /// The `Retry-After` seconds it sends, if any.
        retry_after: Option<u64>,
    },
    /// No answer at all, so the caller's timeout fires.
    Hang,
}

/// How a call reached the fake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// An HTTP POST.
    Http,
    /// A WebSocket message.
    Ws,
}

/// One JSON-RPC call the fake received.
#[derive(Clone, Debug, PartialEq)]
pub struct RpcCall {
    /// How it arrived.
    pub transport: Transport,
    /// The method, such as `eth_getLogs`.
    pub method: String,
    /// The params.
    pub params: Value,
    /// When it arrived, on the fake's clock.
    pub at: UtcMillis,
}

/// What the fake answers a method with, given its params.
type Handler = Arc<dyn Fn(&Value) -> RpcReply + Send + Sync>;

/// Answers an HTTP call of any method without a handler, given its id, method and params: the
/// reply, and when it is due.
type Fallback = Arc<dyn Fn(&Value, &str, &Value) -> (RpcReply, Option<UtcMillis>) + Send + Sync>;

/// Told of every HTTP call as it arrives, frozen or not, given its id, method and params.
type Admission = Arc<dyn Fn(&Value, &str, &Value) + Send + Sync>;

/// A fake provider.
pub struct FakeRpc {
    http: LoopbackServer,
    ws: LoopbackServer,
    shared: Arc<Shared>,
}

impl fmt::Debug for FakeRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeRpc")
            .field("http", &self.http.addr())
            .field("ws", &self.ws.addr())
            .finish_non_exhaustive()
    }
}

struct Shared {
    clock: Arc<dyn Clock>,
    state: Mutex<Inner>,
    /// False while frozen.
    answering: watch::Sender<bool>,
    /// True once the fake shuts down.
    stopping: watch::Sender<bool>,
}

#[derive(Default)]
struct Inner {
    handlers: HashMap<String, Handler>,
    http_fallback: Option<Fallback>,
    http_admission: Option<Admission>,
    calls: Vec<RpcCall>,
    sockets: BTreeMap<u64, Socket>,
    next_socket: u64,
    next_subscription: u64,
}

/// One open socket: where its outgoing text goes, its live subscriptions by id, and how to
/// close it.
struct Socket {
    outgoing: mpsc::UnboundedSender<String>,
    subscriptions: BTreeMap<String, Value>,
    close: Option<oneshot::Sender<()>>,
}

impl FakeRpc {
    /// Starts the fake on an ephemeral loopback port; `clock` stamps what it records.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    pub async fn spawn(clock: Arc<dyn Clock>) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            clock,
            state: Mutex::new(Inner::default()),
            answering: watch::Sender::new(true),
            stopping: watch::Sender::new(false),
        });
        let router = Router::new()
            .fallback(http_call)
            .with_state(Arc::clone(&shared));
        let http = spawn_loopback_http(router).await?;
        let for_sockets = Arc::clone(&shared);
        let ws = spawn_loopback_ws(move |_, socket| serve_socket(Arc::clone(&for_sockets), socket))
            .await?;
        Ok(Self { http, ws, shared })
    }

    /// `http://127.0.0.1:<port>`, for calls over HTTP.
    #[must_use]
    pub fn http_url(&self) -> String {
        self.http.http_url()
    }

    /// `ws://127.0.0.1:<port>`, for subscriptions and calls over a socket.
    #[must_use]
    pub fn ws_url(&self) -> String {
        self.ws.ws_url()
    }

    /// Answers every later call of `method` with what `reply` returns for its params. A method
    /// without an answer gets JSON-RPC error -32601.
    pub fn on(&self, method: &str, reply: impl Fn(&Value) -> RpcReply + Send + Sync + 'static) {
        self.shared
            .lock()
            .handlers
            .insert(method.to_owned(), Arc::new(reply));
    }

    /// Answers every later HTTP call of a method without a handler of its own ([`FakeRpc::on`])
    /// with what `reply` returns for its JSON-RPC id, method and params: the reply, and when it
    /// is due on the fake's clock (`None` for at once), so a replay can answer each call when the
    /// recording's answer arrived. Socket calls are not affected.
    pub fn on_other_http_calls(
        &self,
        reply: impl Fn(&Value, &str, &Value) -> (RpcReply, Option<UtcMillis>) + Send + Sync + 'static,
    ) {
        self.shared.lock().http_fallback = Some(Arc::new(reply));
    }

    /// Tells `admitted` of every later HTTP call as it arrives, given its JSON-RPC id, method and
    /// params: before a freeze holds it and before its answer is made, so a replay can follow
    /// every call the client sent from the moment the fake has it.
    pub fn on_http_admission(
        &self,
        admitted: impl Fn(&Value, &str, &Value) + Send + Sync + 'static,
    ) {
        self.shared.lock().http_admission = Some(Arc::new(admitted));
    }

    /// Numbers the later subscriptions from `after` + 1 on, so several fakes can give ids no
    /// other fake gives.
    pub fn number_subscriptions_after(&self, after: u64) {
        self.shared.lock().next_subscription = after;
    }

    /// Sends `result` as an `eth_subscription` notification to every live subscription whose
    /// `eth_subscribe` params `matches` accepts, and returns how many got it.
    pub fn notify(&self, matches: impl Fn(&Value) -> bool, result: Value) -> usize {
        self.notify_to(matches, result).len()
    }

    /// As [`FakeRpc::notify`], returning every subscription that got it: the fake's number of
    /// the socket it lives on (in the order sockets connected), and its id.
    pub fn notify_to(&self, matches: impl Fn(&Value) -> bool, result: Value) -> Vec<(u64, String)> {
        if !*self.shared.answering.borrow() {
            return Vec::new();
        }
        let state = self.shared.lock();
        let mut sent = Vec::new();
        for (number, socket) in &state.sockets {
            for (id, params) in &socket.subscriptions {
                if !matches(params) {
                    continue;
                }
                let notification = json!({
                    "jsonrpc": "2.0",
                    "method": "eth_subscription",
                    "params": { "subscription": id, "result": result },
                });
                if socket.outgoing.send(notification.to_string()).is_ok() {
                    sent.push((*number, id.clone()));
                }
            }
        }
        sent
    }

    /// Stops answering and notifying, keeping every connection open: a frozen provider.
    pub fn freeze(&self) {
        self.shared.answering.send_replace(false);
    }

    /// Answers and notifies again after [`FakeRpc::freeze`].
    pub fn thaw(&self) {
        self.shared.answering.send_replace(true);
    }

    /// Closes every open socket and drops every live subscription.
    pub fn drop_connections(&self) {
        let sockets = std::mem::take(&mut self.shared.lock().sockets);
        for (_, mut socket) in sockets {
            if let Some(close) = socket.close.take() {
                // A socket whose task already ended has nothing left to close.
                let _ = close.send(());
            }
        }
    }

    /// Every call received so far, in arrival order.
    #[must_use]
    pub fn calls(&self) -> Vec<RpcCall> {
        self.shared.lock().calls.clone()
    }

    /// The `eth_subscribe` params of every live subscription.
    #[must_use]
    pub fn subscriptions(&self) -> Vec<Value> {
        let state = self.shared.lock();
        state
            .sockets
            .values()
            .flat_map(|socket| socket.subscriptions.values().cloned())
            .collect()
    }

    /// Stops the fake once the calls in flight are answered.
    ///
    /// # Errors
    ///
    /// [`LoopbackError`] when the server task failed.
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        self.shared.stopping.send_replace(true);
        self.shared.answering.send_replace(true);
        self.http.shutdown().await?;
        self.ws.shutdown().await
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Every change is one insert, remove or push, so a poisoned state is still whole.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a call and returns the answer its handler gives.
    fn record(&self, transport: Transport, method: &str, params: &Value) -> Option<Handler> {
        let mut state = self.lock();
        state.calls.push(RpcCall {
            transport,
            method: method.to_owned(),
            params: params.clone(),
            at: self.clock.now(),
        });
        state.handlers.get(method).cloned()
    }

    async fn until_answering(&self) {
        let mut answering = self.answering.subscribe();
        let mut stopping = self.stopping.subscribe();
        tokio::select! {
            // Both senders live as long as this.
            _ = answering.wait_for(|answering| *answering) => {}
            _ = stopping.wait_for(|stopping| *stopping) => {}
        }
    }

    async fn until_stopping(&self) {
        let mut stopping = self.stopping.subscribe();
        // The sender lives as long as this.
        let _ = stopping.wait_for(|stopping| *stopping).await;
    }

    /// Takes one socket message; returns the answer to send, if any.
    fn on_socket_text(&self, socket: u64, text: &str) -> Option<String> {
        let request: Value = serde_json::from_str(text).ok()?;
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str)?.to_owned();
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let handler = self.record(Transport::Ws, &method, &params);
        if !*self.answering.borrow() {
            return None;
        }
        let reply = handler.map_or_else(|| unknown_method(&method), |handler| handler(&params));
        let reply = match (method.as_str(), reply) {
            ("eth_subscribe", RpcReply::Result(_)) => self.subscribe(socket, params),
            ("eth_subscribe", RpcReply::Error { code: -32601, .. }) => {
                self.subscribe(socket, params)
            }
            ("eth_unsubscribe", RpcReply::Error { code: -32601, .. }) => {
                self.unsubscribe(socket, &params)
            }
            (_, reply) => reply,
        };
        let answer = match reply {
            RpcReply::Result(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            RpcReply::Error { code, message } => error_answer(&id, code, &message),
            RpcReply::Status { status, .. } => error_answer(&id, -32603, &format!("HTTP {status}")),
            RpcReply::Hang => return None,
        };
        Some(answer.to_string())
    }

    fn subscribe(&self, socket: u64, params: Value) -> RpcReply {
        let mut state = self.lock();
        state.next_subscription += 1;
        let id = format!("{:#x}", state.next_subscription);
        match state.sockets.get_mut(&socket) {
            Some(open) => {
                open.subscriptions.insert(id.clone(), params);
                RpcReply::Result(Value::String(id))
            }
            None => RpcReply::Error {
                code: -32000,
                message: "the socket is closed".to_owned(),
            },
        }
    }

    fn unsubscribe(&self, socket: u64, params: &Value) -> RpcReply {
        let id = params.get(0).and_then(Value::as_str).unwrap_or_default();
        let mut state = self.lock();
        let removed = state
            .sockets
            .get_mut(&socket)
            .is_some_and(|open| open.subscriptions.remove(id).is_some());
        RpcReply::Result(Value::Bool(removed))
    }
}

fn unknown_method(method: &str) -> RpcReply {
    RpcReply::Error {
        code: -32601,
        message: format!("the method {method} does not exist"),
    }
}

fn error_answer(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Answers one JSON-RPC call over HTTP.
async fn http_call(State(shared): State<Arc<Shared>>, body: Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let handler = shared.record(Transport::Http, method, &params);
    let (fallback, admission) = {
        let state = shared.lock();
        (state.http_fallback.clone(), state.http_admission.clone())
    };
    if let Some(admission) = admission {
        admission(&id, method, &params);
    }
    shared.until_answering().await;
    let (reply, due) = match (handler, fallback) {
        (Some(handler), _) => (handler(&params), None),
        (None, Some(fallback)) => fallback(&id, method, &params),
        (None, None) => (unknown_method(method), None),
    };
    if let Some(due) = due
        && due > shared.clock.now()
    {
        shared.clock.sleep_until(due).await;
    }
    // A freeze that began while the answer was made or waited holds it too.
    shared.until_answering().await;
    let answer = match reply {
        RpcReply::Result(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        RpcReply::Error { code, message } => error_answer(&id, code, &message),
        RpcReply::Status {
            status,
            retry_after,
        } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut response = status.into_response();
            if let Some(seconds) = retry_after {
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from(seconds));
            }
            return response;
        }
        RpcReply::Hang => {
            shared.until_stopping().await;
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let mut response = Response::new(Body::from(answer.to_string()));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// Serves one socket until either side closes it or [`FakeRpc::drop_connections`] does.
async fn serve_socket(shared: Arc<Shared>, socket: WebSocketStream<TcpStream>) {
    // Nagle's algorithm would hold each notification until the client's delayed ACK, tens of
    // real milliseconds in which a test's virtual clock runs on. A socket that cannot turn it off
    // is closed, which the test sees as a dropped connection.
    if socket.get_ref().set_nodelay(true).is_err() {
        return;
    }
    let (outgoing_tx, mut outgoing) = mpsc::unbounded_channel();
    let (close, mut closed) = oneshot::channel();
    let id = {
        let mut state = shared.lock();
        state.next_socket += 1;
        let id = state.next_socket;
        state.sockets.insert(
            id,
            Socket {
                outgoing: outgoing_tx,
                subscriptions: BTreeMap::new(),
                close: Some(close),
            },
        );
        id
    };
    let (mut sink, mut stream) = socket.split();
    loop {
        tokio::select! {
            _ = &mut closed => break,
            Some(text) = outgoing.recv() => {
                if !send(&shared, &mut sink, text).await {
                    break;
                }
            }
            frame = stream.next() => match frame {
                Some(Ok(message)) => {
                    let answer = message.as_text().and_then(|text| shared.on_socket_text(id, text));
                    if let Some(answer) = answer
                        && !send(&shared, &mut sink, answer).await
                    {
                        break;
                    }
                }
                Some(Err(_)) | None => break,
            },
        }
    }
    shared.lock().sockets.remove(&id);
}

/// Sends `text` on `sink` within [`SEND_TIMEOUT`]; says whether it went.
async fn send(
    shared: &Shared,
    sink: &mut SplitSink<WebSocketStream<TcpStream>, Message>,
    text: String,
) -> bool {
    tokio::select! {
        biased;
        sent = sink.send(Message::text(text)) => sent.is_ok(),
        () = shared.clock.sleep(SEND_TIMEOUT) => false,
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::clock::SystemClock;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::clock::ManualClock;

    /// Posts `body` to the fake at `url` over plain HTTP/1.1; the whole response.
    async fn post(url: &str, body: &str) -> String {
        let addr = url.trim_start_matches("http://");
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn a_timed_call_admitted_before_a_freeze_is_answered_only_after_the_thaw() {
        let start = UtcMillis::from_millis(1_700_000_000_000);
        let manual = ManualClock::new(start);
        let fake = FakeRpc::spawn(Arc::new(manual.clone())).await.unwrap();
        let due = start.saturating_add(Duration::from_secs(1));
        fake.on_other_http_calls(move |_, _, _| (RpcReply::Result(json!("0x1")), Some(due)));
        let admitted = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&admitted);
        fake.on_http_admission(move |id, method, _| {
            seen.lock().unwrap().push(format!("{id} {method}"));
        });
        let url = fake.http_url();
        let call = tokio::spawn(async move {
            post(
                &url,
                r#"{"jsonrpc":"2.0","id":7,"method":"eth_blockNumber","params":[]}"#,
            )
            .await
        });
        // Admitted, answered and waiting for its due time before the freeze.
        let deadline = SystemClock.now().saturating_add(Duration::from_secs(5));
        while manual.pending_sleepers() == 0 && SystemClock.now() < deadline {
            SystemClock.sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(manual.pending_sleepers(), 1);
        assert_eq!(*admitted.lock().unwrap(), ["7 eth_blockNumber"]);
        fake.freeze();
        manual.advance(Duration::from_secs(2));
        SystemClock.sleep(Duration::from_millis(200)).await;
        assert!(!call.is_finished(), "answered while frozen");

        fake.thaw();
        let response = call.await.unwrap();
        assert!(response.contains(r#""result":"0x1""#), "{response}");
        assert!(response.contains(r#""id":7"#), "{response}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answer_already_due_when_a_freeze_starts_waits_for_the_thaw() {
        let start = UtcMillis::from_millis(1_700_000_000_000);
        let manual = ManualClock::new(start);
        let fake = FakeRpc::spawn(Arc::new(manual.clone())).await.unwrap();
        // The answer is made while the test freezes the fake, and is due at once.
        let (entered, on_entry) = std::sync::mpsc::channel();
        let (go, on_go) = std::sync::mpsc::channel::<()>();
        let on_go = Mutex::new(on_go);
        fake.on_other_http_calls(move |_, _, _| {
            entered.send(()).unwrap();
            on_go.lock().unwrap().recv().unwrap();
            (RpcReply::Result(json!("0x2")), Some(start))
        });
        let url = fake.http_url();
        let call = tokio::spawn(async move {
            post(
                &url,
                r#"{"jsonrpc":"2.0","id":8,"method":"eth_blockNumber","params":[]}"#,
            )
            .await
        });
        tokio::task::spawn_blocking(move || on_entry.recv())
            .await
            .unwrap()
            .unwrap();
        fake.freeze();
        go.send(()).unwrap();
        SystemClock.sleep(Duration::from_millis(200)).await;
        assert!(!call.is_finished(), "answered while frozen");

        fake.thaw();
        let response = call.await.unwrap();
        assert!(response.contains(r#""result":"0x2""#), "{response}");
        assert!(response.contains(r#""id":8"#), "{response}");
    }
}
