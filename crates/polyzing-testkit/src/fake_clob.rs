//! A fake CLOB on loopback: the market WebSocket (frames sent byte for byte, closes with a code,
//! PONG on demand) and REST `POST /books`, with a record of every subscribe message and request.
//!
//! The socket and REST listen on two ports. A socket's text `PING` is answered `PONG` unless the
//! fake is silent; every other text message that is JSON is recorded as a [`SocketMessage`], and
//! [`FakeClob::send`] picks sockets by what they have sent so far. A close code that may be sent
//! in a close frame (such as 1013) is sent in one; one that may not (1006, "abnormal closure") drops
//! the connection without a close frame, which is what that code reports. A `POST /books` is
//! answered by the handler [`FakeClob::on_books`] set, or 404 without one; [`Reply::Reset`] ends the
//! connection without a complete response and [`Reply::Hang`] waits until the fake shuts down.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use polyzing_core::clock::Clock;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_websockets::{CloseCode, Message, WebSocketStream};

use crate::fake_data_api::{Reply, Request};
use crate::loopback::{LoopbackError, LoopbackServer, spawn_loopback_http, spawn_loopback_ws};

/// How long, in real time, a socket may take to accept a frame before the fake closes it: a client
/// that stops reading cannot hold the fake's socket task forever. Real time, not the test's clock,
/// so that advancing the clock while a burst is on its way never ends the socket.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// The most queued frames sent with one flush.
const MAX_BATCH: usize = 256;

/// One message a socket sent the fake: a subscribe or unsubscribe, never a `PING`.
#[derive(Clone, Debug, PartialEq)]
pub struct SocketMessage {
    /// Which socket sent it, numbered from 0 in connect order.
    pub socket: usize,
    /// The message.
    pub message: Value,
}

type BooksHandler = Arc<dyn Fn(&Value) -> Reply + Send + Sync>;

/// A fake CLOB.
pub struct FakeClob {
    ws: LoopbackServer,
    http: LoopbackServer,
    shared: Arc<Shared>,
}

impl fmt::Debug for FakeClob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeClob")
            .field("ws", &self.ws.addr())
            .field("http", &self.http.addr())
            .finish_non_exhaustive()
    }
}

struct Shared {
    state: Mutex<Inner>,
    /// True once the fake shuts down.
    stopping: watch::Sender<bool>,
}

#[derive(Default)]
struct Inner {
    sockets: BTreeMap<usize, Socket>,
    next_socket: usize,
    messages: Vec<SocketMessage>,
    silent: bool,
    books: Option<BooksHandler>,
    requests: Vec<Request>,
}

/// One open socket: where its outgoing frames go and what it has sent.
struct Socket {
    outgoing: mpsc::UnboundedSender<Outgoing>,
    /// The address of the client's end.
    client: SocketAddr,
    messages: Vec<Value>,
}

enum Outgoing {
    Text(String),
    Close(u16),
}

impl FakeClob {
    /// Starts the fake on an ephemeral loopback port. It records no times and waits only in real
    /// time, so `_clock` is not used.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    pub async fn spawn(_clock: Arc<dyn Clock>) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(Inner::default()),
            stopping: watch::Sender::new(false),
        });
        let router = Router::new()
            .route("/books", post(books))
            .with_state(Arc::clone(&shared));
        let http = spawn_loopback_http(router).await?;
        let for_sockets = Arc::clone(&shared);
        let ws = spawn_loopback_ws(move |_request, socket| {
            serve_socket(Arc::clone(&for_sockets), socket)
        })
        .await?;
        Ok(Self { ws, http, shared })
    }

    /// `ws://127.0.0.1:<port>/ws/market`, for `POLYZING_CLOB_WS_URL`.
    #[must_use]
    pub fn ws_url(&self) -> String {
        format!("{}/ws/market", self.ws.ws_url())
    }

    /// `http://127.0.0.1:<port>`, for `POLYZING_CLOB_URL`.
    #[must_use]
    pub fn rest_origin(&self) -> String {
        self.http.http_url()
    }

    /// Sends `frame` as a text frame, byte for byte, to every open socket whose messages so far
    /// `matches` accepts, and returns how many got it.
    pub fn send(&self, matches: impl Fn(&[Value]) -> bool, frame: &str) -> usize {
        self.send_to(matches, frame).len()
    }

    /// As [`FakeClob::send`], returning every socket that got it, in the order sockets connected:
    /// the fake's number for it and the address of the client's end, which the client sees as
    /// its local address.
    pub fn send_to(
        &self,
        matches: impl Fn(&[Value]) -> bool,
        frame: &str,
    ) -> Vec<(usize, SocketAddr)> {
        let state = self.shared.lock();
        state
            .sockets
            .iter()
            .filter(|(_, socket)| matches(&socket.messages))
            .filter(|(_, socket)| {
                socket
                    .outgoing
                    .send(Outgoing::Text(frame.to_owned()))
                    .is_ok()
            })
            .map(|(number, socket)| (*number, socket.client))
            .collect()
    }

    /// Closes every open socket with close `code`, such as 1006 or 1013.
    pub fn close_all(&self, code: u16) {
        for socket in self.shared.lock().sockets.values() {
            // A socket already ending is closed either way.
            let _ = socket.outgoing.send(Outgoing::Close(code));
        }
    }

    /// Stops or resumes answering `PING` with `PONG`, keeping sockets open.
    pub fn set_silent(&self, silent: bool) {
        self.shared.lock().silent = silent;
    }

    /// Answers every later `POST /books` with what `reply` returns for its JSON body.
    pub fn on_books(&self, reply: impl Fn(&Value) -> Reply + Send + Sync + 'static) {
        self.shared.lock().books = Some(Arc::new(reply));
    }

    /// Every subscribe and unsubscribe message received so far, in arrival order.
    #[must_use]
    pub fn messages(&self) -> Vec<SocketMessage> {
        self.shared.lock().messages.clone()
    }

    /// Every REST request received so far, in arrival order.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.shared.lock().requests.clone()
    }

    /// Stops the fake, closing every socket.
    ///
    /// # Errors
    ///
    /// [`LoopbackError`] when the server task failed.
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        self.shared.stopping.send_replace(true);
        self.http.shutdown().await?;
        self.ws.shutdown().await
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Every change is one insert, remove, push or flag, so a poisoned state is still whole.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a socket's JSON message.
    fn record(&self, socket: usize, message: Value) {
        let mut state = self.lock();
        if let Some(open) = state.sockets.get_mut(&socket) {
            open.messages.push(message.clone());
        }
        state.messages.push(SocketMessage { socket, message });
    }
}

/// Answers one `POST /books`.
async fn books(State(shared): State<Arc<Shared>>, body: Bytes) -> Response {
    let handler = {
        let mut state = shared.lock();
        state.requests.push(Request {
            method: "POST".to_owned(),
            path: "/books".to_owned(),
            query: Vec::new(),
        });
        state.books.clone()
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(handler) = handler else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match handler(&body) {
        Reply::Body {
            status,
            headers,
            body,
        } => {
            let mut response = Response::new(Body::from(body));
            *response.status_mut() =
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            for (name, value) in headers {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::try_from(name.as_str()),
                    HeaderValue::try_from(value.as_str()),
                ) {
                    response.headers_mut().append(name, value);
                }
            }
            response
        }
        Reply::Reset => {
            // A body that fails before its first byte makes the server drop the connection.
            let failing = futures_util::stream::once(async {
                Err::<Bytes, io::Error>(io::Error::other("reset by the fake"))
            });
            Response::new(Body::from_stream(failing))
        }
        Reply::Hang => {
            let mut stopping = shared.stopping.subscribe();
            // The sender lives as long as the fake.
            let _ = stopping.wait_for(|stopping| *stopping).await;
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Serves one socket until either side closes it or [`FakeClob::close_all`] does.
async fn serve_socket(shared: Arc<Shared>, socket: WebSocketStream<TcpStream>) {
    // Nagle's algorithm would hold small frames until the client's delayed ACK, real time in
    // which a test's virtual clock runs on. A socket that cannot turn it off is closed.
    if socket.get_ref().set_nodelay(true).is_err() {
        return;
    }
    // A socket whose peer is gone already cannot be sent to anyway.
    let Ok(client) = socket.get_ref().peer_addr() else {
        return;
    };
    let (outgoing_tx, mut outgoing) = mpsc::unbounded_channel();
    let id = {
        let mut state = shared.lock();
        let id = state.next_socket;
        state.next_socket += 1;
        state.sockets.insert(
            id,
            Socket {
                outgoing: outgoing_tx,
                client,
                messages: Vec::new(),
            },
        );
        id
    };
    let (mut sink, mut stream) = socket.split();
    loop {
        tokio::select! {
            Some(next) = outgoing.recv() => match next {
                Outgoing::Text(text) => {
                    if !send_queued(&mut sink, text, &mut outgoing).await {
                        break;
                    }
                }
                Outgoing::Close(code) => {
                    close_with(&mut sink, code).await;
                    break;
                }
            },
            frame = stream.next() => match frame {
                Some(Ok(message)) => {
                    let Some(text) = message.as_text() else {
                        continue;
                    };
                    if text == "PING" {
                        let silent = shared.lock().silent;
                        // Behind what is already queued, as a server answers in order.
                        if !silent && outgoing_pong(&shared, id) {
                            continue;
                        }
                    } else if let Ok(value) = serde_json::from_str::<Value>(text) {
                        shared.record(id, value);
                    }
                }
                Some(Err(_)) | None => break,
            },
        }
    }
    shared.lock().sockets.remove(&id);
}

/// Queues a `PONG` on socket `id`; says whether it was queued.
fn outgoing_pong(shared: &Shared, id: usize) -> bool {
    shared.lock().sockets.get(&id).is_some_and(|socket| {
        socket
            .outgoing
            .send(Outgoing::Text("PONG".to_owned()))
            .is_ok()
    })
}

/// Sends `first` and the text frames queued behind it, up to [`MAX_BATCH`], with one flush, as a
/// server's frames arrive in bulk; says whether they went. A close queued behind them is sent on
/// its own afterwards.
async fn send_queued(
    sink: &mut SplitSink<WebSocketStream<TcpStream>, Message>,
    first: String,
    outgoing: &mut mpsc::UnboundedReceiver<Outgoing>,
) -> bool {
    let mut batch = vec![Message::text(first)];
    let mut close = None;
    while batch.len() < MAX_BATCH {
        match outgoing.try_recv() {
            Ok(Outgoing::Text(text)) => batch.push(Message::text(text)),
            Ok(Outgoing::Close(code)) => {
                close = Some(code);
                break;
            }
            Err(_) => break,
        }
    }
    let mut frames = futures_util::stream::iter(batch.into_iter().map(Ok));
    let sent = matches!(
        tokio::time::timeout(SEND_TIMEOUT, sink.send_all(&mut frames)).await,
        Ok(Ok(()))
    );
    if let Some(code) = close {
        close_with(sink, code).await;
        return false;
    }
    sent
}

/// Closes with `code` in a close frame when the code may be sent, else without one.
async fn close_with(sink: &mut SplitSink<WebSocketStream<TcpStream>, Message>, code: u16) {
    if let Ok(code) = CloseCode::try_from(code)
        && !code.is_reserved()
    {
        let _ = send(sink, Message::close(Some(code), "")).await;
    }
}

/// Sends `message` on `sink` within [`SEND_TIMEOUT`]; says whether it went.
async fn send(sink: &mut SplitSink<WebSocketStream<TcpStream>, Message>, message: Message) -> bool {
    matches!(
        tokio::time::timeout(SEND_TIMEOUT, sink.send(message)).await,
        Ok(Ok(()))
    )
}
