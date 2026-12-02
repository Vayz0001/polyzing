//! A fake Polymarket Data API on loopback over plain http: scripted answers per path, served byte
//! for byte so recorded numbers keep their text, resets and hangs, and a record of every request.
//! [`Reply`] and [`Request`] are shared with the fake Gamma API.
//!
//! The server is a small HTTP/1.1 loop rather than axum, because it must reset connections and
//! leave requests unanswered, which a well-behaved server never does. It reads each request's
//! head, answers with a `content-length` body and keeps the connection open for the next one
//! (unless the request asked to close it), so a client's pooled connection is reused as it would
//! be against the real API.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::Query;
use axum::http::{StatusCode, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinError, JoinHandle, JoinSet};

use crate::loopback::LoopbackError;

/// What the fake answers one request with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// A response: status, headers and the body bytes exactly as given.
    Body {
        /// The status.
        status: u16,
        /// Extra headers, such as `Retry-After` or `Cache-Control`.
        headers: Vec<(String, String)>,
        /// The body.
        body: Vec<u8>,
    },
    /// The connection is reset before a response.
    Reset,
    /// No answer at all, so the caller's timeout fires.
    Hang,
}

/// One request the fake received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The method.
    pub method: String,
    /// The path, such as `/v2/trades`.
    pub path: String,
    /// The query pairs, in order.
    pub query: Vec<(String, String)>,
}

/// A fake Data API.
#[derive(Debug)]
pub struct FakeDataApi {
    server: ScriptedServer,
}

impl FakeDataApi {
    /// Starts the fake on an ephemeral loopback port.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    pub async fn spawn() -> io::Result<Self> {
        let server = ScriptedServer::spawn(false).await?;
        Ok(Self { server })
    }

    /// `http://127.0.0.1:<port>`, for `POLYZING_DATA_API_URL`.
    #[must_use]
    pub fn origin(&self) -> String {
        self.server.origin()
    }

    /// Answers every later request of `path` with what `reply` returns for it. A path without
    /// an answer gets 404.
    pub fn on(&self, path: &str, reply: impl Fn(&Request) -> Reply + Send + Sync + 'static) {
        self.server.on(path, reply);
    }

    /// Every request received so far, in arrival order.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.server.requests()
    }

    /// Stops the fake once the requests in flight are answered.
    ///
    /// # Errors
    ///
    /// [`LoopbackError`] when the server task failed.
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        self.server.shutdown().await
    }
}

/// The most of a request head the server reads; a longer head closes the connection.
const HEAD_LIMIT: usize = 64 * 1024;

type Handler = Arc<dyn Fn(&Request) -> Reply + Send + Sync>;

/// The scripted HTTP/1.1 server behind the fake Data API and the fake Gamma API.
///
/// Stopping it (by [`ScriptedServer::shutdown`] or by dropping it) stops accepting, lets each
/// response being written finish, and closes idle connections and requests held by
/// [`Reply::Hang`] without an answer.
pub(crate) struct ScriptedServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    /// Sending `true`, or dropping the sender, is the stop signal.
    stop: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
}

struct Shared {
    routes: Mutex<HashMap<String, Handler>>,
    requests: Mutex<Vec<Request>>,
    /// Whether the first of every two new connections is reset before its request is read.
    resets: AtomicBool,
}

impl fmt::Debug for ScriptedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptedServer")
            .field("addr", &self.addr)
            .field("routes", &lock(&self.shared.routes).len())
            .field("requests", &lock(&self.shared.requests).len())
            .field("resets", &self.shared.resets.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update is a single insert or push, so a poisoned lock still holds valid data.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ScriptedServer {
    /// Starts the server on an ephemeral 127.0.0.1 port, resetting one new connection in two
    /// while `resets` is on.
    pub(crate) async fn spawn(resets: bool) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            routes: Mutex::new(HashMap::new()),
            requests: Mutex::new(Vec::new()),
            resets: AtomicBool::new(resets),
        });
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(serve(listener, Arc::clone(&shared), stopped));
        Ok(Self {
            addr,
            shared,
            stop,
            task,
        })
    }

    /// `http://127.0.0.1:<port>`.
    pub(crate) fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Answers every later request of `path` with `reply`.
    pub(crate) fn on(&self, path: &str, reply: impl Fn(&Request) -> Reply + Send + Sync + 'static) {
        lock(&self.shared.routes).insert(path.to_owned(), Arc::new(reply));
    }

    /// Turns the one-in-two connection resets on or off.
    pub(crate) fn set_resets(&self, on: bool) {
        self.shared.resets.store(on, Ordering::SeqCst);
    }

    /// Every request read so far, in arrival order.
    pub(crate) fn requests(&self) -> Vec<Request> {
        lock(&self.shared.requests).clone()
    }

    /// Stops the server and waits for its connections to end.
    pub(crate) async fn shutdown(self) -> Result<(), LoopbackError> {
        let Self { stop, task, .. } = self;
        drop(stop);
        Ok(task.await??)
    }
}

impl Shared {
    /// Records `request` and returns the reply its path's handler gives, or 404.
    fn answer(&self, request: Request) -> Reply {
        let handler = lock(&self.routes).get(&request.path).cloned();
        let reply = handler.map_or_else(
            || Reply::Body {
                status: 404,
                headers: Vec::new(),
                body: Vec::new(),
            },
            |handler| handler(&request),
        );
        lock(&self.requests).push(request);
        reply
    }
}

/// Completes once the stop signal is sent or its sender is dropped.
async fn until_stopped(mut stopped: watch::Receiver<bool>) {
    // An error means the sender is gone, which is a stop as well.
    drop(stopped.wait_for(|stop| *stop).await);
}

async fn serve(
    listener: TcpListener,
    shared: Arc<Shared>,
    stopped: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    let mut fresh: u64 = 0;
    let stop = until_stopped(stopped.clone());
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let reset = shared.resets.load(Ordering::SeqCst) && fresh.is_multiple_of(2);
                fresh = fresh.wrapping_add(1);
                connections.spawn(connection(stream, reset, Arc::clone(&shared), stopped.clone()));
            }
            Some(ended) = connections.join_next() => reap(ended)?,
        }
    }
    drop(listener);
    while let Some(ended) = connections.join_next().await {
        reap(ended)?;
    }
    Ok(())
}

/// Turns a panicked connection (a test's reply closure panicked) into an error the test sees at
/// shutdown.
fn reap(ended: Result<(), JoinError>) -> io::Result<()> {
    match ended {
        Err(err) if err.is_panic() => Err(io::Error::other(format!(
            "a scripted reply panicked: {err}"
        ))),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// Serves one connection: requests one after another until the client closes it, a reply ends
/// it, or the server stops.
async fn connection(
    mut stream: TcpStream,
    reset: bool,
    shared: Arc<Shared>,
    stopped: watch::Receiver<bool>,
) {
    if reset {
        // Wait for the client's first bytes, so the reset lands with data unread as a CDN's
        // reset of a fresh handshake does.
        tokio::select! {
            () = until_stopped(stopped) => {}
            readable = stream.readable() => if readable.is_ok() { reset_now(stream) },
        }
        return;
    }
    let mut buffered = Vec::new();
    loop {
        let head = tokio::select! {
            () = until_stopped(stopped.clone()) => return,
            head = read_request(&mut stream, &mut buffered) => head,
        };
        let Some((request, closes)) = head.as_deref().and_then(parse_head) else {
            return;
        };
        match shared.answer(request) {
            Reply::Body {
                status,
                headers,
                body,
            } => {
                let written = write_response(&mut stream, status, &headers, &body).await;
                if written.is_err() || closes {
                    return;
                }
            }
            Reply::Reset => {
                reset_now(stream);
                return;
            }
            Reply::Hang => {
                tokio::select! {
                    () = until_stopped(stopped) => {}
                    () = until_closed(&mut stream) => {}
                }
                return;
            }
        }
    }
}

/// Closes `stream` with an RST instead of a FIN.
fn reset_now(stream: TcpStream) {
    // Without zero linger the close is a FIN, which the client also sees as a connection closed
    // before its response; the RST is only the closer imitation.
    let _ = stream.set_zero_linger();
    drop(stream);
}

/// Reads until the client closes the connection or it fails.
async fn until_closed(stream: &mut TcpStream) {
    let mut chunk = [0_u8; 1024];
    while stream.read(&mut chunk).await.is_ok_and(|read| read > 0) {}
}

/// Reads the next request's head and skips its body; `None` when the connection closed or
/// sent something too large.
async fn read_request(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> Option<String> {
    let head = loop {
        if let Some(end) = buffered.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffered.split_off(end.saturating_add(4));
            break String::from_utf8(std::mem::replace(buffered, rest)).ok()?;
        }
        if buffered.len() > HEAD_LIMIT || !read_more(stream, buffered).await {
            return None;
        }
    };
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    let length = length.unwrap_or(0);
    while buffered.len() < length {
        if !read_more(stream, buffered).await {
            return None;
        }
    }
    buffered.drain(..length);
    Some(head)
}

/// Appends what the connection has next; false when it closed or failed.
async fn read_more(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> bool {
    let mut chunk = [0_u8; 4096];
    match stream.read(&mut chunk).await {
        Ok(0) | Err(_) => false,
        Ok(read) => chunk.get(..read).is_some_and(|bytes| {
            buffered.extend_from_slice(bytes);
            true
        }),
    }
}

/// The method, path and query pairs of a request head, and whether it asks to close the
/// connection after its response; `None` for a malformed head.
fn parse_head(head: &str) -> Option<(Request, bool)> {
    let mut lines = head.lines();
    let mut parts = lines.next()?.split(' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let uri = target.parse::<Uri>().ok()?;
    let Query(query) = Query::<Vec<(String, String)>>::try_from_uri(&uri).ok()?;
    let closes = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("connection")
                && value.trim().eq_ignore_ascii_case("close")
        })
    });
    let request = Request {
        method: method.to_owned(),
        path: uri.path().to_owned(),
        query,
    };
    Some((request, closes))
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<()> {
    let reason = StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Unknown");
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
