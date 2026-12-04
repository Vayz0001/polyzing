//! A fake Discord gateway for button interactions (milestone 2).
//!
//! [`FakeGateway`] accepts WebSocket connections on 127.0.0.1 and speaks enough of the gateway
//! protocol for a twilight shard: HELLO on connect; READY, with a session id and its own
//! `ws://` URL as `resume_gateway_url`, after an IDENTIFY; RESUMED after a RESUME; a heartbeat
//! ACK for each heartbeat. Frames go out as plain text, which a shard asking for
//! `compress=zlib-stream` reads as well as compressed ones. A test dispatches events on the live
//! connection, drops it to make the shard resume, and reads what the shard sent: the opcodes of
//! its frames, the query it connected with and the close code it closed with. The IDENTIFY and
//! RESUME payloads hold the bot token, so the fake keeps only their opcodes and the resumed
//! session id, never a payload, and its `Debug` shows counts only.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_websockets::{Message, WebSocketStream};

use crate::loopback::{LoopbackError, LoopbackServer, spawn_loopback_ws};

/// The session id the fake gives every IDENTIFY.
pub const SESSION_ID: &str = "fake-session-0001";

/// The heartbeat interval HELLO asks for, in milliseconds: long enough that no test sees one.
pub const HEARTBEAT_INTERVAL_MS: u64 = 45_000;

/// What the shard did, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// A connection opened with this query string.
    Connected(String),
    /// A frame with this gateway opcode.
    Frame(u64),
    /// An IDENTIFY asking for these intents.
    Identified(u64),
    /// A RESUME of this session id.
    Resumed(String),
    /// The shard closed the connection with this close code.
    Closed(u16),
}

/// What the test asks of the live connection.
enum Command {
    /// Send this dispatch event.
    Dispatch { event: String, data: Value },
    /// Drop the connection without a close frame.
    Drop,
}

/// A fake Discord gateway on an ephemeral 127.0.0.1 port.
pub struct FakeGateway {
    server: LoopbackServer,
    shared: Arc<Shared>,
}

struct Shared {
    url: String,
    /// The live connection's command channel.
    live: Mutex<Option<mpsc::UnboundedSender<Command>>>,
    /// The last sequence number sent, across connections, as Discord keeps it per session.
    seq: Mutex<u64>,
    seen: watch::Sender<Vec<Seen>>,
}

impl fmt::Debug for FakeGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeGateway")
            .field("url", &self.shared.url)
            .field("seen", &self.shared.seen.borrow().len())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update is a single replace or increment, so a poisoned lock still holds valid data.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FakeGateway {
    /// Starts the fake.
    ///
    /// # Errors
    ///
    /// Binding the port failed.
    pub async fn spawn() -> io::Result<Self> {
        // The URL is known only once the port is bound, so connections read it from here.
        let url_slot: Arc<Mutex<Option<Arc<Shared>>>> = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&url_slot);
        let server = spawn_loopback_ws(move |request, ws| {
            let shared = lock(&slot).clone();
            let query = request.uri().query().unwrap_or_default().to_owned();
            async move {
                if let Some(shared) = shared {
                    connection(&shared, query, ws).await;
                }
            }
        })
        .await?;
        let shared = Arc::new(Shared {
            url: server.ws_url(),
            live: Mutex::new(None),
            seq: Mutex::new(0),
            seen: watch::Sender::new(Vec::new()),
        });
        *lock(&url_slot) = Some(Arc::clone(&shared));
        Ok(Self { server, shared })
    }

    /// `ws://127.0.0.1:<port>`, the gateway URL.
    #[must_use]
    pub fn url(&self) -> String {
        self.shared.url.clone()
    }

    /// The body of `GET /gateway/bot` that points a bot at this fake.
    #[must_use]
    pub fn gateway_bot(&self) -> Value {
        json!({
            "url": self.shared.url,
            "shards": 1,
            "session_start_limit": {
                "max_concurrency": 1,
                "remaining": 1000,
                "reset_after": 0,
                "total": 1000,
            },
        })
    }

    /// Sends the dispatch event `event` with `data` on the live connection; `false` when
    /// there is none.
    pub fn dispatch(&self, event: &str, data: Value) -> bool {
        self.command(Command::Dispatch {
            event: event.to_owned(),
            data,
        })
    }

    /// Drops the live connection without a close frame, as a network failure does; `false`
    /// when there is none.
    pub fn drop_connection(&self) -> bool {
        self.command(Command::Drop)
    }

    fn command(&self, command: Command) -> bool {
        lock(&self.shared.live)
            .as_ref()
            .is_some_and(|live| live.send(command).is_ok())
    }

    /// Everything the shard did so far, oldest first.
    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.borrow().clone()
    }

    /// Waits until `done` holds of what the shard did, and returns it all. Waits for ever if it
    /// never does, so tests bound it.
    pub async fn wait_until(&self, done: impl Fn(&[Seen]) -> bool) -> Vec<Seen> {
        let mut seen = self.shared.seen.subscribe();
        match seen.wait_for(|seen| done(seen)).await {
            Ok(seen) => seen.clone(),
            // The sender lives as long as the fake: unreachable while `self` is borrowed.
            Err(_) => self.seen(),
        }
    }

    /// Stops the fake, closing its connections.
    ///
    /// # Errors
    ///
    /// Whatever ended the server before the stop, or a panic in a connection.
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        self.server.shutdown().await
    }
}

/// Serves one connection until the shard closes it, it fails or the test drops it.
async fn connection(shared: &Shared, query: String, mut ws: WebSocketStream<TcpStream>) {
    let (commands, mut received) = mpsc::unbounded_channel();
    *lock(&shared.live) = Some(commands);
    shared
        .seen
        .send_modify(|seen| seen.push(Seen::Connected(query)));
    let hello = json!({"op": 10, "d": {"heartbeat_interval": HEARTBEAT_INTERVAL_MS}});
    if send(&mut ws, &hello).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            command = received.recv() => match command {
                Some(Command::Dispatch { event, data }) => {
                    if dispatch(shared, &mut ws, &event, data).await.is_err() {
                        return;
                    }
                }
                Some(Command::Drop) | None => return,
            },
            frame = ws.next() => {
                let Some(Ok(frame)) = frame else { return };
                if let Some((code, _)) = frame.as_close() {
                    shared.seen.send_modify(|seen| seen.push(Seen::Closed(code.into())));
                    // Reading on sends the close reply tokio-websockets queued, as Discord replies.
                    while ws.next().await.is_some() {}
                    return;
                }
                let Some(payload) = frame.as_text().and_then(|text| serde_json::from_str::<Value>(text).ok()) else {
                    continue;
                };
                if answer(shared, &mut ws, &payload).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Records a frame of the shard and answers it as the gateway does.
async fn answer(
    shared: &Shared,
    ws: &mut WebSocketStream<TcpStream>,
    payload: &Value,
) -> Result<(), tokio_websockets::Error> {
    let op = payload["op"].as_u64().unwrap_or(u64::MAX);
    shared.seen.send_modify(|seen| seen.push(Seen::Frame(op)));
    match op {
        // Heartbeat: ACK.
        1 => send(ws, &json!({"op": 11})).await,
        // Identify: READY.
        2 => {
            let intents = payload["d"]["intents"].as_u64().unwrap_or(u64::MAX);
            shared
                .seen
                .send_modify(|seen| seen.push(Seen::Identified(intents)));
            let ready = json!({
                "v": 10,
                "user": {"id": "123456789012345678", "username": "polyzing", "discriminator": "0", "avatar": null, "bot": true},
                "guilds": [],
                "session_id": SESSION_ID,
                "resume_gateway_url": shared.url,
                "shard": [0, 1],
                "application": {"id": "123456789012345678", "flags": 0},
            });
            dispatch(shared, ws, "READY", ready).await
        }
        // Resume: RESUMED.
        6 => {
            let session = payload["d"]["session_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            shared
                .seen
                .send_modify(|seen| seen.push(Seen::Resumed(session)));
            dispatch(shared, ws, "RESUMED", Value::Null).await
        }
        _ => Ok(()),
    }
}

async fn dispatch(
    shared: &Shared,
    ws: &mut WebSocketStream<TcpStream>,
    event: &str,
    data: Value,
) -> Result<(), tokio_websockets::Error> {
    let seq = {
        let mut seq = lock(&shared.seq);
        *seq += 1;
        *seq
    };
    send(ws, &json!({"op": 0, "t": event, "s": seq, "d": data})).await
}

async fn send(
    ws: &mut WebSocketStream<TcpStream>,
    payload: &Value,
) -> Result<(), tokio_websockets::Error> {
    ws.send(Message::text(payload.to_string())).await
}
