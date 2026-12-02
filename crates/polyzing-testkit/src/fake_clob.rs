//! A fake CLOB on loopback: the market WebSocket (frames sent byte for byte, closes with a code,
//! PONG on demand) and REST `POST /books`, with a record of every subscribe message and request.
//!
//! Stub: U2C declared the signatures; U35 fills them (milestone 2).

use std::io;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use serde_json::Value;

use crate::fake_data_api::{Reply, Request};
use crate::loopback::LoopbackError;

/// One message a socket sent the fake: a subscribe or unsubscribe, never a `PING`.
#[derive(Clone, Debug, PartialEq)]
pub struct SocketMessage {
    /// Which socket sent it, numbered from 0 in connect order.
    pub socket: usize,
    /// The message.
    pub message: Value,
}

/// A fake CLOB. Fields: U35.
#[derive(Debug)]
pub struct FakeClob {}

impl FakeClob {
    /// Starts the fake on an ephemeral loopback port; `clock` stamps what it records.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    #[expect(clippy::todo, reason = "stub: U35")]
    pub async fn spawn(_clock: Arc<dyn Clock>) -> io::Result<Self> {
        todo!()
    }

    /// `ws://127.0.0.1:<port>/ws/market`, for `POLYZING_CLOB_WS_URL`.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn ws_url(&self) -> String {
        todo!()
    }

    /// `http://127.0.0.1:<port>`, for `POLYZING_CLOB_URL`.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn rest_origin(&self) -> String {
        todo!()
    }

    /// Sends `frame` as a text frame, byte for byte, to every open socket whose messages so far
    /// `matches` accepts, and returns how many got it.
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn send(&self, _matches: impl Fn(&[Value]) -> bool, _frame: &str) -> usize {
        todo!()
    }

    /// Closes every open socket with close `code`, such as 1006 or 1013.
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn close_all(&self, _code: u16) {
        todo!()
    }

    /// Stops or resumes answering `PING` with `PONG`, keeping sockets open.
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn set_silent(&self, _silent: bool) {
        todo!()
    }

    /// Answers every later `POST /books` with what `reply` returns for its JSON body.
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn on_books(&self, _reply: impl Fn(&Value) -> Reply + Send + Sync + 'static) {
        todo!()
    }

    /// Every subscribe and unsubscribe message received so far, in arrival order.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn messages(&self) -> Vec<SocketMessage> {
        todo!()
    }

    /// Every REST request received so far, in arrival order.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U35")]
    pub fn requests(&self) -> Vec<Request> {
        todo!()
    }

    /// Stops the fake, closing every socket.
    ///
    /// # Errors
    ///
    /// [`LoopbackError`] when the server task failed.
    #[expect(clippy::todo, reason = "stub: U35")]
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        todo!()
    }
}
