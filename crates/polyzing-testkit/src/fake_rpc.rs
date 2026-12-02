//! A fake Polygon RPC provider on loopback: JSON-RPC over plain http and ws, scripted answers per
//! method, `eth_subscription` notifications, freezes and dropped connections, and a record of
//! every call, so provider, pipeline and positions tests run without network.
//!
//! Stub: U2C declared the signatures; U27 fills them (milestone 2).

use std::io;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use serde_json::Value;

use crate::loopback::LoopbackError;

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
}

/// A fake provider. Fields: U27.
#[derive(Debug)]
pub struct FakeRpc {}

impl FakeRpc {
    /// Starts the fake on an ephemeral loopback port; `clock` stamps what it records.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    #[expect(clippy::todo, reason = "stub: U27")]
    pub async fn spawn(_clock: Arc<dyn Clock>) -> io::Result<Self> {
        todo!()
    }

    /// `http://127.0.0.1:<port>`, for calls over HTTP.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn http_url(&self) -> String {
        todo!()
    }

    /// `ws://127.0.0.1:<port>`, for subscriptions and calls over a socket.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn ws_url(&self) -> String {
        todo!()
    }

    /// Answers every later call of `method` with what `reply` returns for its params. A method
    /// without an answer gets JSON-RPC error -32601.
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn on(&self, _method: &str, _reply: impl Fn(&Value) -> RpcReply + Send + Sync + 'static) {
        todo!()
    }

    /// Sends `result` as an `eth_subscription` notification to every live subscription whose
    /// `eth_subscribe` params `matches` accepts, and returns how many got it.
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn notify(&self, _matches: impl Fn(&Value) -> bool, _result: Value) -> usize {
        todo!()
    }

    /// Stops answering and notifying, keeping every connection open: a frozen provider.
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn freeze(&self) {
        todo!()
    }

    /// Answers and notifies again after [`FakeRpc::freeze`].
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn thaw(&self) {
        todo!()
    }

    /// Closes every open socket and drops every live subscription.
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn drop_connections(&self) {
        todo!()
    }

    /// Every call received so far, in arrival order.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn calls(&self) -> Vec<RpcCall> {
        todo!()
    }

    /// The `eth_subscribe` params of every live subscription.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U27")]
    pub fn subscriptions(&self) -> Vec<Value> {
        todo!()
    }

    /// Stops the fake once the calls in flight are answered.
    ///
    /// # Errors
    ///
    /// [`LoopbackError`] when the server task failed.
    #[expect(clippy::todo, reason = "stub: U27")]
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        todo!()
    }
}
