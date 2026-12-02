//! A fake Polymarket Data API on loopback over plain http: scripted answers per path, served byte
//! for byte so recorded numbers keep their text, resets and hangs, and a record of every request.
//! [`Reply`] and [`Request`] are shared with the fake Gamma API.
//!
//! Stub: U2C declared the signatures; U29 fills them (milestone 2).

use std::io;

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

/// A fake Data API. Fields: U29.
#[derive(Debug)]
pub struct FakeDataApi {}

impl FakeDataApi {
    /// Starts the fake on an ephemeral loopback port.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    #[expect(clippy::todo, reason = "stub: U29")]
    pub async fn spawn() -> io::Result<Self> {
        todo!()
    }

    /// `http://127.0.0.1:<port>`, for `POLYZING_DATA_API_URL`.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U29")]
    pub fn origin(&self) -> String {
        todo!()
    }

    /// Answers every later request of `path` with what `reply` returns for it. A path without
    /// an answer gets 404.
    #[expect(clippy::todo, reason = "stub: U29")]
    pub fn on(&self, _path: &str, _reply: impl Fn(&Request) -> Reply + Send + Sync + 'static) {
        todo!()
    }

    /// Every request received so far, in arrival order.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U29")]
    pub fn requests(&self) -> Vec<Request> {
        todo!()
    }

    /// Stops the fake once the requests in flight are answered.
    ///
    /// # Errors
    ///
    /// [`LoopbackError`] when the server task failed.
    #[expect(clippy::todo, reason = "stub: U29")]
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        todo!()
    }
}
