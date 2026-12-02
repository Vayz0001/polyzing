//! A fake Gamma API on loopback over plain http, resetting one connection in two as Gamma's CDN
//! does to fresh handshakes, with scripted answers per path and a record of every request.
//!
//! Stub: U2C declared the signatures; U29 fills them (milestone 2).

use std::io;

use crate::fake_data_api::{Reply, Request};
use crate::loopback::LoopbackError;

/// A fake Gamma API. Fields: U29.
#[derive(Debug)]
pub struct FakeGamma {}

impl FakeGamma {
    /// Starts the fake on an ephemeral loopback port, resetting every second new connection.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    #[expect(clippy::todo, reason = "stub: U29")]
    pub async fn spawn() -> io::Result<Self> {
        todo!()
    }

    /// `http://127.0.0.1:<port>`, for `POLYZING_GAMMA_URL`.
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

    /// Turns the one-in-two connection resets on or off.
    #[expect(clippy::todo, reason = "stub: U29")]
    pub fn set_resets(&self, _on: bool) {
        todo!()
    }

    /// Every request that got past a reset, in arrival order.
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
