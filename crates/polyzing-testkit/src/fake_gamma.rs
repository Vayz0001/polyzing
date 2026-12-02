//! A fake Gamma API on loopback over plain http, resetting one connection in two as Gamma's CDN
//! does to fresh handshakes, with scripted answers per path and a record of every request.
//!
//! It runs the fake Data API's scripted server with resets on: the first of every two new
//! connections is reset once the client has sent on it, before its request is read.

use std::io;

use crate::fake_data_api::{Reply, Request, ScriptedServer};
use crate::loopback::LoopbackError;

/// A fake Gamma API.
#[derive(Debug)]
pub struct FakeGamma {
    server: ScriptedServer,
}

impl FakeGamma {
    /// Starts the fake on an ephemeral loopback port, resetting every second new connection.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot bind.
    pub async fn spawn() -> io::Result<Self> {
        let server = ScriptedServer::spawn(true).await?;
        Ok(Self { server })
    }

    /// `http://127.0.0.1:<port>`, for `POLYZING_GAMMA_URL`.
    #[must_use]
    pub fn origin(&self) -> String {
        self.server.origin()
    }

    /// Answers every later request of `path` with what `reply` returns for it. A path without
    /// an answer gets 404.
    pub fn on(&self, path: &str, reply: impl Fn(&Request) -> Reply + Send + Sync + 'static) {
        self.server.on(path, reply);
    }

    /// Turns the one-in-two connection resets on or off.
    pub fn set_resets(&self, on: bool) {
        self.server.set_resets(on);
    }

    /// Every request that got past a reset, in arrival order.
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
