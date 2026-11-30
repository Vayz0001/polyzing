//! `spawn_loopback_http(handler)` and `spawn_loopback_ws(handler)` on ephemeral loopback ports.
//!
//! Plain HTTP and WebSocket, no TLS: the fakes listen on 127.0.0.1 only and tests never leave
//! the host.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::http::Request;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio_websockets::{ServerBuilder, WebSocketStream};

/// A server on an ephemeral 127.0.0.1 port, running on the tokio runtime it was spawned on.
///
/// Dropping it stops the server in the background; [`LoopbackServer::shutdown`] also waits
/// for it and reports how it ended.
#[derive(Debug)]
pub struct LoopbackServer {
    addr: SocketAddr,
    /// Dropping the sender is the stop signal.
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

/// Why a loopback server ended badly.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackError {
    /// Accepting or serving a connection failed, or a WebSocket handler panicked.
    #[error("loopback server failed: {0}")]
    Io(#[from] io::Error),
    /// The server task panicked or was cancelled.
    #[error("loopback server task ended abnormally: {0}")]
    Task(#[from] JoinError),
}

impl LoopbackServer {
    /// The address it listens on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `http://127.0.0.1:<port>`, with no trailing slash.
    #[must_use]
    pub fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// `ws://127.0.0.1:<port>`, with no trailing slash.
    #[must_use]
    pub fn ws_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    /// Stops accepting and waits for the server to end. An HTTP server first finishes the
    /// requests in flight; a WebSocket server closes its connections at once.
    ///
    /// # Errors
    ///
    /// Whatever ended the server before the stop, or a panic in its task.
    pub async fn shutdown(self) -> Result<(), LoopbackError> {
        let Self { stop, task, .. } = self;
        drop(stop);
        Ok(task.await??)
    }
}

/// Serves `router` over HTTP/1.1 on an ephemeral 127.0.0.1 port.
///
/// # Errors
///
/// Binding the port failed.
pub async fn spawn_loopback_http(router: Router) -> io::Result<LoopbackServer> {
    let listener = bind().await?;
    let addr = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                // Ok or Err alike: a sent value and a dropped sender both mean stop.
                let _ = stopped.await;
            })
            .await
    });
    Ok(LoopbackServer { addr, stop, task })
}

/// Accepts WebSocket connections on an ephemeral 127.0.0.1 port and runs `handler` on each,
/// with the upgrade request (path, query and headers) and the connected stream.
///
/// A failed handshake answers 400 and drops that connection only.
///
/// # Errors
///
/// Binding the port failed.
pub async fn spawn_loopback_ws<F, Fut>(handler: F) -> io::Result<LoopbackServer>
where
    F: Fn(Request<()>, WebSocketStream<TcpStream>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = bind().await?;
    let addr = listener.local_addr()?;
    let (stop, mut stopped) = oneshot::channel::<()>();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        // Owned here, so ending this task (stop, error or abort) closes every connection.
        let mut connections = JoinSet::new();
        loop {
            let (stream, _) = tokio::select! {
                _ = &mut stopped => {
                    connections.abort_all();
                    while let Some(ended) = connections.join_next().await {
                        reap(ended)?;
                    }
                    return Ok(());
                }
                accepted = listener.accept() => accepted?,
                Some(ended) = connections.join_next() => {
                    reap(ended)?;
                    continue;
                }
            };
            let handler = Arc::clone(&handler);
            connections.spawn(async move {
                if let Ok((request, ws)) = ServerBuilder::new().accept(stream).await {
                    handler(request, ws).await;
                }
            });
        }
    });
    Ok(LoopbackServer { addr, stop, task })
}

async fn bind() -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await
}

/// Turns a panicked connection handler into an error that ends the server, so the test
/// sees it at shutdown instead of only as a closed connection. A cancelled one was stopped
/// by shutdown, which is no failure.
fn reap(ended: Result<(), JoinError>) -> io::Result<()> {
    match ended {
        Err(err) if err.is_panic() => Err(io::Error::other(format!(
            "websocket handler panicked: {err}"
        ))),
        Ok(()) | Err(_) => Ok(()),
    }
}
