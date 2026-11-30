//! U0T: loopback HTTP and WebSocket servers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::Router;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use polyzing_testkit::loopback::{LoopbackError, spawn_loopback_http, spawn_loopback_ws};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_websockets::{ClientBuilder, WebSocketStream};

/// One HTTP/1.1 request on a fresh connection; returns the raw response.
async fn http_get(addr: SocketAddr, path: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

fn hello_router() -> Router {
    Router::new().route("/hello", get(|| async { "hi" }))
}

#[tokio::test]
async fn http_serves_the_router_on_an_ephemeral_loopback_port() {
    let server = spawn_loopback_http(hello_router()).await.unwrap();
    assert_eq!(server.addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(server.addr().port(), 0);
    assert_eq!(
        server.http_url(),
        format!("http://127.0.0.1:{}", server.addr().port())
    );

    let ok = http_get(server.addr(), "/hello").await.unwrap();
    assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
    assert!(ok.ends_with("\r\n\r\nhi"), "{ok}");
    let missing = http_get(server.addr(), "/nope").await.unwrap();
    assert!(missing.starts_with("HTTP/1.1 404 "), "{missing}");

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn two_servers_get_different_ports() {
    let a = spawn_loopback_http(hello_router()).await.unwrap();
    let b = spawn_loopback_http(hello_router()).await.unwrap();
    assert_ne!(a.addr(), b.addr());
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}

#[tokio::test]
async fn http_shutdown_releases_the_port() {
    let server = spawn_loopback_http(hello_router()).await.unwrap();
    let addr = server.addr();
    server.shutdown().await.unwrap();
    let err = TcpStream::connect(addr).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
}

/// Received by a test WebSocket handler: the upgrade request's path and query, and the first
/// text message, if one came.
type Seen = (String, Option<String>);

/// A handler that reports what it saw, then holds the connection until the client goes.
fn reporting_handler(
    seen: mpsc::UnboundedSender<Seen>,
) -> impl Fn(axum::http::Request<()>, WebSocketStream<TcpStream>) -> BoxFuture<'static, ()>
+ Send
+ Sync
+ 'static {
    move |request, mut ws| {
        let seen = seen.clone();
        Box::pin(async move {
            let target = request.uri().to_string();
            let first = match ws.next().await {
                Some(Ok(message)) => message.as_text().map(str::to_owned),
                _ => None,
            };
            if seen.send((target, first)).is_err() {
                return;
            }
            while ws.next().await.is_some() {}
        })
    }
}

/// RFC 6455 section 1.3's example handshake: the client's nonce (sent base64-encoded) and the
/// accept value a server must answer it with.
const SAMPLE_NONCE: &[u8; 16] = b"the sample nonce";
const SAMPLE_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// Opens a WebSocket by hand. tokio-websockets can only send through `futures::Sink`, which
/// this crate cannot name (futures-util is built without its `sink` feature), so the client
/// side speaks the protocol directly.
async fn raw_ws_connect(addr: SocketAddr, target: &str) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(addr).await?;
    let nonce = STANDARD.encode(SAMPLE_NONCE);
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {nonce}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    let head = String::from_utf8_lossy(&head);
    if head.starts_with("HTTP/1.1 101 ") && head.contains(SAMPLE_ACCEPT) {
        Ok(stream)
    } else {
        Err(io::Error::other(format!("handshake refused: {head}")))
    }
}

/// Sends one masked text frame, as a client must.
async fn raw_ws_send_text(stream: &mut TcpStream, text: &str) -> io::Result<()> {
    let len = u8::try_from(text.len())
        .ok()
        .filter(|&len| len < 126)
        .ok_or_else(|| io::Error::other("short frames only"))?;
    let mask = [1_u8, 2, 3, 4];
    let mut frame = vec![0x81, 0x80 | len];
    frame.extend_from_slice(&mask);
    frame.extend(text.bytes().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    stream.write_all(&frame).await
}

#[tokio::test]
async fn ws_runs_the_handler_with_the_request_and_stream() {
    let (seen, mut reports) = mpsc::unbounded_channel();
    let server = spawn_loopback_ws(reporting_handler(seen)).await.unwrap();
    assert_eq!(server.addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        server.ws_url(),
        format!("ws://127.0.0.1:{}", server.addr().port())
    );

    // Two connections at once, each with its own handler.
    let mut first = raw_ws_connect(server.addr(), "/stream?x=1").await.unwrap();
    let mut second = raw_ws_connect(server.addr(), "/two").await.unwrap();
    raw_ws_send_text(&mut second, "second").await.unwrap();
    assert_eq!(
        reports.recv().await.unwrap(),
        ("/two".to_owned(), Some("second".to_owned()))
    );
    raw_ws_send_text(&mut first, "hello").await.unwrap();
    assert_eq!(
        reports.recv().await.unwrap(),
        ("/stream?x=1".to_owned(), Some("hello".to_owned()))
    );

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn ws_client_connects_with_tokio_websockets() {
    let (seen, mut reports) = mpsc::unbounded_channel();
    let server = spawn_loopback_ws(reporting_handler(seen)).await.unwrap();
    let stream = TcpStream::connect(server.addr()).await.unwrap();
    let url = format!("{}/feed", server.ws_url());
    let (ws, _response) = ClientBuilder::new()
        .uri(&url)
        .unwrap()
        .connect_on(stream)
        .await
        .unwrap();
    drop(ws);
    assert_eq!(reports.recv().await.unwrap(), ("/feed".to_owned(), None));
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn ws_shutdown_closes_open_connections_and_the_port() {
    let (seen, _reports) = mpsc::unbounded_channel();
    let server = spawn_loopback_ws(reporting_handler(seen)).await.unwrap();
    let addr = server.addr();
    let mut client = raw_ws_connect(addr, "/").await.unwrap();
    server.shutdown().await.unwrap();

    // The handler was still waiting for a first message: it is dropped and the socket closes.
    let mut rest = Vec::new();
    match client.read_to_end(&mut rest).await {
        Ok(_) => {}
        Err(err) => assert_eq!(err.kind(), io::ErrorKind::ConnectionReset),
    }
    let err = TcpStream::connect(addr).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn ws_rejects_a_plain_http_request_and_keeps_serving() {
    let (seen, mut reports) = mpsc::unbounded_channel();
    let server = spawn_loopback_ws(reporting_handler(seen)).await.unwrap();
    let response = http_get(server.addr(), "/").await.unwrap();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");

    let mut client = raw_ws_connect(server.addr(), "/after").await.unwrap();
    raw_ws_send_text(&mut client, "still up").await.unwrap();
    assert_eq!(
        reports.recv().await.unwrap(),
        ("/after".to_owned(), Some("still up".to_owned()))
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_panicking_ws_handler_is_reported_at_shutdown() {
    let server = spawn_loopback_ws(|_request, _ws| async move {
        std::panic::resume_unwind(Box::new("handler failed"));
    })
    .await
    .unwrap();
    let mut client = raw_ws_connect(server.addr(), "/").await.unwrap();
    // The socket closes when the handler unwinds.
    let mut rest = Vec::new();
    match client.read_to_end(&mut rest).await {
        Ok(_) => {}
        Err(err) => assert_eq!(err.kind(), io::ErrorKind::ConnectionReset),
    }
    let err = server.shutdown().await.unwrap_err();
    assert!(matches!(err, LoopbackError::Io(_)), "{err:?}");
}
