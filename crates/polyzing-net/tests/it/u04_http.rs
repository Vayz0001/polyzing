//! U04: HTTP clients: body caps, hung-server timeouts, connect-reset retries and budgets.
//!
//! The fakes here are raw TCP: they reset, hang and answer malformed HTTP, which the testkit's
//! well-behaved loopback servers never do (and its HTTP server takes an axum `Router`, which this
//! crate does not depend on).

use std::fmt::{self, Write as _};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, Sleep, UtcMillis};
use polyzing_net::backoff::STAGGER;
use polyzing_net::budget::{
    Budget, BudgetError, CLOB_BOOKS, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, Family,
    GAMMA_MARKETS, Unit,
};
use polyzing_net::egress::EgressPolicy;
use polyzing_net::http::{
    API_BODY_LIMIT, ClientKind, EGRESS_BODY_LIMIT, HttpClient, HttpError, Request, Timeouts,
    TransportError,
};
use polyzing_testkit::clock::ManualClock;
use reqwest::StatusCode;
use reqwest::header::{HeaderName, HeaderValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};
use url::Url;

use crate::u04_egress::{Answer, FakeDns, egress_client, ip, policy};

pub(crate) const START: UtcMillis = UtcMillis::from_millis(1_700_000_000_000);

/// A loopback TCP server that hands each accepted connection, with its index from zero, to
/// `handler`. Dropping it stops accepting.
pub(crate) struct RawServer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

#[cfg(test)]
impl RawServer {
    pub(crate) async fn spawn<F, Fut>(handler: F) -> Self
    where
        F: Fn(usize, TcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let index = counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(handler(index, stream));
            }
        });
        Self {
            addr,
            accepted,
            task,
        }
    }

    pub(crate) const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `<scheme>://127.0.0.1:<port><path>`.
    pub(crate) fn url(&self, scheme: &str, path: &str) -> Url {
        Url::parse(&format!("{scheme}://{}{path}", self.addr)).unwrap()
    }

    pub(crate) fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One request as a raw server read it.
#[derive(Debug)]
pub(crate) struct SeenRequest {
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

/// Reads one request: the head, then a body of its `content-length`.
pub(crate) async fn read_request(stream: &mut TcpStream) -> SeenRequest {
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let read = stream.read(&mut buf).await.unwrap_or(0);
        if read == 0 {
            break bytes.len();
        }
        bytes.extend_from_slice(&buf[..read]);
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = bytes[head_end..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut buf).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        body.extend_from_slice(&buf[..read]);
    }
    SeenRequest { head, body }
}

/// Answers with `status` and `body`, then closes. Write errors are ignored: a client that
/// stopped reading early is part of several tests.
pub(crate) async fn answer(mut stream: TcpStream, status: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    if stream.write_all(head.as_bytes()).await.is_ok() {
        let _ = stream.write_all(body).await;
    }
}

/// Waits until the client has sent something, then resets the connection with unread data
/// in the buffer: the kernel answers with RST, as a CloudFront edge does mid-handshake.
#[cfg(test)]
pub(crate) async fn reset(stream: TcpStream) {
    stream.readable().await.unwrap();
    stream.set_zero_linger().unwrap();
    drop(stream);
}

/// Reads until the client closes the connection.
pub(crate) async fn until_closed(mut stream: TcpStream) {
    let mut buf = [0_u8; 4096];
    while stream.read(&mut buf).await.is_ok_and(|read| read > 0) {}
}

fn manual_clock() -> ManualClock {
    ManualClock::new(START)
}

#[cfg(test)]
fn client(kind: ClientKind, clock: &ManualClock) -> HttpClient {
    HttpClient::new(kind, Arc::new(clock.clone())).unwrap()
}

/// An egress policy that lets webhooks reach the loopback fakes over http.
#[cfg(test)]
pub(crate) fn loopback_policy(clock: &ManualClock) -> EgressPolicy {
    EgressPolicy::new(
        vec!["127.0.0.1/32".parse().unwrap()],
        Arc::new(clock.clone()),
    )
}

/// A server answering every request with 200 and `len` bytes.
async fn body_server(len: usize) -> RawServer {
    RawServer::spawn(move |_, mut stream| async move {
        read_request(&mut stream).await;
        answer(stream, "200 OK", &vec![b'x'; len]).await;
    })
    .await
}

#[tokio::test]
async fn a_post_carries_its_method_headers_and_body() {
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let server = RawServer::spawn(move |_, mut stream| {
        let seen_tx = seen_tx.clone();
        async move {
            seen_tx.send(read_request(&mut stream).await).unwrap();
            answer(stream, "204 No Content", b"").await;
        }
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Egress(loopback_policy(&clock)), &clock);
    let request = Request::post(
        server.url("http", "/hook?x=1"),
        HeaderValue::from_static("application/json"),
        br#"{"a":1}"#.to_vec(),
    )
    .header(
        HeaderName::from_static("webhook-id"),
        HeaderValue::from_static("msg_1"),
    );

    let response = client.send(request).await.unwrap();

    assert_eq!(response.status, StatusCode::NO_CONTENT);
    assert!(response.body.is_empty());
    let seen = seen.recv().await.unwrap();
    let head = seen.head.to_ascii_lowercase();
    assert!(head.starts_with("post /hook?x=1 http/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nwebhook-id: msg_1\r\n"), "{head}");
    assert!(
        head.contains("\r\ncontent-type: application/json\r\n"),
        "{head}"
    );
    assert_eq!(seen.body, br#"{"a":1}"#);
}

#[tokio::test]
async fn egress_bodies_are_cut_at_64_kib() {
    assert_eq!(EGRESS_BODY_LIMIT, 64 * 1024);
    let cases = [
        (0, 0, false),
        (1, 1, false),
        (EGRESS_BODY_LIMIT - 1, EGRESS_BODY_LIMIT - 1, false),
        (EGRESS_BODY_LIMIT, EGRESS_BODY_LIMIT, false),
        (EGRESS_BODY_LIMIT + 1, EGRESS_BODY_LIMIT, true),
        (1024 * 1024, EGRESS_BODY_LIMIT, true),
    ];
    let clock = manual_clock();
    let client = client(ClientKind::Egress(loopback_policy(&clock)), &clock);
    for (sent, kept, truncated) in cases {
        let server = body_server(sent).await;
        let response = client
            .send(Request::get(server.url("http", "/")))
            .await
            .unwrap();
        assert_eq!(response.status, StatusCode::OK, "{sent}");
        assert_eq!(response.body.len(), kept, "{sent}");
        assert_eq!(response.truncated, truncated, "{sent}");
    }
}

#[tokio::test]
async fn api_bodies_over_the_limit_are_errors() {
    let clock = manual_clock();
    let client = client(ClientKind::Polymarket, &clock);

    let whole = body_server(API_BODY_LIMIT).await;
    let response = client
        .send(Request::get(whole.url("http", "/")))
        .await
        .unwrap();
    assert_eq!(response.body.len(), API_BODY_LIMIT);
    assert!(!response.truncated);

    let declared = body_server(API_BODY_LIMIT + 1).await;
    let err = client
        .send(Request::get(declared.url("http", "/")))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            HttpError::BodyTooLarge {
                status: StatusCode::OK,
                limit: API_BODY_LIMIT
            }
        ),
        "{err:?}"
    );

    // No content-length: the limit is enforced while streaming.
    let chunked = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
        let chunk = vec![b'x'; 1024 * 1024];
        let mut out = stream.write_all(head.as_bytes()).await;
        for _ in 0..17 {
            if out.is_err() {
                return;
            }
            out = stream
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await;
            if out.is_ok() {
                out = stream.write_all(&chunk).await;
            }
            if out.is_ok() {
                out = stream.write_all(b"\r\n").await;
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
    })
    .await;
    let err = client
        .send(Request::get(chunked.url("http", "/")))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            HttpError::BodyTooLarge {
                status: StatusCode::OK,
                limit: API_BODY_LIMIT
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_hung_server_times_out_at_the_kind_total_and_the_connection_is_released() {
    let (closed_tx, mut closed) = mpsc::unbounded_channel();
    let server = RawServer::spawn(move |_, mut stream| {
        let closed_tx = closed_tx.clone();
        async move {
            read_request(&mut stream).await;
            until_closed(stream).await;
            closed_tx.send(()).unwrap();
        }
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Polymarket, &clock);
    let Timeouts { total, .. } = ClientKind::Polymarket.timeouts();
    let url = server.url("http", "/v2/trades");
    let task = tokio::spawn(async move { client.send(Request::get(url)).await });

    clock.wait_for_sleepers(1).await;
    clock.advance(total - Duration::from_millis(1));
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished());
    clock.advance(Duration::from_millis(1));

    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HttpError::Timeout(after) if after == total),
        "{err:?}"
    );
    closed.recv().await.unwrap();
    assert_eq!(server.accepted(), 1);
}

#[tokio::test]
async fn a_body_that_stalls_times_out() {
    let server = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        let partial = "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nabc";
        stream.write_all(partial.as_bytes()).await.unwrap();
        until_closed(stream).await;
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Rpc, &clock);
    let Timeouts { total, .. } = ClientKind::Rpc.timeouts();
    let url = server.url("http", "/");
    let task = tokio::spawn(async move { client.send(Request::get(url)).await });

    clock.wait_for_sleepers(1).await;
    clock.advance(total);

    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HttpError::Timeout(after) if after == total),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_connection_reset_before_the_response_is_retried() {
    let server = RawServer::spawn(|index, mut stream| async move {
        if index == 0 {
            reset(stream).await;
        } else {
            read_request(&mut stream).await;
            answer(stream, "200 OK", b"ok").await;
        }
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Polymarket, &clock);
    let url = server.url("http", "/markets");
    let mut task = tokio::spawn(async move { client.send(Request::get(url)).await });

    // Two sleepers: the request's deadline and the backoff before the next attempt. The first
    // backoff is at most 250 ms.
    let response = loop {
        tokio::select! {
            done = &mut task => break done.unwrap().unwrap(),
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(250)),
        }
    };

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, b"ok");
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn tls_handshake_resets_are_retried_until_the_deadline_even_for_a_post() {
    let server = RawServer::spawn(|_, stream| reset(stream)).await;
    let clock = manual_clock();
    let client = client(ClientKind::Rpc, &clock);
    let url = server.url("https", "/");
    let post = Request::post(
        url,
        HeaderValue::from_static("application/json"),
        b"{}".to_vec(),
    );
    let mut task = tokio::spawn(async move { client.send(post).await });

    // Time moves only while the client waits between attempts, one millisecond at a time, so
    // the deadline can only pass where the client checks it.
    let err = loop {
        tokio::select! {
            done = &mut task => break done.unwrap().unwrap_err(),
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(1)),
        }
    };

    assert!(
        matches!(err, HttpError::Transport(TransportError::Tls)),
        "{err:?}"
    );
    assert!(server.accepted() >= 2, "{}", server.accepted());
    let elapsed = clock.now().saturating_duration_since(START);
    assert!(elapsed < ClientKind::Rpc.timeouts().total, "{elapsed:?}");
}

#[tokio::test]
async fn a_malformed_response_is_not_retried() {
    let server = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        let _ = stream.write_all(b"not http at all\r\n\r\n").await;
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Polymarket, &clock);

    let err = client
        .send(Request::get(server.url("http", "/")))
        .await
        .unwrap_err();

    assert!(
        matches!(err, HttpError::Transport(TransportError::Status)),
        "{err:?}"
    );
    assert_eq!(server.accepted(), 1);
}

#[tokio::test]
async fn transport_errors_never_show_the_url() {
    let server = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        let _ = stream.write_all(b"not http at all\r\n\r\n").await;
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Polymarket, &clock);

    let err = client
        .send(Request::get(server.url("http", "/secret-token-path")))
        .await
        .unwrap_err();

    assert!(!err.to_string().contains("secret-token-path"), "{err}");
    assert!(!format!("{err:?}").contains("secret-token-path"), "{err:?}");
}

#[test]
fn each_kind_has_its_timeouts() {
    let clock = manual_clock();
    let egress = ClientKind::Egress(loopback_policy(&clock));
    assert_eq!(
        egress.timeouts(),
        Timeouts {
            connect: Duration::from_secs(5),
            total: Duration::from_secs(15),
        }
    );
    for kind in [ClientKind::Polymarket, ClientKind::Rpc] {
        let Timeouts { connect, total } = kind.timeouts();
        assert!(connect <= total, "{kind:?}");
        assert!(total <= Duration::from_secs(15), "{kind:?}");
    }
}

#[tokio::test]
async fn a_post_cut_off_after_sending_is_returned_not_resent() {
    // A reset (RST) and a plain close (FIN) after the request may have been written.
    let reset_server = RawServer::spawn(|_, stream| reset(stream)).await;
    let closing_server = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        drop(stream);
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Egress(loopback_policy(&clock)), &clock);
    for server in [&reset_server, &closing_server] {
        let post = Request::post(
            server.url("http", "/hook"),
            HeaderValue::from_static("application/json"),
            b"{}".to_vec(),
        );
        let err = client.send(post).await.unwrap_err();
        assert!(
            matches!(err, HttpError::Transport(TransportError::Reset)),
            "{err:?}"
        );
        assert_eq!(server.accepted(), 1, "a POST is never sent again silently");
    }
}

#[tokio::test]
async fn a_get_closed_before_its_response_is_retried() {
    let server = RawServer::spawn(|index, mut stream| async move {
        read_request(&mut stream).await;
        if index == 0 {
            drop(stream);
        } else {
            answer(stream, "200 OK", b"ok").await;
        }
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Polymarket, &clock);
    let url = server.url("http", "/markets");
    let mut task = tokio::spawn(async move { client.send(Request::get(url)).await });

    let response = loop {
        tokio::select! {
            done = &mut task => break done.unwrap().unwrap(),
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(250)),
        }
    };

    assert_eq!(response.body, b"ok");
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn a_body_declared_over_the_cap_returns_once_the_cap_is_full() {
    let (closed_tx, mut closed) = mpsc::unbounded_channel();
    let server = RawServer::spawn(move |_, mut stream| {
        let closed_tx = closed_tx.clone();
        async move {
            read_request(&mut stream).await;
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", 1024 * 1024);
            stream.write_all(head.as_bytes()).await.unwrap();
            stream
                .write_all(&vec![b'x'; EGRESS_BODY_LIMIT])
                .await
                .unwrap();
            // The rest never comes.
            until_closed(stream).await;
            closed_tx.send(()).unwrap();
        }
    })
    .await;
    let clock = manual_clock();
    let client = client(ClientKind::Egress(loopback_policy(&clock)), &clock);

    // Time never moves: the send must not wait for the body the declared length promises.
    let response = client
        .send(Request::get(server.url("http", "/")))
        .await
        .unwrap();

    assert_eq!(response.body.len(), EGRESS_BODY_LIMIT);
    assert!(response.truncated);
    closed.recv().await.unwrap();
}

/// A server that keeps each connection open and answers every request on it.
#[cfg(test)]
async fn keep_alive_server() -> RawServer {
    RawServer::spawn(|_, mut stream| async move {
        loop {
            let request = read_request(&mut stream).await;
            if request.head.is_empty() {
                return;
            }
            let reply = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
            if stream.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
        }
    })
    .await
}

#[tokio::test]
async fn cold_connects_to_one_host_start_a_stagger_apart() {
    let server = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        answer(stream, "200 OK", b"ok").await;
    })
    .await;
    let clock = manual_clock();
    let dns = FakeDns::default().with("hook.test", Answer::Addresses(vec![ip("127.0.0.1")]));
    let client = egress_client(policy(&clock, &["127.0.0.1/32"], dns), &clock);
    let target = Url::parse(&format!("http://hook.test:{}/", server.addr().port())).unwrap();

    client.send(Request::get(target.clone())).await.unwrap();
    // The server closed that connection, so the next request needs a fresh one.
    let task = tokio::spawn(async move { client.send(Request::get(target)).await });
    // Its deadline and its turn.
    clock.wait_for_sleepers(2).await;
    assert_eq!(server.accepted(), 1);
    clock.advance(STAGGER - Duration::from_millis(1));
    assert_eq!(clock.pending_sleepers(), 2);
    clock.advance(Duration::from_millis(1));

    task.await.unwrap().unwrap();
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn pooled_connections_are_reused_without_waiting() {
    let server = keep_alive_server().await;
    let clock = manual_clock();
    let dns = FakeDns::default().with("hook.test", Answer::Addresses(vec![ip("127.0.0.1")]));
    let client = egress_client(policy(&clock, &["127.0.0.1/32"], dns), &clock);
    let target = Url::parse(&format!("http://hook.test:{}/", server.addr().port())).unwrap();

    // Time never moves, so a request that waited for a turn would never finish.
    for _ in 0..3 {
        let response = client.send(Request::get(target.clone())).await.unwrap();
        assert_eq!(response.body, b"ok");
    }
    assert_eq!(server.accepted(), 1);
}

#[tokio::test]
async fn a_burst_of_fresh_connects_queues_for_turns_and_never_fails() {
    let server = keep_alive_server().await;
    let clock = manual_clock();
    let dns =
        Arc::new(FakeDns::default().with("hook.test", Answer::Addresses(vec![ip("127.0.0.1")])));
    let allowlist = vec!["127.0.0.1/32".parse().unwrap()];
    let policy = EgressPolicy::with_lookup(allowlist, Arc::new(clock.clone()), dns.clone());
    let client = Arc::new(egress_client(policy, &clock));
    let target = Url::parse(&format!("http://hook.test:{}/", server.addr().port())).unwrap();
    let requests = 40;
    let unfinished = Arc::new(AtomicUsize::new(requests));
    let finished = Arc::new(tokio::sync::Notify::new());
    let tasks: Vec<_> = (0..requests)
        .map(|_| {
            let (client, target) = (Arc::clone(&client), target.clone());
            let (unfinished, finished) = (Arc::clone(&unfinished), Arc::clone(&finished));
            tokio::spawn(async move {
                let sent = client.send(Request::get(target)).await;
                unfinished.fetch_sub(1, Ordering::SeqCst);
                finished.notify_one();
                sent
            })
        })
        .collect();

    // Time moves only once every unfinished request waits on the clock: its deadline and its turn.
    let mut first_moment = true;
    while unfinished.load(Ordering::SeqCst) > 0 {
        let waiting = 2 * unfinished.load(Ordering::SeqCst);
        tokio::select! {
            () = finished.notified() => {}
            () = clock.wait_for_sleepers(waiting) => {
                if first_moment {
                    // One connect started; the rest queued without even resolving the host.
                    assert_eq!(dns.lookups(), 1);
                    first_moment = false;
                }
                clock.advance(STAGGER);
            }
        }
    }

    for task in tasks {
        let response = task.await.unwrap().unwrap();
        assert_eq!(response.status, StatusCode::OK);
    }
    assert_eq!(
        client.host_failures("hook.test"),
        0,
        "queueing is not failing"
    );
}

#[tokio::test]
async fn a_hosts_connect_failures_hold_back_the_next_request() {
    let server = RawServer::spawn(|_, stream| reset(stream)).await;
    let clock = manual_clock();
    let client = Arc::new(client(ClientKind::Rpc, &clock));
    let url = server.url("https", "/");
    let send = |client: &Arc<HttpClient>| {
        let client = Arc::clone(client);
        let url = url.clone();
        tokio::spawn(async move { client.send(Request::get(url)).await })
    };

    let mut first = send(&client);
    let err = loop {
        tokio::select! {
            done = &mut first => break done.unwrap().unwrap_err(),
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(1)),
        }
    };
    assert!(
        matches!(err, HttpError::Transport(TransportError::Tls)),
        "{err:?}"
    );
    let attempts = server.accepted();

    // The host is still backing off: the next request waits for it, or gives up at once when
    // the wait outlasts its deadline, and connects to nothing meanwhile.
    let mut second = send(&client);
    tokio::select! {
        done = &mut second => {
            let err = done.unwrap().unwrap_err();
            assert!(matches!(err, HttpError::BackingOff { .. }), "{err:?}");
        }
        () = clock.wait_for_sleepers(2) => {
            assert_eq!(server.accepted(), attempts);
            let err = loop {
                tokio::select! {
                    done = &mut second => break done.unwrap().unwrap_err(),
                    () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(1)),
                }
            };
            assert!(matches!(err, HttpError::Transport(TransportError::Tls) | HttpError::BackingOff { .. }), "{err:?}");
        }
    }
}

const PROXY_CHILD: &str = "POLYZING_TEST_PROXY_CHILD";

#[tokio::test]
async fn proxy_variables_are_ignored() {
    let proxy = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        answer(stream, "502 Bad Gateway", b"proxy").await;
    })
    .await;
    let target = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        answer(stream, "200 OK", b"direct").await;
    })
    .await;
    let proxy_url = format!("http://{}", proxy.addr());
    let target_url = target.url("http", "/").to_string();
    let exe = std::env::current_exe().unwrap();

    // The variables are process-wide, so a fresh copy of this binary sees them.
    let output = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(exe);
        child
            .args([
                "--exact",
                "u04_http::child_ignores_proxy_variables",
                "--nocapture",
            ])
            .env(PROXY_CHILD, target_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            child.env(name, &proxy_url);
        }
        child.output()
    })
    .await
    .unwrap()
    .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed:\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "child ran no test:\n{stdout}"
    );
    assert_eq!(proxy.accepted(), 0);
    assert_eq!(target.accepted(), 2);
}

#[tokio::test]
async fn child_ignores_proxy_variables() {
    let Some(target) = std::env::var_os(PROXY_CHILD) else {
        return;
    };
    let target = Url::parse(target.to_str().unwrap()).unwrap();
    let clock = manual_clock();
    for kind in [
        ClientKind::Polymarket,
        ClientKind::Egress(loopback_policy(&clock)),
    ] {
        let response = client(kind, &clock)
            .send(Request::get(target.clone()))
            .await
            .unwrap();
        assert_eq!(response.body, b"direct");
    }
}

// Budgets.

fn per_second(name: &'static str, unit: Unit, amount: u32) -> Family {
    Family::new(name, unit, amount, Duration::from_secs(1))
}

#[cfg(test)]
fn budget(clock: &ManualClock, families: impl IntoIterator<Item = Family>) -> Arc<Budget> {
    Arc::new(Budget::new(Arc::new(clock.clone()), families).unwrap())
}

#[test]
fn the_documented_budgets_are_a_quarter_of_the_limits() {
    let ten_seconds = Duration::from_secs(10);
    for (family, name, amount) in [
        (DATA_API, "data_api", 200),
        (DATA_API_TRADES, "data_api_trades", 75),
        (DATA_API_POSITIONS, "data_api_positions", 50),
        (GAMMA_MARKETS, "gamma_markets", 75),
        (CLOB_BOOKS, "clob_books", 125),
    ] {
        assert_eq!(
            family,
            Family::new(name, Unit::Requests, amount, ten_seconds)
        );
    }
}

#[tokio::test]
async fn acquire_waits_until_the_family_refills() {
    let clock = manual_clock();
    let family = per_second("pages", Unit::Requests, 2);
    let budget = budget(&clock, [family]);
    budget.acquire(&family, 1).await.unwrap();
    budget.acquire(&family, 1).await.unwrap();

    let waiting = Arc::clone(&budget);
    let task = tokio::spawn(async move { waiting.acquire(&family, 1).await });
    clock.wait_for_sleepers(1).await;
    clock.advance(Duration::from_millis(499));
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished());
    clock.advance(Duration::from_millis(1));

    task.await.unwrap().unwrap();
    assert_eq!(budget.spent(&family), Ok(3));
}

#[tokio::test]
async fn a_zero_cost_never_waits() {
    let clock = manual_clock();
    let family = per_second("pages", Unit::Requests, 1);
    let budget = budget(&clock, [family]);
    budget.acquire(&family, 1).await.unwrap();
    budget.acquire(&family, 0).await.unwrap();
    assert_eq!(budget.spent(&family), Ok(1));
}

#[tokio::test]
async fn costs_a_family_can_never_hold_and_unknown_families_are_errors() {
    let clock = manual_clock();
    let family = per_second("pages", Unit::Requests, 2);
    let budget = budget(&clock, [family]);
    assert_eq!(
        budget.acquire(&family, 3).await,
        Err(BudgetError::OverCapacity {
            family: "pages",
            cost: 3
        })
    );
    let other = per_second("other", Unit::Requests, 2);
    assert_eq!(
        budget.acquire(&other, 1).await,
        Err(BudgetError::UnknownFamily("other"))
    );
    // Same name, other unit: not the family the budget holds.
    let renamed = per_second("pages", Unit::ComputeUnits, 2);
    assert_eq!(
        budget.charge(&renamed, 1),
        Err(BudgetError::UnknownFamily("pages"))
    );
    assert_eq!(budget.spent(&family), Ok(0));
}

#[test]
fn duplicate_and_empty_families_are_refused() {
    let clock: Arc<dyn Clock> = Arc::new(manual_clock());
    let family = per_second("pages", Unit::Requests, 2);
    assert_eq!(
        Budget::new(Arc::clone(&clock), [family, family]).unwrap_err(),
        BudgetError::DuplicateFamily("pages")
    );
    assert_eq!(
        Budget::new(Arc::clone(&clock), [per_second("none", Unit::Requests, 0)]).unwrap_err(),
        BudgetError::Empty("none")
    );
    let instant = Family::new("instant", Unit::Requests, 1, Duration::ZERO);
    assert_eq!(
        Budget::new(clock, [instant]).unwrap_err(),
        BudgetError::Empty("instant")
    );
}

#[tokio::test]
async fn notifications_charge_compute_units_and_later_requests_pay_the_debt() {
    let clock = manual_clock();
    // 100 CU per 10 s: 10 CU per second.
    let cu = Family::new("drpc_cu", Unit::ComputeUnits, 100, Duration::from_secs(10));
    let budget = budget(&clock, [cu]);

    // Five notifications at 20 CU each empty the bucket; charging never waits.
    for _ in 0..5 {
        budget.charge(&cu, 20).unwrap();
    }
    // Three more arrive with nothing left: they become a 60 CU debt.
    for _ in 0..3 {
        budget.charge(&cu, 20).unwrap();
    }
    assert_eq!(budget.spent(&cu), Ok(160));

    // A 20 CU call waits for the debt and itself: 80 CU at 10 CU/s.
    let waiting = Arc::clone(&budget);
    let mut task = tokio::spawn(async move { waiting.acquire(&cu, 20).await });
    loop {
        tokio::select! {
            done = &mut task => break done.unwrap().unwrap(),
            () = clock.wait_for_sleepers(1) => clock.advance(Duration::from_millis(500)),
        }
    }
    assert_eq!(
        clock.now().saturating_duration_since(START),
        Duration::from_secs(8)
    );
    assert_eq!(budget.spent(&cu), Ok(180));
}

#[tokio::test]
async fn concurrent_acquires_share_the_family_without_overspending() {
    let clock = manual_clock();
    let family = per_second("pages", Unit::Requests, 1);
    let budget = budget(&clock, [family]);
    let tasks: Vec<_> = (0..5)
        .map(|_| {
            let budget = Arc::clone(&budget);
            tokio::spawn(async move { budget.acquire(&family, 1).await })
        })
        .collect();
    let mut all = tokio::spawn(async move {
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    });
    loop {
        tokio::select! {
            done = &mut all => break done.unwrap(),
            () = clock.wait_for_sleepers(1) => clock.advance(Duration::from_secs(1)),
        }
    }
    assert_eq!(budget.spent(&family), Ok(5));
    // One token per second, the first one free: five acquires need at least four seconds.
    assert!(clock.now().saturating_duration_since(START) >= Duration::from_secs(4));
}

/// Virtual time that stands still until a task sleeps, then jumps to that deadline, so every
/// task can run at once on a multi-threaded runtime.
#[derive(Clone, Debug, Default)]
struct JumpClock(Arc<AtomicI64>);

impl Clock for JumpClock {
    fn now(&self) -> UtcMillis {
        UtcMillis::from_millis(self.0.load(Ordering::SeqCst))
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        self.0.fetch_max(deadline.as_millis(), Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(self.clone()), period)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_acquires_never_spend_a_refill_twice() {
    // 100 in the bucket, then one more every 10 ms.
    let family = Family::new("pages", Unit::Requests, 100, Duration::from_secs(1));
    let clock = JumpClock::default();
    let budget = Arc::new(Budget::new(Arc::new(clock.clone()), [family]).unwrap());
    let (tasks, each) = (16_u64, 400_u64);
    let handles: Vec<_> = (0..tasks)
        .map(|_| {
            let budget = Arc::clone(&budget);
            tokio::spawn(async move {
                for _ in 0..each {
                    budget.acquire(&family, 1).await.unwrap();
                }
            })
        })
        .collect();
    for handle in handles {
        handle.await.unwrap();
    }

    // A sample applied out of order would grant the same refill twice.
    let granted = tasks * each;
    let elapsed = u64::try_from(clock.now().as_millis()).unwrap();
    assert!(
        granted <= 100 + elapsed / 10,
        "{granted} granted in {elapsed} ms"
    );
    assert_eq!(budget.spent(&family), Ok(granted));
}

#[tokio::test]
async fn idle_time_pays_down_notification_debt_before_the_bucket_caps() {
    use futures_util::FutureExt as _;
    // 10 CU per second, at most 10 held.
    let cu = Family::new("cu", Unit::ComputeUnits, 10, Duration::from_secs(1));

    let clock = manual_clock();
    let rested = budget(&clock, [cu]);
    rested.charge(&cu, 30).unwrap();
    clock.advance(Duration::from_secs(3));
    // 30 CU of refill paid the 20 CU debt and filled the bucket again.
    assert_eq!(rested.acquire(&cu, 1).now_or_never(), Some(Ok(())));

    let clock = manual_clock();
    let owing = budget(&clock, [cu]);
    owing.charge(&cu, 30).unwrap();
    clock.advance(Duration::from_secs(2));
    // Only the debt is paid: the next CU is 100 ms away.
    assert_eq!(owing.acquire(&cu, 1).now_or_never(), None);
    clock.advance(Duration::from_millis(100));
    assert_eq!(owing.acquire(&cu, 1).now_or_never(), Some(Ok(())));
}

/// Collects every event logged while it is the default subscriber, one line per event:
/// `<target>: <field>=<value> ...`.
#[derive(Clone)]
pub(crate) struct Logged(Arc<Mutex<Vec<String>>>);

#[cfg(test)]
impl Default for Logged {
    fn default() -> Self {
        hear_every_callsite();
        Self(Arc::default())
    }
}

/// Makes every log line reach the logger of the thread that logs it, whichever thread reached
/// the line first.
///
/// While only one logger is live, tracing-core 0.1.36 decides a line's interest, when the line is
/// first reached, from that thread's logger alone. A test thread with no logger then caches
/// "never" for a line another test's thread-local logger is waiting on, and that logger never
/// hears it. A global logger that answers "sometimes" and records nothing keeps any line from
/// being cached "never", so each event is asked of its own thread's logger.
#[cfg(test)]
pub(crate) fn hear_every_callsite() {
    static GLOBAL: Once = Once::new();
    GLOBAL.call_once(|| tracing::subscriber::set_global_default(Sometimes).unwrap());
}

/// The global logger of [`hear_every_callsite`]: interested in every line, records none.
struct Sometimes;

#[cfg(test)]
impl Subscriber for Sometimes {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        false
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[cfg(test)]
impl Logged {
    /// The events PolyZing's own crates logged.
    pub(crate) fn ours(&self) -> Vec<String> {
        let lines = self.0.lock().unwrap();
        lines
            .iter()
            .filter(|line| line.starts_with("polyzing"))
            .cloned()
            .collect()
    }

    /// Waits, yielding to the runtime, until one of PolyZing's crates has logged.
    pub(crate) async fn until_ours(&self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.ours().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

struct Line(String);

#[cfg(test)]
impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

#[cfg(test)]
impl Subscriber for Logged {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut line = Line(format!("{}: ", event.metadata().target()));
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// A loopback address nothing listens on.
#[cfg(test)]
pub(crate) async fn closed_addr() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn an_rpc_client_never_names_its_host_in_errors_or_logs() {
    let addr = closed_addr().await;
    let clock = ManualClock::new(START);
    let client = HttpClient::new(ClientKind::Rpc, Arc::new(clock.clone())).unwrap();
    let logged = Logged::default();
    let _logging = tracing::subscriber::set_default(logged.clone());
    let url = Url::parse(&format!("http://{addr}/rpc")).unwrap();
    let send = tokio::spawn(async move { client.send(Request::get(url)).await });

    // The refused connect is retried, and the retry is logged.
    logged.until_ours().await;
    clock.advance(ClientKind::Rpc.timeouts().total);
    let err = send.await.unwrap().unwrap_err();
    let ours = logged.ours();
    let shown = ours
        .iter()
        .cloned()
        .chain([err.to_string(), format!("{err:?}")]);
    for shown in shown {
        assert!(!shown.contains(&addr.ip().to_string()), "{shown}");
        assert!(!shown.contains(&format!(":{}", addr.port())), "{shown}");
    }
}

/// Logs one line under PolyZing's target, from one place in the code.
fn probe() {
    tracing::info!(target: "polyzing_net::probe", "probe");
}

#[test]
fn a_threads_logger_hears_a_line_another_thread_reached_first() {
    let logged = Logged::default();
    let _logging = tracing::subscriber::set_default(logged.clone());
    // A thread with no logger of its own reaches the line first.
    std::thread::spawn(probe).join().unwrap();
    probe();
    assert_eq!(logged.ours().len(), 1, "{:?}", logged.ours());
}
