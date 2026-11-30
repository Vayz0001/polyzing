//! U04: HTTP clients: body caps, hung-server timeouts, connect-reset retries and budgets.
//!
//! The fakes here are raw TCP: they reset, hang and answer malformed HTTP, which the testkit's
//! well-behaved loopback servers never do (and its HTTP server takes an axum `Router`, which this
//! crate does not depend on).

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_net::budget::{
    Budget, BudgetError, CLOB_BOOKS, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, Family,
    GAMMA_MARKETS, Unit,
};
use polyzing_net::egress::EgressPolicy;
use polyzing_net::http::{
    API_BODY_LIMIT, ClientKind, EGRESS_BODY_LIMIT, HttpClient, HttpError, Request, Timeouts,
};
use polyzing_testkit::clock::ManualClock;
use reqwest::StatusCode;
use reqwest::header::{HeaderName, HeaderValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use url::Url;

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
async fn tls_handshake_resets_are_retried_until_the_deadline() {
    let server = RawServer::spawn(|_, stream| reset(stream)).await;
    let clock = manual_clock();
    let client = client(ClientKind::Rpc, &clock);
    let url = server.url("https", "/");
    let mut task = tokio::spawn(async move { client.send(Request::get(url)).await });

    // Time moves only while the client waits between attempts, one millisecond at a time, so
    // the deadline can only pass where the client checks it.
    let err = loop {
        tokio::select! {
            done = &mut task => break done.unwrap().unwrap_err(),
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(1)),
        }
    };

    assert!(matches!(err, HttpError::Connect(_)), "{err:?}");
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

    assert!(matches!(err, HttpError::Request(_)), "{err:?}");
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
