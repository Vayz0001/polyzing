//! U04: WebSocket connects and the frame reader with a stalled consumer.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::{Either, select};
use futures_util::{SinkExt, Stream, StreamExt};
use polyzing_net::backoff::{Backoff, BackoffPolicy, CONNECT, STAGGER};
use polyzing_net::ws::{
    CONNECT_TIMEOUT, DEFAULT_READER_BYTES, Frame, MAX_MESSAGE_BYTES, Reader, ReaderEvent,
    ReaderLimits, WsConnector, WsError, WsStream, connect_with_retry,
};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::loopback::{LoopbackServer, spawn_loopback_ws};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_websockets::{CloseCode, Message, ServerBuilder};
use url::Url;

use crate::u04_http::{Logged, RawServer, START, closed_addr, reset, until_closed};

#[cfg(test)]
fn ws_url(server: &LoopbackServer) -> Url {
    Url::parse(&format!("{}/socket", server.ws_url())).unwrap()
}

#[cfg(test)]
fn connector(clock: &ManualClock) -> WsConnector {
    WsConnector::new(Arc::new(clock.clone())).unwrap()
}

#[cfg(test)]
async fn connect(clock: &ManualClock, url: &Url) -> WsStream {
    let mut backoff = Backoff::full_jitter(CONNECT);
    connect_with_retry(&connector(clock), url, &mut backoff)
        .await
        .unwrap()
}

#[cfg(test)]
fn buffer(frames: usize) -> NonZeroUsize {
    NonZeroUsize::new(frames).unwrap()
}

/// The frame `event` carries; anything else fails the test with the event.
#[cfg(test)]
fn frame(event: Option<ReaderEvent>) -> Frame {
    match event {
        Some(ReaderEvent::Frame(frame)) => Ok(frame),
        other => Err(other),
    }
    .unwrap()
}

/// Takes a value out of a slot shared with a `Fn` handler, once.
#[cfg(test)]
fn take<T>(slot: &Mutex<Option<T>>) -> T {
    slot.lock().unwrap().take().unwrap()
}

#[tokio::test]
async fn a_stalled_consumer_never_stops_the_reader() {
    let (pong_tx, pong_seen) = oneshot::channel::<()>();
    let (late_tx, late_rx) = oneshot::channel::<()>();
    let slots = Arc::new(Mutex::new(Some((pong_tx, late_rx))));
    let server = spawn_loopback_ws(move |_, mut ws| {
        let slots = Arc::clone(&slots);
        async move {
            let (pong_tx, late_rx) = take(&slots);
            for n in 0..10 {
                ws.send(Message::text(n.to_string())).await.unwrap();
            }
            // The client answers a ping only while something reads its socket.
            ws.send(Message::ping("alive?")).await.unwrap();
            while let Some(Ok(message)) = ws.next().await {
                if message.is_pong() {
                    break;
                }
            }
            pong_tx.send(()).unwrap();
            late_rx.await.unwrap();
            ws.send(Message::text("late")).await.unwrap();
            while ws.next().await.is_some() {}
        }
    })
    .await
    .unwrap();
    let clock = ManualClock::new(START);
    let ws = connect(&clock, &ws_url(&server)).await;
    let (_sink, stream) = ws.split();
    let mut reader = Reader::spawn(
        stream,
        Arc::new(clock.clone()),
        ReaderLimits::new(buffer(4)),
    );

    // Nothing consumes; the server still gets its pong, so the reader read all 11 frames.
    pong_seen.await.unwrap();
    let stats = reader.stats();
    assert_eq!((stats.received, stats.dropped), (11, 7));
    clock.advance(Duration::from_secs(1));

    for n in 0..4 {
        let frame = frame(reader.recv().await);
        assert_eq!(frame.message.as_text(), Some(n.to_string().as_str()));
        assert_eq!(
            frame.received_at, START,
            "stamped on receipt, not on consumption"
        );
    }
    let event = reader.recv().await;
    assert!(
        matches!(event, Some(ReaderEvent::Overflow { dropped: 7 })),
        "{event:?}"
    );

    late_tx.send(()).unwrap();
    let late = frame(reader.recv().await);
    assert_eq!(late.message.as_text(), Some("late"));
    assert_eq!(
        late.received_at,
        START.saturating_add(Duration::from_secs(1))
    );
    assert_eq!(reader.stats().received, 12);
}

#[tokio::test]
async fn a_close_frame_comes_through_before_the_end() {
    let server = spawn_loopback_ws(|_, mut ws| async move {
        ws.send(Message::text("bye")).await.unwrap();
        ws.send(Message::close(Some(CloseCode::SERVICE_OVERLOAD), "busy"))
            .await
            .unwrap();
        while ws.next().await.is_some() {}
    })
    .await
    .unwrap();
    let clock = ManualClock::new(START);
    let ws = connect(&clock, &ws_url(&server)).await;
    let (_sink, stream) = ws.split();
    let mut reader = Reader::spawn(
        stream,
        Arc::new(clock.clone()),
        ReaderLimits::new(buffer(8)),
    );

    assert_eq!(frame(reader.recv().await).message.as_text(), Some("bye"));
    let close = frame(reader.recv().await);
    assert_eq!(
        close.message.as_close().map(|(code, _)| code),
        Some(CloseCode::SERVICE_OVERLOAD)
    );
    let event = reader.recv().await;
    assert!(matches!(event, Some(ReaderEvent::Closed)), "{event:?}");
    assert!(reader.recv().await.is_none());
}

#[tokio::test]
async fn messages_up_to_16_mib_are_read_and_larger_ones_fail() {
    let server = spawn_loopback_ws(|_, mut ws| async move {
        ws.send(Message::binary(vec![7_u8; MAX_MESSAGE_BYTES]))
            .await
            .unwrap();
        let _ = ws
            .send(Message::binary(vec![7_u8; MAX_MESSAGE_BYTES + 1]))
            .await;
        while ws.next().await.is_some() {}
    })
    .await
    .unwrap();
    assert_eq!(MAX_MESSAGE_BYTES, 16 * 1024 * 1024);
    let clock = ManualClock::new(START);
    let ws = connect(&clock, &ws_url(&server)).await;
    let (_sink, stream) = ws.split();
    let mut reader = Reader::spawn(
        stream,
        Arc::new(clock.clone()),
        ReaderLimits::new(buffer(4)),
    );

    let largest = frame(reader.recv().await);
    assert_eq!(largest.message.as_payload().len(), MAX_MESSAGE_BYTES);
    let event = reader.recv().await;
    assert!(
        matches!(
            event,
            Some(ReaderEvent::Failed(
                tokio_websockets::Error::PayloadTooLong {
                    max_len: MAX_MESSAGE_BYTES,
                    ..
                }
            ))
        ),
        "{event:?}"
    );
}

/// Never sleeps between attempts, so a test controls time through the stagger alone.
const NO_WAIT: BackoffPolicy = BackoffPolicy {
    base: Duration::ZERO,
    cap: Duration::ZERO,
    down_after: 20,
    down_every: Duration::from_secs(30),
};

#[tokio::test]
async fn a_reset_connect_is_retried_after_the_stagger() {
    // The first connection is reset once the test has moved time past the stagger; the
    // second completes the upgrade.
    let (accepted_tx, mut accepted) = mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let server = {
        let release = Arc::clone(&release);
        RawServer::spawn(move |index, stream| {
            let accepted_tx = accepted_tx.clone();
            let release = Arc::clone(&release);
            async move {
                accepted_tx.send(index).unwrap();
                if index == 0 {
                    release.notified().await;
                    reset(stream).await;
                } else if let Ok((_, mut ws)) = ServerBuilder::new().accept(stream).await {
                    ws.send(Message::text("hello")).await.unwrap();
                    while ws.next().await.is_some() {}
                }
            }
        })
        .await
    };
    let clock = ManualClock::new(START);
    let connector = Arc::new(connector(&clock));
    let url = server.url("ws", "/socket");
    let task = {
        let connector = Arc::clone(&connector);
        tokio::spawn(async move {
            let mut backoff = Backoff::full_jitter(NO_WAIT);
            let ws = connect_with_retry(&connector, &url, &mut backoff).await;
            (ws, backoff.failures())
        })
    };

    assert_eq!(accepted.recv().await, Some(0));
    clock.advance(STAGGER);
    release.notify_one();
    assert_eq!(accepted.recv().await, Some(1));

    let (ws, failures) = task.await.unwrap();
    let mut ws = ws.unwrap();
    assert_eq!(failures, 0, "a success forgets the failures");
    let hello = ws.next().await.unwrap().unwrap();
    assert_eq!(hello.as_text(), Some("hello"));
}

#[tokio::test]
async fn connects_to_one_host_start_a_stagger_apart() {
    let server = spawn_loopback_ws(|_, mut ws| async move { while ws.next().await.is_some() {} })
        .await
        .unwrap();
    let clock = ManualClock::new(START);
    let connector = Arc::new(connector(&clock));
    let url = ws_url(&server);
    let mut backoff = Backoff::full_jitter(CONNECT);
    let _first = connect_with_retry(&connector, &url, &mut backoff)
        .await
        .unwrap();

    let second = {
        let connector = Arc::clone(&connector);
        let url = url.clone();
        tokio::spawn(async move {
            let mut backoff = Backoff::full_jitter(CONNECT);
            connect_with_retry(&connector, &url, &mut backoff).await
        })
    };
    clock.wait_for_sleepers(1).await;
    clock.advance(STAGGER - Duration::from_millis(1));
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!second.is_finished());
    clock.advance(Duration::from_millis(1));
    assert!(second.await.unwrap().is_ok());
}

#[tokio::test]
async fn a_target_is_down_after_its_attempts_and_then_retried_every_period() {
    // Every connection is dropped before the upgrade answer.
    let server = RawServer::spawn(|_, stream| reset(stream)).await;
    let clock = ManualClock::new(START);
    let connector = Arc::new(connector(&clock));
    let url = server.url("ws", "/socket");
    let policy = BackoffPolicy {
        down_after: 1,
        ..NO_WAIT
    };
    let mut backoff = Backoff::full_jitter(policy);

    let err = connect_with_retry(&connector, &url, &mut backoff)
        .await
        .unwrap_err();
    assert!(matches!(err, WsError::Down { failures: 1, .. }), "{err:?}");
    assert!(backoff.is_down());
    assert_eq!(server.accepted(), 1);

    let task = tokio::spawn(async move {
        let result = connect_with_retry(&connector, &url, &mut backoff).await;
        (result, backoff.failures())
    });
    clock.wait_for_sleepers(1).await;
    assert_eq!(
        server.accepted(),
        1,
        "a down target waits before its next attempt"
    );
    clock.advance(policy.down_every);
    let (result, failures) = task.await.unwrap();
    assert!(
        matches!(result, Err(WsError::Down { failures: 2, .. })),
        "{result:?}"
    );
    assert_eq!(failures, 2);
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn a_connect_that_never_upgrades_times_out() {
    let server = RawServer::spawn(|_, stream| until_closed(stream)).await;
    let clock = ManualClock::new(START);
    let connector = connector(&clock);
    let url = server.url("ws", "/socket");
    let mut backoff = Backoff::full_jitter(BackoffPolicy {
        down_after: 1,
        ..NO_WAIT
    });
    let task =
        tokio::spawn(async move { connect_with_retry(&connector, &url, &mut backoff).await });

    clock.wait_for_sleepers(1).await;
    clock.advance(CONNECT_TIMEOUT);

    let err = task.await.unwrap().unwrap_err();
    let WsError::Down { failures: 1, last } = err else {
        unreachable!("{err:?}")
    };
    assert!(
        matches!(*last, WsError::Timeout(CONNECT_TIMEOUT)),
        "{last:?}"
    );
    assert_eq!(server.accepted(), 1);
}

/// A WebSocket server that counts its connections and reads until each closes.
#[cfg(test)]
async fn counting_ws_server() -> RawServer {
    RawServer::spawn(|_, stream| async move {
        if let Ok((_, mut ws)) = ServerBuilder::new().accept(stream).await {
            while ws.next().await.is_some() {}
        }
    })
    .await
}

/// A connect to `url` through `connector` on its own task.
#[cfg(test)]
fn spawn_connect(connector: &Arc<WsConnector>, url: &Url) -> JoinHandle<Result<WsStream, WsError>> {
    let connector = Arc::clone(connector);
    let url = url.clone();
    tokio::spawn(async move {
        let mut backoff = Backoff::full_jitter(CONNECT);
        connect_with_retry(&connector, &url, &mut backoff).await
    })
}

#[tokio::test]
async fn waiters_woken_late_still_start_a_stagger_apart() {
    let server = counting_ws_server().await;
    let clock = ManualClock::new(START);
    let connector = Arc::new(connector(&clock));
    let url = server.url("ws", "/socket");
    let _first = spawn_connect(&connector, &url).await.unwrap().unwrap();

    let waiters = (
        spawn_connect(&connector, &url),
        spawn_connect(&connector, &url),
    );
    clock.wait_for_sleepers(2).await;
    // Both turns are long past when the waiters wake.
    clock.advance(STAGGER * 4);
    assert_eq!(clock.pending_sleepers(), 0);

    // One starts now; the other waits a stagger after it.
    let other = match select(waiters.0, waiters.1).await {
        Either::Left((done, other)) | Either::Right((done, other)) => {
            assert!(done.unwrap().is_ok());
            other
        }
    };
    clock.wait_for_sleepers(1).await;
    assert_eq!(server.accepted(), 2);
    assert!(!other.is_finished());
    clock.advance(STAGGER);
    assert!(other.await.unwrap().is_ok());
    assert_eq!(server.accepted(), 3);
}

#[tokio::test]
async fn a_cancelled_waiter_leaves_no_turn_behind() {
    let server = counting_ws_server().await;
    let clock = ManualClock::new(START);
    let connector = Arc::new(connector(&clock));
    let url = server.url("ws", "/socket");
    let _first = spawn_connect(&connector, &url).await.unwrap().unwrap();

    let cancelled = spawn_connect(&connector, &url);
    clock.wait_for_sleepers(1).await;
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    assert_eq!(clock.pending_sleepers(), 0);

    let waiter = spawn_connect(&connector, &url);
    clock.wait_for_sleepers(1).await;
    clock.advance(STAGGER);
    // The waiter's turn is the first free one, not one after the cancelled waiter's.
    assert_eq!(clock.pending_sleepers(), 0);
    assert!(waiter.await.unwrap().is_ok());
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn the_byte_budget_drops_frames_and_reports_them() {
    let (pong_tx, pong_seen) = oneshot::channel::<()>();
    let (more_tx, more_rx) = oneshot::channel::<()>();
    let slots = Arc::new(Mutex::new(Some((pong_tx, more_rx))));
    let server = spawn_loopback_ws(move |_, mut ws| {
        let slots = Arc::clone(&slots);
        async move {
            let (pong_tx, more_rx) = take(&slots);
            for n in 0..5 {
                ws.send(Message::text(n.to_string().repeat(4)))
                    .await
                    .unwrap();
            }
            ws.send(Message::ping("p")).await.unwrap();
            while let Some(Ok(message)) = ws.next().await {
                if message.is_pong() {
                    break;
                }
            }
            pong_tx.send(()).unwrap();
            more_rx.await.unwrap();
            ws.send(Message::text("x".repeat(20))).await.unwrap();
            while ws.next().await.is_some() {}
        }
    })
    .await
    .unwrap();
    let clock = ManualClock::new(START);
    let ws = connect(&clock, &ws_url(&server)).await;
    let (_sink, stream) = ws.split();
    let limits = ReaderLimits::new(buffer(8)).with_bytes(10);
    let mut reader = Reader::spawn(stream, Arc::new(clock.clone()), limits);

    // Room for 10 bytes: two 4-byte frames fit, the next three do not, the 1-byte ping does.
    pong_seen.await.unwrap();
    let stats = reader.stats();
    assert_eq!((stats.received, stats.dropped), (6, 3));
    assert_eq!(frame(reader.recv().await).message.as_text(), Some("0000"));
    assert_eq!(frame(reader.recv().await).message.as_text(), Some("1111"));
    for _ in 0..3 {
        let event = reader.recv().await;
        assert!(
            matches!(event, Some(ReaderEvent::Overflow { dropped: 1 })),
            "{event:?}"
        );
    }
    assert!(frame(reader.recv().await).message.is_ping());

    // With nothing buffered, a frame over the budget still gets through.
    more_tx.send(()).unwrap();
    assert_eq!(frame(reader.recv().await).message.as_payload().len(), 20);
}

#[test]
fn the_default_byte_budget_holds_two_of_the_largest_messages() {
    assert_eq!(DEFAULT_READER_BYTES, 2 * MAX_MESSAGE_BYTES);
    assert_eq!(ReaderLimits::new(buffer(4)).bytes(), DEFAULT_READER_BYTES);
}

/// A finished stream of canned items that reports when it is dropped.
struct Tracked {
    items: VecDeque<Result<Message, tokio_websockets::Error>>,
    dropped: Option<oneshot::Sender<()>>,
}

impl Stream for Tracked {
    type Item = Result<Message, tokio_websockets::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.items.pop_front())
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(());
        }
    }
}

#[tokio::test]
async fn the_stream_is_released_before_the_end_is_delivered() {
    let ends = [None, Some(tokio_websockets::Error::AlreadyClosed)];
    for end in ends {
        let failed = end.is_some();
        let (dropped_tx, dropped) = oneshot::channel();
        let mut items: VecDeque<_> = (0..3).map(|n| Ok(Message::text(n.to_string()))).collect();
        items.extend(end.map(Err));
        let stream = Tracked {
            items,
            dropped: Some(dropped_tx),
        };
        let clock = ManualClock::new(START);
        let mut reader = Reader::spawn(stream, Arc::new(clock), ReaderLimits::new(buffer(1)));

        // Nothing has been consumed, and the reader has already let go of the stream.
        dropped.await.unwrap();
        assert_eq!(frame(reader.recv().await).message.as_text(), Some("0"));
        let event = reader.recv().await;
        assert!(
            matches!(event, Some(ReaderEvent::Overflow { dropped: 2 })),
            "{event:?}"
        );
        let event = reader.recv().await;
        if failed {
            assert!(matches!(event, Some(ReaderEvent::Failed(_))), "{event:?}");
        } else {
            assert!(matches!(event, Some(ReaderEvent::Closed)), "{event:?}");
        }
        assert!(reader.recv().await.is_none());
    }
}

#[tokio::test]
async fn only_websocket_urls_are_connected() {
    let clock = ManualClock::new(START);
    let connector = connector(&clock);
    let mut backoff = Backoff::full_jitter(CONNECT);
    for target in [
        "https://127.0.0.1/",
        "http://127.0.0.1/",
        "file:///tmp/socket",
    ] {
        let err = connect_with_retry(&connector, &Url::parse(target).unwrap(), &mut backoff)
            .await
            .unwrap_err();
        assert!(matches!(err, WsError::Scheme), "{target}: {err:?}");
    }
    assert_eq!(backoff.failures(), 0);
}

#[tokio::test]
async fn a_retried_connect_logs_no_host() {
    let addr = closed_addr().await;
    let clock = ManualClock::new(START);
    let connector = connector(&clock);
    let url = Url::parse(&format!("ws://{addr}/socket")).unwrap();
    let logged = Logged::default();
    let _logging = tracing::subscriber::set_default(logged.clone());
    let task = tokio::spawn(async move {
        let mut backoff = Backoff::full_jitter(BackoffPolicy {
            down_after: 2,
            ..NO_WAIT
        });
        connect_with_retry(&connector, &url, &mut backoff).await
    });

    // The first refusal is logged as a retry; the second waits for the host's next turn.
    logged.until_ours().await;
    clock.advance(STAGGER);
    let err = task.await.unwrap().unwrap_err();
    assert!(matches!(err, WsError::Down { failures: 2, .. }), "{err:?}");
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

#[tokio::test]
async fn a_url_that_cannot_be_a_request_target_is_refused_without_its_host() {
    let clock = ManualClock::new(START);
    let connector = connector(&clock);
    let mut backoff = Backoff::full_jitter(CONNECT);
    // Longer than any request target the upgrade request can carry.
    let path = "a".repeat(70_000);
    let url = Url::parse(&format!("wss://hostcred0451.rpc.example/{path}")).unwrap();
    let err = connect_with_retry(&connector, &url, &mut backoff)
        .await
        .unwrap_err();
    assert!(matches!(err, WsError::InvalidUrl(_)), "{err:?}");
    for shown in [err.to_string(), format!("{err:?}")] {
        assert!(!shown.contains("hostcred0451"), "{shown}");
    }
    assert_eq!(backoff.failures(), 0);
}

#[tokio::test]
async fn a_malformed_url_with_a_keyed_host_is_refused_without_the_host() {
    let clock = ManualClock::new(START);
    let connector = connector(&clock);
    let long = "a".repeat(70_000);
    // Every one fails before any attempt: a refusal by the scheme check, or by the request
    // target parser, whose reason is fixed text. Inputs the parser takes (user info, a fragment,
    // an odd character) would connect, so they are not here.
    let refused = [
        // No scheme: the host is read as the scheme.
        "hostcred0451.rpc.example:443".to_owned(),
        "hostcred0451.rpc.example:443/ws?key=s3cr3t".to_owned(),
        // An over-long authority, path and query.
        format!("wss://hostcred0451.{long}.example/"),
        format!("wss://hostcred0451.rpc.example/{long}"),
        format!("wss://hostcred0451.rpc.example/?key={long}"),
        // User info and a port, with an over-long path.
        format!("wss://key:s3cr3t@hostcred0451.rpc.example:8443/{long}"),
    ];
    for text in refused {
        let mut backoff = Backoff::full_jitter(CONNECT);
        let url = Url::parse(&text).unwrap();
        let err = connect_with_retry(&connector, &url, &mut backoff)
            .await
            .unwrap_err();
        assert!(
            matches!(err, WsError::InvalidUrl(_) | WsError::Scheme),
            "{err:?}"
        );
        assert_eq!(backoff.failures(), 0, "{err:?}");
        for shown in [err.to_string(), format!("{err:?}"), format!("{err:#?}")] {
            for secret in ["hostcred0451", "s3cr3t"] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
    }
}
