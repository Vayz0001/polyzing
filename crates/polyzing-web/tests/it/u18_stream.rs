//! U18: `GET /v1/stream`: resume, gaps, coalesced wakes, keepalives and slow clients, and the
//! reader's mixed-topic paging rule.

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, BodyDataStream};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use futures_util::future::{BoxFuture, try_join, try_join_all};
use polyzing_core::clock::{Clock as _, UtcMillis};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{AlertId, EventId, RuleId, Seq, TenantId};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{
    AlertDetail, AlertFilter, AlertMatch, AlertOrigin, AlertStore, AlertSummary, FloodTrip,
    TransitionRow,
};
use polyzing_store::auth::ApiScope;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventStore, KindPattern, StoredEvent, StreamTopic,
};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::loopback::spawn_loopback_http;
use polyzing_testkit::sse_client::{SseClient, SseFrame};
use polyzing_web::api::reader::{
    CommittedReader, CommittedRow, PageContent, StreamCursor, StreamPage, StreamQuery, Topics,
};
use polyzing_web::ctx::CommittedRead;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::timeout;
use tower::ServiceExt as _;

use crate::u18_pull::{Harness, NOW, TestResult, cursor, cursor_seq};

/// How long a test waits for something that should happen, in real time.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a test waits for something that should not happen, in real time.
const QUIET: Duration = Duration::from_millis(100);

const MILLI: Duration = Duration::from_millis(1);

fn limit(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
}

fn query(topics: Topics) -> StreamQuery {
    StreamQuery {
        topics,
        events: EventFilter::default(),
        rules: Vec::new(),
        min_severity: None,
    }
}

// --- In-process streams -------------------------------------------------------------------------

/// A stream's response body, read frame by frame only when the test asks, so an unread body is a
/// client that does not drain.
struct Frames {
    body: BodyDataStream,
    buffer: Vec<u8>,
}

impl Frames {
    /// The next frame's text without its blank line, or `None` once the body ended. Cancel-safe.
    async fn next(&mut self) -> TestResult<Option<String>> {
        loop {
            if let Some(at) = self.buffer.windows(2).position(|pair| pair == b"\n\n") {
                let frame: Vec<u8> = self.buffer.drain(..at + 2).take(at).collect();
                return Ok(Some(String::from_utf8(frame)?));
            }
            match timeout(PATIENCE, self.body.next()).await? {
                Some(chunk) => self.buffer.extend_from_slice(&chunk?),
                None => return Ok(None),
            }
        }
    }

    /// Whether no frame arrives within [`QUIET`].
    async fn is_quiet(&mut self) -> bool {
        timeout(QUIET, self.next()).await.is_err()
    }
}

/// The value of the field `name` in a frame's text.
fn field<'a>(frame: &'a str, name: &str) -> Option<&'a str> {
    frame
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
}

/// Opens `path` in process with `key` and, when given, `Last-Event-ID`.
async fn open(
    h: &Harness,
    path: &str,
    key: &str,
    last_event_id: Option<&str>,
) -> TestResult<(StatusCode, Frames)> {
    let mut request = Request::builder()
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {key}"));
    if let Some(id) = last_event_id {
        request = request.header("last-event-id", id);
    }
    let response = h.app.clone().oneshot(request.body(Body::empty())?).await?;
    let status = response.status();
    if status == StatusCode::OK {
        assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    Ok((
        status,
        Frames {
            body: response.into_body().into_data_stream(),
            buffer: Vec::new(),
        },
    ))
}

/// A [`CommittedRead`] that records the clock time of every read.
#[derive(Debug)]
struct Counting {
    inner: CommittedReader<SqliteStore>,
    clock: ManualClock,
    reads: Mutex<Vec<UtcMillis>>,
}

impl Counting {
    fn reads(&self) -> Vec<UtcMillis> {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl CommittedRead for Counting {
    fn commits(&self) -> watch::Receiver<Seq> {
        self.inner.commits()
    }

    fn read<'a>(
        &'a self,
        tenant: TenantId,
        query: &'a StreamQuery,
        after: &'a StreamCursor,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<StreamPage>> {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.clock.now());
        self.inner.read(tenant, query, after, limit)
    }
}

const fn at_ms(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(NOW.as_millis() + millis)
}

#[tokio::test]
async fn a_burst_of_commits_wakes_a_stream_at_most_once_per_100ms() {
    let mut counting = None;
    let h = Harness::with_reader(|store, clock| {
        let commits = store.writer().high_water();
        let reader = Arc::new(Counting {
            inner: CommittedReader::new(store, commits),
            clock: clock.clone(),
            reads: Mutex::new(Vec::new()),
        });
        counting = Some(Arc::clone(&reader));
        reader
    })
    .await
    .unwrap();
    let counting = counting.unwrap();
    let key = h.reader_key().await.unwrap();
    let (status, mut frames) = open(&h, "/v1/stream", &key, None).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    // Idle: the keepalive wait is the stream's only sleeper once its first read is done.
    h.clock.wait_for_sleepers(1).await;
    assert_eq!(counting.reads(), [NOW]);

    let mut seqs = Vec::new();
    for index in 0..100 {
        let lane = if index % 2 == 0 {
            BatchLane::Control
        } else {
            BatchLane::Facts
        };
        seqs.push(h.event("app.deploy", lane).await.unwrap());
        if index % 10 == 9 {
            h.clock.advance(MILLI);
        }
    }
    assert_eq!(h.clock.now(), at_ms(10));
    h.clock.advance(Duration::from_millis(90));
    for seq in &seqs {
        let frame = frames.next().await.unwrap().unwrap();
        assert_eq!(field(&frame, "id"), Some(cursor(*seq).as_str()), "{frame}");
        assert_eq!(field(&frame, "event"), Some("event"));
    }
    h.clock.wait_for_sleepers(1).await;
    assert_eq!(
        counting.reads(),
        [NOW, at_ms(100)],
        "one read for the burst"
    );

    // The interval counts from the last read: a commit 50 ms after it is read 100 ms after it.
    h.clock.advance(Duration::from_millis(50));
    let late = h.event("app.deploy", BatchLane::Control).await.unwrap();
    h.clock.advance(Duration::from_millis(49));
    assert!(frames.is_quiet().await);
    h.clock.advance(MILLI);
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "id"), Some(cursor(late).as_str()));
    h.clock.wait_for_sleepers(1).await;
    assert_eq!(counting.reads(), [NOW, at_ms(100), at_ms(200)]);
}

#[tokio::test]
async fn keepalives_come_after_15_quiet_seconds_and_carry_the_cursor() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let before = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream", &key, None).await.unwrap();
    h.clock.wait_for_sleepers(1).await;
    h.clock.advance(Duration::from_millis(14_999));
    assert!(
        frames.is_quiet().await,
        "the live tail starts after the rows before it"
    );
    h.clock.advance(MILLI);
    let keepalive = frames.next().await.unwrap().unwrap();
    assert_eq!(keepalive, format!(": keepalive\nid: {}", cursor(before)));
    h.clock.wait_for_sleepers(1).await;
    h.clock.advance(Duration::from_secs(15));
    assert_eq!(frames.next().await.unwrap().unwrap(), keepalive);

    // A row resets the quiet time, and later keepalives carry its cursor. The last read was
    // long ago, so the commit is read at once.
    h.clock.wait_for_sleepers(1).await;
    h.clock.advance(Duration::from_secs(5));
    let row = h.event("app.deploy", BatchLane::Control).await.unwrap();
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "id"), Some(cursor(row).as_str()));
    h.clock.wait_for_sleepers(1).await;
    h.clock.advance(Duration::from_millis(14_999));
    assert!(frames.is_quiet().await);
    h.clock.advance(MILLI);
    assert_eq!(
        frames.next().await.unwrap().unwrap(),
        format!(": keepalive\nid: {}", cursor(row))
    );
}

#[tokio::test]
async fn a_client_that_leaves_its_buffer_full_for_30_seconds_is_disconnected() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let items = (0..300)
        .map(|_| BatchItem::Event(h.new_event(h.tenant, "app.deploy", Severity::Info, None)))
        .collect();
    let last = h.commit(items, BatchLane::Facts).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    // The stream buffered 256 frames and waits for room: its only sleeper is the 30 s deadline.
    h.clock.wait_for_sleepers(1).await;
    h.clock.advance(Duration::from_millis(29_999));
    assert_eq!(h.clock.pending_sleepers(), 1, "still waiting for room");
    h.clock.advance(MILLI);
    let mut ids = Vec::new();
    while let Some(frame) = frames.next().await.unwrap() {
        ids.push(field(&frame, "id").unwrap().to_owned());
    }
    assert_eq!(ids.len(), 256, "what was buffered, then the end");
    // The client resumes from the last frame it got.
    let resume = ids.last().unwrap();
    let (_, mut frames) = open(&h, "/v1/stream", &key, Some(resume)).await.unwrap();
    let mut rest = Vec::new();
    while rest.len() < 44 {
        let frame = frames.next().await.unwrap().unwrap();
        rest.push(cursor_seq(field(&frame, "id").unwrap()).unwrap());
    }
    assert_eq!(*rest.last().unwrap(), last.get());
    assert_eq!(rest[0], cursor_seq(resume).unwrap() + 1);
}

#[tokio::test]
async fn stream_topics_need_their_scopes_and_parameters_are_validated() {
    let h = Harness::new().await.unwrap();
    let event = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let alert = h.fire(RuleId::new(NOW), BatchLane::Facts).await.unwrap();
    let alerts_only = h.key(&[ApiScope::AlertsRead]).await.unwrap();
    let events_only = h.key(&[ApiScope::EventsRead]).await.unwrap();
    let neither = h.key(&[ApiScope::RulesRead, ApiScope::EventsWrite]).await;
    // events:write needs a source, so a key without one is refused; use rules:read alone.
    assert!(neither.is_err());
    let neither = h.key(&[ApiScope::RulesRead]).await.unwrap();
    let start = "after=c1_0000000000000000";
    for (key, path, status) in [
        (
            &alerts_only,
            "/v1/stream?topics=events",
            StatusCode::FORBIDDEN,
        ),
        (
            &alerts_only,
            "/v1/stream?topics=alerts,events",
            StatusCode::FORBIDDEN,
        ),
        (
            &events_only,
            "/v1/stream?topics=alerts",
            StatusCode::FORBIDDEN,
        ),
        (&neither, "/v1/stream", StatusCode::FORBIDDEN),
        (
            &alerts_only,
            "/v1/stream?topics=nope",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &alerts_only,
            "/v1/stream?min_severity=loud",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &alerts_only,
            "/v1/stream?rules=rul_1",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &alerts_only,
            "/v1/stream?after=c2_0000000000000000",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &alerts_only,
            "/v1/stream?limit=1",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &alerts_only,
            "/v1/stream?topics=alerts&topics=events",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (answer, _) = open(&h, path, key, None).await.unwrap();
        assert_eq!(answer, status, "{path}");
    }
    let (answer, _) = open(&h, "/v1/stream", &alerts_only, Some("garbage"))
        .await
        .unwrap();
    assert_eq!(answer, StatusCode::UNPROCESSABLE_ENTITY);
    let anonymous = h
        .request(axum::http::Method::GET, "/v1/stream", None)
        .await
        .unwrap();
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // Without topics, a stream reads what its key may: here the alert, never the event.
    let (status, mut frames) = open(&h, &format!("/v1/stream?{start}"), &alerts_only, None)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "event"), Some("alert"));
    assert_eq!(field(&frame, "id"), Some(cursor(alert.seq).as_str()));
    let (_, mut frames) = open(&h, &format!("/v1/stream?{start}"), &events_only, None)
        .await
        .unwrap();
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "event"), Some("event"));
    assert_eq!(field(&frame, "id"), Some(cursor(event).as_str()));
    // Empty values select everything, as in ?kinds=&sources=.
    let path = format!("/v1/stream?topics=&kinds=&sources=&rules=&min_severity=&{start}");
    let (status, _) = open(&h, &path, &events_only, None).await.unwrap();
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn filters_select_rows_of_each_topic() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let source = h.source("deploys").await.unwrap();
    let rule = RuleId::new(NOW);
    let wanted_event = h
        .event_of(
            h.tenant,
            "deploy.failed",
            Severity::Error,
            Some(source),
            BatchLane::Facts,
        )
        .await
        .unwrap();
    h.event_of(
        h.tenant,
        "deploy.started",
        Severity::Info,
        Some(source),
        BatchLane::Facts,
    )
    .await
    .unwrap();
    h.event_of(
        h.tenant,
        "ci.failed",
        Severity::Critical,
        None,
        BatchLane::Facts,
    )
    .await
    .unwrap();
    let wanted_alert = h.fire(rule, BatchLane::Facts).await.unwrap();
    h.fire(RuleId::new(NOW), BatchLane::Facts).await.unwrap();
    h.fire_of(
        h.tenant,
        rule,
        Severity::Info,
        AlertOrigin::Rule,
        BatchLane::Facts,
    )
    .await
    .unwrap();
    let path = format!(
        "/v1/stream?topics=alerts,events&kinds=deploy.*&sources={source}&rules={rule}\
         &min_severity=error&after=c1_0000000000000000"
    );
    let (status, mut frames) = open(&h, &path, &key, None).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let frame = frames.next().await.unwrap().unwrap();
        ids.push(field(&frame, "id").unwrap().to_owned());
    }
    assert_eq!(ids, [cursor(wanted_event), cursor(wanted_alert.seq)]);
    assert!(frames.is_quiet().await);
    // The quiet stream's keepalive moves its cursor past the rows it filtered out.
    h.clock.wait_for_sleepers(1).await;
    h.clock.advance(Duration::from_secs(15));
    let keepalive = frames.next().await.unwrap().unwrap();
    let high = *h.reader.commits().borrow();
    assert_eq!(field(&keepalive, "id"), Some(cursor(high).as_str()));

    let mut kinds = query(Topics::Events);
    kinds.events.kinds = vec![KindPattern::Exact("ci.failed".to_owned())];
    let page = h
        .reader
        .read(h.tenant, &kinds, &StreamCursor::START, limit(10))
        .await
        .unwrap();
    let PageContent::Rows { rows, more } = page.content else {
        unreachable!("a gap without a retention mark")
    };
    assert!(!more);
    assert_eq!(rows.len(), 1);
    assert!(matches!(&rows[0], CommittedRow::Event(event) if event.kind == "ci.failed"));
}

#[tokio::test]
async fn a_gap_names_the_restart_cursor_for_the_pruned_topic_only() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let rule = RuleId::new(NOW);
    let e1 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let a1 = h.fire(rule, BatchLane::Facts).await.unwrap().seq;
    let e2 = h.event("app.deploy", BatchLane::Control).await.unwrap();
    let a2 = h.fire(rule, BatchLane::Control).await.unwrap().seq;
    let e3 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    h.prune(h.tenant, StreamTopic::Events, e2).await.unwrap();
    let read = |topics, after: Seq| {
        let reader = Arc::clone(&h.reader);
        let tenant = h.tenant;
        async move {
            reader
                .read(
                    tenant,
                    &query(topics),
                    &StreamCursor::after(after),
                    limit(10),
                )
                .await
                .unwrap()
        }
    };
    let gap = |restart: Seq, topics: Vec<StreamTopic>| StreamPage {
        next: StreamCursor::after(restart),
        content: PageContent::Gap { topics },
    };
    let seqs = |page: StreamPage| match page.content {
        PageContent::Rows { rows, .. } => rows.iter().map(CommittedRow::seq).collect::<Vec<_>>(),
        PageContent::Gap { .. } => Vec::new(),
    };
    assert_eq!(
        read(Topics::Events, Seq::ZERO).await,
        gap(e2, vec![StreamTopic::Events])
    );
    assert_eq!(
        read(Topics::Events, e1).await,
        gap(e2, vec![StreamTopic::Events])
    );
    assert_eq!(
        read(Topics::Both, Seq::ZERO).await,
        gap(e2, vec![StreamTopic::Events])
    );
    assert_eq!(seqs(read(Topics::Alerts, Seq::ZERO).await), [a1, a2]);
    assert_eq!(seqs(read(Topics::Events, e2).await), [e3]);
    assert_eq!(seqs(read(Topics::Both, e2).await), [a2, e3]);

    // Through the stream: the gap frame, whose id is the restart cursor, then the rows after it.
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "event"), Some("gap"));
    assert_eq!(field(&frame, "id"), Some(cursor(e2).as_str()));
    let data: Value = serde_json::from_str(field(&frame, "data").unwrap()).unwrap();
    assert_eq!(data, json!({"restart": cursor(e2), "topics": ["events"]}));
    let ids: Vec<String> = [frames.next().await, frames.next().await]
        .into_iter()
        .map(|frame| field(&frame.unwrap().unwrap(), "id").unwrap().to_owned())
        .collect();
    assert_eq!(ids, [cursor(a2), cursor(e3)]);
    let (_, mut frames) = open(
        &h,
        "/v1/stream?topics=alerts&after=c1_0000000000000000",
        &key,
        None,
    )
    .await
    .unwrap();
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(
        field(&frame, "id"),
        Some(cursor(a1).as_str()),
        "no gap for the alerts"
    );

    // When both marks pass the cursor, the restart is the higher one and names both topics.
    h.prune(h.tenant, StreamTopic::Alerts, a2).await.unwrap();
    assert_eq!(
        read(Topics::Both, Seq::ZERO).await,
        gap(a2, vec![StreamTopic::Alerts, StreamTopic::Events])
    );
    assert_eq!(
        read(Topics::Both, e2).await,
        gap(a2, vec![StreamTopic::Alerts])
    );
    // Another tenant's marks are its own.
    let other = h
        .reader
        .read(
            h.other,
            &query(Topics::Both),
            &StreamCursor::START,
            limit(10),
        )
        .await
        .unwrap();
    assert!(matches!(other.content, PageContent::Rows { .. }));
}

// --- Over a socket, with the testkit client -----------------------------------------------------

/// Commits `n` events on the control lane and `n` alerts on the facts lane concurrently, so
/// their commits interleave, and returns their `seq`s.
async fn burst(h: &Harness, n: usize) -> TestResult<Vec<i64>> {
    let events = try_join_all((0..n).map(|_| h.event("app.deploy", BatchLane::Control)));
    let alerts = try_join_all(
        (0..n).map(|_| async { Ok(h.fire(RuleId::new(NOW), BatchLane::Facts).await?.seq) }),
    );
    let (events, alerts): (Vec<Seq>, Vec<Seq>) = try_join(events, alerts).await?;
    Ok(events.into_iter().chain(alerts).map(Seq::get).collect())
}

/// Reads `n` row frames, skipping keepalives, and returns their `seq`s. While nothing comes,
/// it moves the clock on by the wake interval so the stream reads what was committed.
async fn rows(h: &Harness, client: &mut SseClient, n: usize) -> TestResult<Vec<i64>> {
    let mut seqs = Vec::new();
    let mut waits = 0;
    while seqs.len() < n {
        let Ok(frame) = timeout(QUIET, client.next_frame()).await else {
            waits += 1;
            assert!(waits < 100, "no frame after {waits} waits");
            h.clock.advance(Duration::from_millis(100));
            continue;
        };
        let frame: SseFrame = frame?.ok_or("the stream ended")?;
        let Some(data) = frame.data else {
            continue;
        };
        let event = frame.event.as_deref().ok_or("no event name")?;
        assert!(event == "event" || event == "alert", "{event}");
        let payload: Value = serde_json::from_str(&data)?;
        let schema = payload["schema"].as_str().ok_or("no schema")?;
        assert!(schema.starts_with("polyzing."), "{schema}");
        seqs.push(cursor_seq(&frame.id.ok_or("no id")?)?);
    }
    Ok(seqs)
}

#[tokio::test]
async fn resuming_with_last_event_id_or_after_skips_and_repeats_nothing() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let auth = format!("Bearer {key}");
    let server = spawn_loopback_http(h.app.clone()).await.unwrap();
    let addr = server.addr();
    let mut committed = burst(&h, 20).await.unwrap();

    let mut client = SseClient::connect(
        addr,
        "/v1/stream?after=c1_0000000000000000",
        &[("Authorization", &auth)],
    )
    .await
    .unwrap();
    assert_eq!(client.status(), 200);
    assert_eq!(client.header("content-type"), Some("text/event-stream"));
    let mut received = rows(&h, &mut client, 15).await.unwrap();
    let last = client.last_event_id().unwrap().to_owned();
    drop(client);

    // Commits while the client is away, then a reconnect with Last-Event-ID, which wins over a
    // stale ?after= in the URL as an EventSource sends it.
    committed.extend(burst(&h, 10).await.unwrap());
    let mut client = SseClient::connect(
        addr,
        "/v1/stream?after=c1_0000000000000000",
        &[("Authorization", &auth), ("Last-Event-ID", &last)],
    )
    .await
    .unwrap();
    received.extend(
        rows(&h, &mut client, committed.len() - received.len())
            .await
            .unwrap(),
    );
    // Commits while it is connected.
    committed.extend(burst(&h, 10).await.unwrap());
    received.extend(rows(&h, &mut client, 20).await.unwrap());
    let last = client.last_event_id().unwrap().to_owned();
    drop(client);

    // A reconnect with ?after=.
    committed.extend(burst(&h, 5).await.unwrap());
    let mut client = SseClient::connect(
        addr,
        &format!("/v1/stream?after={last}"),
        &[("Authorization", &auth)],
    )
    .await
    .unwrap();
    received.extend(rows(&h, &mut client, 10).await.unwrap());
    committed.extend(burst(&h, 3).await.unwrap());
    received.extend(rows(&h, &mut client, 6).await.unwrap());

    committed.sort_unstable();
    assert_eq!(received, committed, "every row once, in commit order");
}

#[tokio::test]
async fn an_unauthenticated_stream_is_refused_over_the_wire() {
    let h = Harness::new().await.unwrap();
    let server = spawn_loopback_http(h.app.clone()).await.unwrap();
    let client = SseClient::connect(server.addr(), "/v1/stream", &[])
        .await
        .unwrap();
    assert_eq!(client.status(), 401);
    let body: Value = serde_json::from_str(&client.body_text().await.unwrap()).unwrap();
    assert_eq!(body["type"], "/unauthenticated");
}

// --- The mixed-topic rule -----------------------------------------------------------------------

/// SQLite, except that the first `events_after` commits `between` right after its own read, and
/// `transitions_after` reads only once that is committed: rows land between the two topics'
/// reads of one page.
struct Interleaving {
    sqlite: Arc<SqliteStore>,
    between: Mutex<Vec<BatchItem>>,
    committed: watch::Sender<bool>,
}

impl Interleaving {
    async fn commit_between(&self) -> StoreResult<()> {
        let items =
            std::mem::take(&mut *self.between.lock().unwrap_or_else(PoisonError::into_inner));
        for item in items {
            let batch = Batch {
                items: vec![item],
                lane: BatchLane::Facts,
            };
            self.sqlite
                .commit_batch(batch)
                .await
                .map_err(|error| match error {
                    CommitError::Conflict(_) => StoreError::Conflict,
                    CommitError::Store(error) => error,
                })?;
        }
        self.committed.send_replace(true);
        Ok(())
    }
}

impl EventStore for Interleaving {
    fn lookup_dedup(
        &self,
        keys: &[DedupLookup],
    ) -> impl Future<Output = StoreResult<Vec<DedupHit>>> + Send {
        self.sqlite.lookup_dedup(keys)
    }

    async fn events_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &EventFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<StoredEvent>> {
        let rows = self
            .sqlite
            .events_after(tenant, after, filter, limit)
            .await?;
        self.commit_between().await?;
        Ok(rows)
    }

    fn events_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<StoredEvent>>> + Send {
        self.sqlite.events_between(tenant, from, to, limit)
    }

    fn event(
        &self,
        tenant: TenantId,
        id: EventId,
    ) -> impl Future<Output = StoreResult<Option<StoredEvent>>> + Send {
        self.sqlite.event(tenant, id)
    }

    fn pruned_through(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
    ) -> impl Future<Output = StoreResult<Option<Seq>>> + Send {
        self.sqlite.pruned_through(tenant, topic)
    }
}

impl AlertStore for Interleaving {
    fn alerts_for_facts(
        &self,
        keys: &[FactKey],
    ) -> impl Future<Output = StoreResult<Vec<AlertMatch>>> + Send {
        self.sqlite.alerts_for_facts(keys)
    }

    fn flood_trips_since(
        &self,
        since: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<FloodTrip>>> + Send {
        self.sqlite.flood_trips_since(since)
    }

    fn open_signal_alerts(&self) -> impl Future<Output = StoreResult<Vec<AlertMatch>>> + Send {
        self.sqlite.open_signal_alerts()
    }

    async fn transitions_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<TransitionRow>> {
        let mut committed = self.committed.subscribe();
        committed
            .wait_for(|committed| *committed)
            .await
            .map_err(|_| StoreError::Closed)?;
        self.sqlite
            .transitions_after(tenant, after, filter, limit)
            .await
    }

    fn recent_alerts(
        &self,
        tenant: TenantId,
        before: Option<Seq>,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<AlertSummary>>> + Send {
        self.sqlite.recent_alerts(tenant, before, filter, limit)
    }

    fn alert(
        &self,
        tenant: TenantId,
        id: AlertId,
    ) -> impl Future<Output = StoreResult<Option<AlertDetail>>> + Send {
        self.sqlite.alert(tenant, id)
    }

    fn alert_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> impl Future<Output = StoreResult<Option<AlertDetail>>> + Send {
        self.sqlite.alert_for_fact(tenant, rule, fact)
    }

    fn acknowledge(
        &self,
        tenant: TenantId,
        id: AlertId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        self.sqlite.acknowledge(tenant, id, now)
    }
}

/// Commits `kinds` in order, an event for `'e'` and an alert for `'t'`, one batch each.
async fn commit_rows(h: &Harness, kinds: &str) -> TestResult<Vec<Seq>> {
    let mut seqs = Vec::new();
    for kind in kinds.chars() {
        seqs.push(match kind {
            'e' => h.event("app.deploy", BatchLane::Facts).await?,
            _ => h.fire(RuleId::new(NOW), BatchLane::Facts).await?.seq,
        });
    }
    Ok(seqs)
}

/// A reader over `h`'s store that commits an event, then an alert, between the two topics'
/// reads of its first page.
fn interleaving(h: &Harness) -> CommittedReader<Interleaving> {
    let (_, _, alert) = h.new_alert(
        h.tenant,
        RuleId::new(NOW),
        Severity::Warn,
        AlertOrigin::Rule,
    );
    let between = vec![
        BatchItem::Event(h.new_event(h.tenant, "app.deploy", Severity::Warn, None)),
        BatchItem::Alert(alert),
    ];
    let store = Interleaving {
        sqlite: Arc::clone(&h.store),
        between: Mutex::new(between),
        committed: watch::Sender::new(false),
    };
    CommittedReader::new(Arc::new(store), h.store.writer().high_water())
}

/// Every page of `query` from the start until one is empty and says no more, each at most `n`
/// rows, and the rows' seqs.
async fn read_all(
    reader: &dyn CommittedRead,
    h: &Harness,
    query: &StreamQuery,
    n: u32,
) -> TestResult<(Vec<StreamPage>, Vec<Seq>)> {
    let mut pages = Vec::new();
    let mut seqs = Vec::new();
    let mut after = StreamCursor::START;
    for _ in 0..100 {
        let page = reader.read(h.tenant, query, &after, limit(n)).await?;
        after = page.next;
        let PageContent::Rows { rows, more } = &page.content else {
            return Err("an unexpected gap".into());
        };
        assert!(rows.len() <= usize::try_from(n)?);
        seqs.extend(rows.iter().map(CommittedRow::seq));
        let drained = rows.is_empty() && !more;
        pages.push(page);
        if drained {
            return Ok((pages, seqs));
        }
    }
    Err("more than 100 pages".into())
}

#[tokio::test]
async fn rows_committed_between_the_topics_reads_are_never_skipped() {
    // Events 1, 3, 5, 7, 9 and transitions 2, 4, 6, 8, 10; event 11 and transition 12 commit
    // after the events are read and before the transitions are. The page stops at the
    // high-water mark 10 read first, so event 11 is read next time instead of skipped.
    let h = Harness::new().await.unwrap();
    let before = commit_rows(&h, "etetetetet").await.unwrap();
    let reader = interleaving(&h);
    let (pages, seqs) = read_all(&reader, &h, &query(Topics::Both), 100)
        .await
        .unwrap();
    assert_eq!(pages[0].next, StreamCursor::after(before[9]));
    let PageContent::Rows { rows, more } = &pages[0].content else {
        unreachable!("no gap without a retention mark")
    };
    assert_eq!(
        rows.iter().map(CommittedRow::seq).collect::<Vec<_>>(),
        before
    );
    assert!(
        !more,
        "the rows above the high-water mark wake the next read"
    );
    assert_eq!(seqs.len(), 12);
    assert_eq!(
        seqs[10..],
        [
            Seq::new(before[9].get() + 1).unwrap(),
            Seq::new(before[9].get() + 2).unwrap()
        ]
    );
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]));
}

#[tokio::test]
async fn a_full_page_of_one_topic_bounds_the_other() {
    // Events 1 to 5 and transitions 6 and 7; with pages of 3 the events' full page ends at 3,
    // so transitions above it wait for a later page, and event 8 and transition 9 commit between
    // the first page's reads.
    let h = Harness::new().await.unwrap();
    let before = commit_rows(&h, "eeeeett").await.unwrap();
    let reader = interleaving(&h);
    let (pages, seqs) = read_all(&reader, &h, &query(Topics::Both), 3)
        .await
        .unwrap();
    assert_eq!(pages[0].next, StreamCursor::after(before[2]));
    let mut all = before.clone();
    all.push(Seq::new(before[6].get() + 1).unwrap());
    all.push(Seq::new(before[6].get() + 2).unwrap());
    assert_eq!(seqs, all);
}

#[tokio::test]
async fn a_full_page_whose_rows_the_severity_filter_drops_still_bounds_the_cursor() {
    // Three info events fill a page of 3 and are all filtered out, so the page has only the
    // error transition after them; the cursor must still stop at the third event, or the error
    // event 4 would be skipped.
    let h = Harness::new().await.unwrap();
    let mut quiet = Vec::new();
    for _ in 0..3 {
        let seq = h
            .event_of(
                h.tenant,
                "app.debug",
                Severity::Info,
                None,
                BatchLane::Facts,
            )
            .await
            .unwrap();
        quiet.push(seq);
    }
    let loud = h
        .event_of(
            h.tenant,
            "app.crash",
            Severity::Error,
            None,
            BatchLane::Facts,
        )
        .await
        .unwrap();
    let alert = h
        .fire(RuleId::new(NOW), BatchLane::Facts)
        .await
        .unwrap()
        .seq;
    let mut errors = query(Topics::Both);
    errors.min_severity = Some(Severity::Error);
    let (pages, seqs) = read_all(h.reader.as_ref(), &h, &errors, 3).await.unwrap();
    assert_eq!(pages[0].next, StreamCursor::after(quiet[2]));
    assert_eq!(seqs, [loud, alert]);
}

#[tokio::test]
async fn a_stream_ends_when_the_writer_stops() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream", &key, None).await.unwrap();
    h.clock.wait_for_sleepers(1).await;
    h.store.close().await.unwrap();
    assert_eq!(frames.next().await.unwrap(), None);
}
