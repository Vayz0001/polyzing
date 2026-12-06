//! U18: `GET /v1/stream`: resume, gaps, coalesced wakes, keepalives and slow clients, and the
//! reader's mixed-topic paging rule.

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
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
    AlertDetail, AlertFilter, AlertMatch, AlertOrigin, AlertStore, AlertSummary, FloodAssignment,
    FloodTrip, TransitionRow,
};
use polyzing_store::auth::ApiScope;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventStore, KindPattern, StoredEvent, StoredPublicEvent,
    StreamTopic,
};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::loopback::spawn_loopback_http;
use polyzing_testkit::sse_client::{SseClient, SseFrame};
use polyzing_web::api::reader::{
    CommittedReader, CommittedRow, Gap, StreamCursor, StreamPage, StreamQuery, Topics,
};
use polyzing_web::ctx::CommittedRead;
use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};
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
    open_on(&h.app, path, key, last_event_id).await
}

/// [`open`] on `app`.
async fn open_on(
    app: &Router,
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
    let response = app.clone().oneshot(request.body(Body::empty())?).await?;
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
    h.parked().await;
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
    h.parked().await;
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
    h.parked().await;
    assert_eq!(counting.reads(), [NOW, at_ms(100), at_ms(200)]);
}

#[tokio::test]
async fn keepalives_come_after_15_quiet_seconds_and_carry_the_cursor() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let before = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream", &key, None).await.unwrap();
    h.parked().await;
    h.clock.advance(Duration::from_millis(14_999));
    assert!(
        frames.is_quiet().await,
        "the live tail starts after the rows before it"
    );
    h.clock.advance(MILLI);
    let keepalive = frames.next().await.unwrap().unwrap();
    assert_eq!(keepalive, format!(": keepalive\nid: {}", cursor(before)));
    h.parked().await;
    h.clock.advance(Duration::from_secs(15));
    assert_eq!(frames.next().await.unwrap().unwrap(), keepalive);

    // A row resets the quiet time, and later keepalives carry its cursor. The last read was
    // long ago, so the commit is read at once.
    h.parked().await;
    h.clock.advance(Duration::from_secs(5));
    let row = h.event("app.deploy", BatchLane::Control).await.unwrap();
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "id"), Some(cursor(row).as_str()));
    h.parked().await;
    h.clock.advance(Duration::from_millis(14_999));
    assert!(frames.is_quiet().await);
    h.clock.advance(MILLI);
    assert_eq!(
        frames.next().await.unwrap().unwrap(),
        format!(": keepalive\nid: {}", cursor(row))
    );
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
    h.parked().await;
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
    assert!(!page.more);
    assert_eq!(page.gap, None, "no retention mark");
    assert_eq!(page.rows.len(), 1);
    assert!(matches!(&page.rows[0].row, CommittedRow::Event(event) if event.kind == "ci.failed"));
}

#[tokio::test]
async fn reads_report_a_gap_once_and_still_return_every_retained_row() {
    let h = Harness::new().await.unwrap();
    let rule = RuleId::new(NOW);
    h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let a1 = h.fire(rule, BatchLane::Facts).await.unwrap().seq;
    let e2 = h.event("app.deploy", BatchLane::Control).await.unwrap();
    let a2 = h.fire(rule, BatchLane::Control).await.unwrap().seq;
    let e3 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    h.prune(h.tenant, StreamTopic::Events, e2).await.unwrap();
    let read = |tenant: TenantId, topics, after: StreamCursor| {
        let reader = Arc::clone(&h.reader);
        async move {
            reader
                .read(tenant, &query(topics), &after, limit(10))
                .await
                .unwrap()
        }
    };
    let seqs = |page: &StreamPage| {
        page.rows
            .iter()
            .map(|row| row.row.seq())
            .collect::<Vec<_>>()
    };
    let events_gap = |at: Seq| Gap {
        cursor: StreamCursor::after(at).knowing(StreamTopic::Events, e2),
        topics: vec![StreamTopic::Events],
        pruned_through: e2,
    };

    // Both topics from the start: the gap names the events, and the alert below their mark
    // still comes, its cursor carrying the mark.
    let page = read(h.tenant, Topics::Both, StreamCursor::START).await;
    assert_eq!(page.gap, Some(events_gap(Seq::ZERO)));
    assert_eq!(seqs(&page), [a1, a2, e3]);
    assert_eq!(
        page.rows[0].cursor,
        StreamCursor::after(a1).knowing(StreamTopic::Events, e2)
    );
    assert_eq!(page.rows[1].cursor, StreamCursor::after(a2));
    assert_eq!(page.next, StreamCursor::after(e3));
    let page = read(h.tenant, Topics::Events, StreamCursor::START).await;
    assert_eq!(
        (seqs(&page), page.gap),
        (vec![e3], Some(events_gap(Seq::ZERO)))
    );
    let page = read(h.tenant, Topics::Alerts, StreamCursor::START).await;
    assert_eq!((seqs(&page), page.gap), (vec![a1, a2], None));
    let page = read(h.tenant, Topics::Events, StreamCursor::after(e2)).await;
    assert_eq!((seqs(&page), page.gap), (vec![e3], None));

    // A cursor that knows of the mark hears of it no more; a plain one below it does.
    let page = read(
        h.tenant,
        Topics::Both,
        StreamCursor::START.knowing(StreamTopic::Events, e2),
    )
    .await;
    assert_eq!((seqs(&page), page.gap), (vec![a1, a2, e3], None));
    let page = read(
        h.tenant,
        Topics::Both,
        StreamCursor::after(a1).knowing(StreamTopic::Events, e2),
    )
    .await;
    assert_eq!((seqs(&page), page.gap), (vec![a2, e3], None));
    let page = read(h.tenant, Topics::Both, StreamCursor::after(a1)).await;
    assert_eq!(
        (seqs(&page), page.gap),
        (vec![a2, e3], Some(events_gap(a1)))
    );

    // A later prune of the alerts is news even to a cursor that knows of the events' mark, and
    // the highest mark is the one the cursors carry on.
    h.prune(h.tenant, StreamTopic::Alerts, a2).await.unwrap();
    let page = read(
        h.tenant,
        Topics::Both,
        StreamCursor::after(a1).knowing(StreamTopic::Events, e2),
    )
    .await;
    let alerts_gap = Gap {
        cursor: StreamCursor::after(a1)
            .knowing(StreamTopic::Events, e2)
            .knowing(StreamTopic::Alerts, a2),
        topics: vec![StreamTopic::Alerts],
        pruned_through: a2,
    };
    assert_eq!(page.gap, Some(alerts_gap));
    let page = read(h.tenant, Topics::Both, StreamCursor::START).await;
    let both = page.gap.unwrap();
    assert_eq!(both.topics, [StreamTopic::Alerts, StreamTopic::Events]);
    assert_eq!(both.pruned_through, a2.max(e2));
    // Another tenant's marks are its own.
    let other = read(h.other, Topics::Both, StreamCursor::START).await;
    assert_eq!(other.gap, None);
}

#[test]
fn cursors_have_one_text_form() {
    let seq = |n: i64| Seq::new(n).unwrap();
    let marked = |at: i64, alerts: i64, events: i64| {
        StreamCursor::after(seq(at))
            .knowing(StreamTopic::Alerts, seq(alerts))
            .knowing(StreamTopic::Events, seq(events))
    };
    for (cursor, text) in [
        (StreamCursor::START, "c1_0000000000000000"),
        (StreamCursor::after(seq(255)), "c1_00000000000000ff"),
        (marked(5, 3, 5), "c1_0000000000000005"),
        (
            marked(5, 9, 0),
            "c2_000000000000000500000000000000090000000000000000",
        ),
        (
            marked(5, 0, 7),
            "c2_000000000000000500000000000000000000000000000007",
        ),
        (
            marked(5, 9, 7),
            "c2_000000000000000500000000000000090000000000000007",
        ),
    ] {
        assert_eq!(cursor.to_string(), text);
        assert_eq!(text.parse::<StreamCursor>(), Ok(cursor), "{text}");
    }
    // A mark at or below the seq is forgotten as the cursor moves past it.
    assert_eq!(marked(5, 9, 7).at(seq(8)), marked(8, 9, 0));
    assert_eq!(marked(5, 9, 7).at(seq(9)), StreamCursor::after(seq(9)));
    assert_eq!(marked(5, 9, 7).known_pruned(StreamTopic::Alerts), seq(9));
    assert_eq!(marked(5, 9, 7).known_pruned(StreamTopic::Events), seq(7));
    assert_eq!(marked(5, 0, 7).known_pruned(StreamTopic::Alerts), seq(5));
    let too_long = format!("c2_{}", "1".repeat(10_000));
    for bad in [
        "",
        "c2_",
        // One digit short and one too many.
        "c2_00000000000000050000000000000009000000000000000",
        "c2_0000000000000005000000000000000900000000000000070",
        // The round-1 form, with one mark.
        "c2_00000000000000050000000000000009",
        // No mark above the seq, or a mark at or below it that is not 0.
        "c2_000000000000000500000000000000000000000000000000",
        "c2_000000000000000500000000000000030000000000000009",
        "c2_000000000000000500000000000000050000000000000009",
        // Uppercase, a sign, and numbers past i64.
        "c2_00000000000000050000000000000009000000000000000A",
        "c2_+000000000000005000000000000000900000000000000007",
        "c2_8000000000000000ffffffffffffffffffffffffffffffff",
        "c2_0000000000000005ffffffffffffffff0000000000000000",
        "c3_0000000000000005",
        "c1_000000000000000",
        too_long.as_str(),
    ] {
        assert!(bad.parse::<StreamCursor>().is_err(), "{bad:?}");
    }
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

    fn public_events_for_facts(
        &self,
        keys: &[FactKey],
    ) -> impl Future<Output = StoreResult<Vec<StoredPublicEvent>>> + Send {
        self.sqlite.public_events_for_facts(keys)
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

    fn events_present(
        &self,
        tenant: TenantId,
        ids: &[EventId],
    ) -> impl Future<Output = StoreResult<Vec<EventId>>> + Send {
        self.sqlite.events_present(tenant, ids)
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

    fn recent_flood_assignments(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<FloodAssignment>>> + Send {
        self.sqlite.recent_flood_assignments(now)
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

    fn newest_alert_on_fact(
        &self,
        tenant: TenantId,
        fact: &FactKey,
    ) -> impl Future<Output = StoreResult<Option<AlertId>>> + Send {
        self.sqlite.newest_alert_on_fact(tenant, fact)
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
        if page.gap.is_some() {
            return Err("an unexpected gap".into());
        }
        assert!(page.rows.len() <= usize::try_from(n)?);
        seqs.extend(page.rows.iter().map(|row| row.row.seq()));
        let drained = page.rows.is_empty() && !page.more;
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
    let first: Vec<Seq> = pages[0].rows.iter().map(|row| row.row.seq()).collect();
    assert_eq!(first, before);
    assert!(
        !pages[0].more,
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
    h.parked().await;
    h.store.close().await.unwrap();
    assert_eq!(frames.next().await.unwrap(), None);
}

// --- Review round 1 -----------------------------------------------------------------------------

/// The frames of `frames` up to the first `n` that are not keepalives: event name and id.
async fn named_frames(frames: &mut Frames, n: usize) -> TestResult<Vec<(String, String)>> {
    let mut named = Vec::new();
    while named.len() < n {
        let frame = frames.next().await?.ok_or("the stream ended")?;
        let Some(event) = field(&frame, "event") else {
            continue;
        };
        named.push((
            event.to_owned(),
            field(&frame, "id").ok_or("no id")?.to_owned(),
        ));
    }
    Ok(named)
}

#[tokio::test]
async fn a_gap_on_one_topic_still_delivers_the_retained_rows_of_the_other() {
    // Item 1: events are pruned through e2; the alert a1 below that mark is retained and must
    // reach a stream of both topics.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let rule = RuleId::new(NOW);
    h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let a1 = h.fire(rule, BatchLane::Facts).await.unwrap().seq;
    let e2 = h.event("app.deploy", BatchLane::Control).await.unwrap();
    let a2 = h.fire(rule, BatchLane::Control).await.unwrap().seq;
    let e3 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    h.prune(h.tenant, StreamTopic::Events, e2).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    let named = named_frames(&mut frames, 4).await.unwrap();
    let rows: Vec<i64> = named
        .iter()
        .filter(|(event, _)| event != "gap")
        .map(|(_, id)| cursor_seq(id).unwrap())
        .collect();
    assert_eq!(rows, [a1.get(), a2.get(), e3.get()], "{named:?}");
    // The gap comes first and names the pruned topic and how far its pruning went.
    assert_eq!(named[0].0, "gap");
    assert_eq!(
        cursor_seq(&named[0].1).unwrap(),
        0,
        "the gap does not move the position"
    );

    // A client that resumes from the gap frame, or from a row after it, is not told again.
    for (resume, expected) in [(&named[0].1, vec![a1, a2, e3]), (&named[1].1, vec![a2, e3])] {
        let (_, mut frames) = open(&h, "/v1/stream", &key, Some(resume)).await.unwrap();
        let again = named_frames(&mut frames, expected.len()).await.unwrap();
        let seqs: Vec<i64> = again
            .iter()
            .map(|(_, id)| cursor_seq(id).unwrap())
            .collect();
        assert_eq!(
            seqs,
            expected.iter().map(|seq| seq.get()).collect::<Vec<_>>()
        );
        assert!(again.iter().all(|(event, _)| event != "gap"), "{again:?}");
    }
}

#[tokio::test]
async fn the_gap_frame_names_the_topics_and_how_far_they_were_pruned() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let e1 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let e2 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    h.prune(h.tenant, StreamTopic::Events, e1).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    let gap = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&gap, "event"), Some("gap"));
    let data: Value = serde_json::from_str(field(&gap, "data").unwrap()).unwrap();
    assert_eq!(
        data,
        json!({"topics": ["events"], "pruned_through": cursor(e1)})
    );
    let row = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&row, "id"), Some(cursor(e2).as_str()));
}

/// Lets the tasks the clock just woke run before the test goes on: a body polled at the very
/// moment its stream is cut would otherwise still hand out a buffered frame.
async fn settle() {
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
}

/// Commits `n` info events in one batch and returns the last `seq`.
async fn backlog(h: &Harness, n: usize) -> TestResult<Seq> {
    let items = (0..n)
        .map(|_| BatchItem::Event(h.new_event(h.tenant, "app.debug", Severity::Info, None)))
        .collect();
    h.commit(items, BatchLane::Facts).await
}

#[tokio::test]
async fn a_slow_client_gets_an_aborted_body_not_its_buffered_frames() {
    // Item 2: after 30 s with a full buffer the body fails, so the connection is cut instead of
    // flushing 256 frames.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    backlog(&h, 300).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    h.parked().await;
    h.clock.advance(Duration::from_millis(29_999));
    assert_eq!(h.clock.pending_sleepers(), 1, "still waiting for room");
    h.clock.advance(MILLI);
    settle().await;
    assert!(frames.next().await.is_err(), "the body fails at once");
    // The client resumes from the last frame it got, here none.
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    let rows = named_frames(&mut frames, 300).await.unwrap();
    assert_eq!(rows.len(), 300);
}

#[tokio::test]
async fn the_30_seconds_count_from_when_the_buffer_filled() {
    // Item 2: exactly 256 frames fill the buffer and the stream goes quiet; its keepalive at
    // 15 s cannot be buffered, and it is still cut at 30 s, not 45 s.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    backlog(&h, 256).await.unwrap();
    let (_, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    h.parked().await;
    h.clock.advance(Duration::from_secs(15));
    // The keepalive is due: the stream tries to buffer it and waits for room.
    settle().await;
    h.parked().await;
    h.clock.advance(Duration::from_millis(14_999));
    settle().await;
    assert_eq!(h.clock.pending_sleepers(), 1, "still waiting for room");
    h.clock.advance(MILLI);
    settle().await;
    assert!(
        frames.next().await.is_err(),
        "cut 30 s after the buffer filled"
    );
}

#[tokio::test]
async fn a_client_reading_nothing_is_cut_off_over_tcp() {
    // Item 2, over a socket: the client reads nothing (and offers a small receive window), the
    // server fills its buffer, and 30 s later the connection is aborted. Reading afterwards
    // yields what the sockets held, then a cut body, never the frames that were buffered.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    // About 6.5 MB of frames: more than the sockets on both ends hold even when the kernel grows
    // the send buffer to its usual 4 MB cap.
    let total = 40_000;
    backlog(&h, total).await.unwrap();
    let server = spawn_loopback_http(h.app.clone()).await.unwrap();
    let auth = format!("Bearer {key}");
    let mut client = SseClient::connect_with_recv_buffer(
        server.addr(),
        "/v1/stream?after=c1_0000000000000000",
        &[("Authorization", &auth)],
        4096,
    )
    .await
    .unwrap();
    assert_eq!(client.status(), 200);
    h.parked().await;
    h.clock.advance(Duration::from_millis(29_999));
    assert_eq!(h.clock.pending_sleepers(), 1, "still waiting for room");
    h.clock.advance(MILLI);
    let mut received = 0;
    let ended = loop {
        match client.next_frame().await {
            Ok(Some(_)) => received += 1,
            other => break other,
        }
    };
    assert!(ended.is_err(), "the body was cut, not ended: {ended:?}");
    assert!(received + 256 < total, "{received} frames arrived");
}

/// A reader whose every read first waits for a permit, counting the reads that started; its
/// commits come from a channel of its own, which closes once every stream reading it has ended.
#[derive(Debug)]
struct Gated {
    inner: CommittedReader<SqliteStore>,
    permits: Semaphore,
    started: AtomicUsize,
    commits: watch::Sender<Seq>,
}

impl CommittedRead for Gated {
    fn commits(&self) -> watch::Receiver<Seq> {
        self.commits.subscribe()
    }

    fn read<'a>(
        &'a self,
        tenant: TenantId,
        query: &'a StreamQuery,
        after: &'a StreamCursor,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<StreamPage>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.permits
                .acquire()
                .await
                .map_err(|_| StoreError::Closed)?
                .forget();
            self.inner.read(tenant, query, after, limit).await
        })
    }
}

#[tokio::test]
async fn a_dropped_client_stops_a_filtered_catch_up() {
    // Item 3: 600 info events read for an error-only stream fill pages that emit no frame; the
    // client leaves during the first page, and no other page read starts.
    let mut gated = None;
    let h = Harness::with_reader(|store, _| {
        let commits = store.writer().high_water();
        let reader = Arc::new(Gated {
            inner: CommittedReader::new(store, commits),
            permits: Semaphore::new(0),
            started: AtomicUsize::new(0),
            commits: watch::Sender::new(Seq::ZERO),
        });
        gated = Some(Arc::clone(&reader));
        reader
    })
    .await
    .unwrap();
    let gated = gated.unwrap();
    let key = h.reader_key().await.unwrap();
    backlog(&h, 600).await.unwrap();
    let path = "/v1/stream?topics=events&min_severity=error&after=c1_0000000000000000";
    let (status, frames) = open(&h, path, &key, None).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    timeout(PATIENCE, async {
        while gated.started.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(frames);
    gated.permits.add_permits(100);
    timeout(PATIENCE, gated.commits.closed())
        .await
        .expect("the stream ended");
    assert_eq!(
        gated.started.load(Ordering::SeqCst),
        1,
        "no page after the client left"
    );
}

#[tokio::test]
async fn a_key_has_at_most_8_streams_at_once() {
    // Review round 1 item 5, round 2 item 3: the ordinary router refuses the ninth stream of a
    // key, not another key's, and a slot frees when its stream's body goes.
    let h = Harness::new().await.unwrap();
    let first = h.reader_key().await.unwrap();
    let second = h.reader_key().await.unwrap();
    let mut open_streams = Vec::new();
    for _ in 0..8 {
        let (status, frames) = open(&h, "/v1/stream", &first, None).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        open_streams.push(frames);
    }
    let ninth = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/stream")
                .header(AUTHORIZATION, format!("Bearer {first}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ninth.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(ninth.headers().contains_key("retry-after"));
    let body = axum::body::to_bytes(ninth.into_body(), 64 * 1024)
        .await
        .unwrap();
    let problem: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["type"], "/rate-limited");
    let (status, _other) = open(&h, "/v1/stream", &second, None).await.unwrap();
    assert_eq!(status, StatusCode::OK, "another key has slots of its own");
    open_streams.pop();
    let (status, _reused) = open(&h, "/v1/stream", &first, None).await.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "a closed stream's slot is free again"
    );
    let (status, _) = open(&h, "/v1/stream", &first, None).await.unwrap();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_lower_mark_of_the_other_topic_is_still_reported() {
    // Review round 2 item 1: e1=1, a1=2, a2=3, e2=4, e3=5; the events are pruned through 4 and
    // a page of one row reports it; then the alerts are pruned through 3, which still passes
    // the next cursor (after a1) and must be reported too.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let rule = RuleId::new(NOW);
    let e1 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let a1 = h.fire(rule, BatchLane::Facts).await.unwrap().seq;
    let a2 = h.fire(rule, BatchLane::Facts).await.unwrap().seq;
    let e2 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    let e3 = h.event("app.deploy", BatchLane::Facts).await.unwrap();
    assert_eq!(
        [e1, a1, a2, e2, e3].map(Seq::get),
        [1, 2, 3, 4, 5],
        "the judge's sequence"
    );
    h.prune(h.tenant, StreamTopic::Events, e2).await.unwrap();
    let both = query(Topics::Both);
    let first = h
        .reader
        .read(h.tenant, &both, &StreamCursor::START, limit(1))
        .await
        .unwrap();
    let gap = first.gap.clone().unwrap();
    assert_eq!(
        (gap.topics, gap.pruned_through),
        (vec![StreamTopic::Events], e2)
    );
    assert_eq!(first.rows.len(), 1);
    assert_eq!(first.rows[0].row.seq(), a1);

    h.prune(h.tenant, StreamTopic::Alerts, a2).await.unwrap();
    let second = h
        .reader
        .read(h.tenant, &both, &first.next, limit(1))
        .await
        .unwrap();
    let gap = second.gap.clone().expect("the alerts' prune is news");
    assert_eq!(
        (gap.topics, gap.pruned_through),
        (vec![StreamTopic::Alerts], a2)
    );
    let third = h
        .reader
        .read(h.tenant, &both, &second.next, limit(10))
        .await
        .unwrap();
    assert_eq!(third.gap, None, "both prunes are known now");

    // Through the stream, resuming from the first page's cursor.
    let resume = first.next.to_string();
    let (_, mut frames) = open(&h, "/v1/stream", &key, Some(&resume)).await.unwrap();
    let frame = frames.next().await.unwrap().unwrap();
    assert_eq!(field(&frame, "event"), Some("gap"), "{frame}");
    let data: Value = serde_json::from_str(field(&frame, "data").unwrap()).unwrap();
    assert_eq!(data["topics"], json!(["alerts"]));
}

#[tokio::test]
async fn catch_up_keeps_alive_and_notices_a_departed_client_while_a_read_is_pending() {
    // Review round 2 item 4: the first page read never finishes; the stream still sends its
    // keepalive after 15 s, and ends when the client goes, without the read.
    let mut gated = None;
    let h = Harness::with_reader(|store, _| {
        let commits = store.writer().high_water();
        let reader = Arc::new(Gated {
            inner: CommittedReader::new(store, commits),
            permits: Semaphore::new(0),
            started: AtomicUsize::new(0),
            commits: watch::Sender::new(Seq::ZERO),
        });
        gated = Some(Arc::clone(&reader));
        reader
    })
    .await
    .unwrap();
    let gated = gated.unwrap();
    let key = h.reader_key().await.unwrap();
    let (status, mut frames) = open(&h, "/v1/stream?after=c1_0000000000000000", &key, None)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    timeout(PATIENCE, async {
        while gated.started.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    timeout(PATIENCE, h.clock.wait_for_sleepers(1))
        .await
        .expect("a keepalive is due while the read waits");
    h.clock.advance(Duration::from_secs(15));
    let keepalive = frames.next().await.unwrap().unwrap();
    assert_eq!(keepalive, ": keepalive\nid: c1_0000000000000000");
    drop(frames);
    timeout(PATIENCE, gated.commits.closed())
        .await
        .expect("the stream ended without its read");
    assert_eq!(gated.started.load(Ordering::SeqCst), 1);
    assert_eq!(gated.permits.available_permits(), 0, "the read never ran");
}
