//! `GET /v1/stream`: server-sent events of committed rows in commit order, resumable by cursor,
//! with `gap` events, keepalives and slow-client disconnects (A §7.6).
//!
//! Frames: `event: event` with an EventPayload and `event: alert` with an AlertPayload, each with
//! its cursor as `id:`; `event: gap` with `{"topics", "pruned_through"}` when retention passed
//! the cursor, sent before the rows that outlived it, its `id:` the cursor now knowing of the
//! prune; and a `: keepalive` comment after 15 s without a frame, which carries the current
//! cursor as `id:` so a filtered stream resumes past the rows it read. The cursor is
//! `Last-Event-ID`, else `?after=`, else the live tail. Topics need their read scope; without
//! `topics` the stream reads every topic the credential may. An API key has at most 8 streams at
//! once; the ninth is refused with `/rate-limited`.
//!
//! Each stream is one task that reads through `CommittedRead` (on connect, then at most once per
//! 100 ms on commit wakes) into a 256-frame buffer the response body drains. A buffer that stays
//! full for 30 s cuts the client off: the body fails, so the connection is dropped without the
//! buffered frames, and the client resumes with `Last-Event-ID`. While a read is pending the
//! task still sends keepalives and notices the client leaving; it also ends when the writer
//! stops.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::collections::HashMap;
use std::io;
use std::num::NonZeroU32;
use std::pin::{Pin, pin};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use futures_util::Stream;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::{ApiKeyId, TenantId};
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::events::{EventFilter, StreamTopic};
use serde_json::json;
use tokio::sync::mpsc::{self, error::TrySendError};

use crate::api::reader::{
    CommittedRow, Gap, Params, StreamCursor, StreamQuery, Topics, Wakes, invalid, payload_or_log,
};
use crate::ctx::{AppCtx, CommittedRead, WebStore};
use crate::principal::{Actor, Principal};
use crate::problem::Problem;

/// Frames a stream buffers for its client (A §7.6).
pub const BUFFER: usize = 256;

/// How long a stream stays quiet before it sends a keepalive (A §7.6).
pub const KEEPALIVE: Duration = Duration::from_secs(15);

/// How long the buffer may stay full before the client is cut off (A §7.6).
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a refused ninth stream is told to wait.
const RETRY_STREAM: Duration = Duration::from_secs(5);

/// The most rows one read of a stream takes: as many as the buffer holds.
const PAGE: NonZeroU32 = match NonZeroU32::new(256) {
    Some(page) => page,
    None => NonZeroU32::MIN,
};

/// Proxies such as nginx buffer responses unless told not to, which would hold frames back.
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

/// Admits at most [`StreamLimiter::PER_KEY`] open streams per API key (A §7.6). [`routes`] makes
/// one for its router, the process's web app. Session streams (the web inbox) are not counted.
#[derive(Debug, Default)]
struct StreamLimiter {
    open: Mutex<HashMap<ApiKeyId, usize>>,
}

impl StreamLimiter {
    /// The most streams one API key keeps open at once.
    const PER_KEY: usize = 8;

    fn lock(&self) -> MutexGuard<'_, HashMap<ApiKeyId, usize>> {
        // Every update is one insert, change or removal, so a poisoned map is still whole.
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for one more stream of `key`, or `None` when it has [`Self::PER_KEY`] open.
    fn admit(self: &Arc<Self>, key: ApiKeyId) -> Option<StreamSlot> {
        let mut open = self.lock();
        let count = open.entry(key).or_default();
        if *count >= Self::PER_KEY {
            return None;
        }
        *count += 1;
        Some(StreamSlot {
            limiter: Arc::clone(self),
            key,
        })
    }
}

/// One admitted stream; dropping it frees the slot.
#[derive(Debug)]
struct StreamSlot {
    limiter: Arc<StreamLimiter>,
    key: ApiKeyId,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut open = self.limiter.lock();
        if let Some(count) = open.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// This module's route: `GET /v1/stream`, with the router's one limiter of 8 streams per key.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/stream", get(stream_handler::<S>))
        .layer(Extension(Arc::new(StreamLimiter::default())))
}

async fn stream_handler<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Extension(limiter): Extension<Arc<StreamLimiter>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (query, cursor) = match open(&ctx, &principal, query.as_deref(), &headers) {
        Ok(opened) => opened,
        Err(problem) => return problem.into_response(),
    };
    let slot = match principal.actor() {
        Actor::ApiKey(key) => match limiter.admit(key.key()) {
            Some(slot) => Some(slot),
            None => {
                return Problem::RateLimited {
                    retry_after: RETRY_STREAM,
                }
                .response(Some("This API key already has 8 open streams."));
            }
        },
        Actor::User(_) => None,
    };
    start(
        &ctx,
        Feed {
            committed: Arc::clone(&ctx.committed),
            tenant: principal.tenant(),
            query,
            cursor,
        },
        slot,
    )
}

/// The query and starting cursor of a stream request.
fn open<S>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Result<(StreamQuery, StreamCursor), Problem> {
    let params = Params::parse(
        query,
        &[
            "topics",
            "kinds",
            "sources",
            "rules",
            "min_severity",
            "after",
        ],
    )?;
    let query = StreamQuery {
        topics: topics(principal, &params)?,
        events: EventFilter {
            kinds: params.list("kinds")?,
            sources: params.list("sources")?,
        },
        rules: params.list("rules")?,
        min_severity: params.one("min_severity")?,
    };
    let cursor = match (last_event_id(headers)?, params.after()?) {
        (Some(cursor), _) | (None, Some(cursor)) => cursor,
        (None, None) => StreamCursor::after(*ctx.committed.commits().borrow()),
    };
    Ok((query, cursor))
}

/// A topic named in `topics`.
struct TopicName(StreamTopic);

impl FromStr for TopicName {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "alerts" => Ok(Self(StreamTopic::Alerts)),
            "events" => Ok(Self(StreamTopic::Events)),
            _ => Err("a topic is alerts or events"),
        }
    }
}

const fn scope(topic: StreamTopic) -> ApiScope {
    match topic {
        StreamTopic::Alerts => ApiScope::AlertsRead,
        StreamTopic::Events => ApiScope::EventsRead,
    }
}

/// The topics named, each allowed by its read scope, or every topic the principal may read.
fn topics(principal: &Principal, params: &Params) -> Result<Topics, Problem> {
    let named: Vec<StreamTopic> = params
        .list::<TopicName>("topics")?
        .into_iter()
        .map(|name| name.0)
        .collect();
    let wanted: Vec<StreamTopic> = if named.is_empty() {
        Topics::Both
            .list()
            .iter()
            .copied()
            .filter(|topic| principal.require(scope(*topic)).is_ok())
            .collect()
    } else {
        for topic in &named {
            principal.require(scope(*topic))?;
        }
        named
    };
    match (
        wanted.contains(&StreamTopic::Alerts),
        wanted.contains(&StreamTopic::Events),
    ) {
        (true, true) => Ok(Topics::Both),
        (true, false) => Ok(Topics::Alerts),
        (false, true) => Ok(Topics::Events),
        (false, false) => Err(Problem::ForbiddenScope),
    }
}

/// The `Last-Event-ID` a reconnecting client sends; empty counts as absent.
fn last_event_id(headers: &HeaderMap) -> Result<Option<StreamCursor>, Problem> {
    let Some(value) = headers.get("last-event-id") else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|_| invalid("", "Last-Event-ID is not a cursor this server handed out"))?;
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| invalid("", "Last-Event-ID is not a cursor this server handed out"))
}

/// Starts `feed` on its own task and answers with the body that drains its buffer, holding
/// `slot` until the body is dropped.
fn start<S>(ctx: &AppCtx<S>, feed: Feed, slot: Option<StreamSlot>) -> Response {
    let (frames, buffered) = mpsc::channel(BUFFER);
    let cut = Arc::new(AtomicBool::new(false));
    let out = Outbox {
        frames,
        last_frame: ctx.clock.now(),
        clock: Arc::clone(&ctx.clock),
        full_since: None,
    };
    tokio::spawn(feed.run(out, Arc::clone(&cut)));
    let outlet = Outlet {
        buffered,
        cut,
        failed: false,
        _slot: slot,
    };
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/event-stream"),
            (CACHE_CONTROL, "no-store"),
            (X_ACCEL_BUFFERING, "no"),
        ],
        Body::from_stream(outlet),
    )
        .into_response()
}

/// The response body: the frames the feed buffered, until the feed cuts the client off.
struct Outlet {
    buffered: mpsc::Receiver<Bytes>,
    /// Set by the feed when the buffer stayed full for [`DRAIN_TIMEOUT`].
    cut: Arc<AtomicBool>,
    /// The body has failed and ends.
    failed: bool,
    /// The key's stream slot, freed when the body is dropped.
    _slot: Option<StreamSlot>,
}

impl Stream for Outlet {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.failed {
            return Poll::Ready(None);
        }
        // Checked before the buffer: a cut client gets none of the frames still buffered, and
        // the failed body makes the server drop the connection.
        if self.cut.load(Ordering::Acquire) {
            self.failed = true;
            let error = io::Error::other("the client left its stream buffer full for 30 s");
            return Poll::Ready(Some(Err(error)));
        }
        self.buffered.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

/// One stream's reading side.
struct Feed {
    committed: Arc<dyn CommittedRead>,
    tenant: TenantId,
    query: StreamQuery,
    /// Where the next read starts; every row at or below it has been buffered or filtered out.
    cursor: StreamCursor,
}

/// One stream's sending side: the buffer, and the times keepalives and the cut-off count from.
struct Outbox {
    frames: mpsc::Sender<Bytes>,
    clock: Arc<dyn Clock>,
    /// When the latest frame was buffered; the keepalive counts from it.
    last_frame: UtcMillis,
    /// When the buffer became full, while it is.
    full_since: Option<UtcMillis>,
}

/// Why a stream ended.
enum End {
    /// The client went away.
    Gone,
    /// The buffer stayed full for [`DRAIN_TIMEOUT`].
    Slow,
    /// The writer stopped.
    WriterStopped,
    /// A read failed; the client resumes from its last cursor.
    Failed(StoreError),
}

impl Feed {
    async fn run(mut self, mut out: Outbox, cut: Arc<AtomicBool>) {
        let mut wakes = Wakes::new(self.committed.commits(), Arc::clone(&out.clock));
        let end = loop {
            if let Err(end) = self.catch_up(&mut out, &mut wakes).await {
                break end;
            }
            if let Err(end) = self.idle(&mut out, &mut wakes).await {
                break end;
            }
        };
        let tenant = self.tenant;
        match end {
            End::Gone | End::WriterStopped => tracing::debug!(%tenant, "stream: ended"),
            End::Slow => {
                // Set before the buffer's sender drops, which wakes the body to see it.
                cut.store(true, Ordering::Release);
                tracing::info!(%tenant, "stream: the client left its buffer full for 30 s; cut off");
            }
            End::Failed(error) => tracing::warn!(%tenant, %error, "stream: a read failed; ended"),
        }
    }

    /// Reads and buffers rows until no more are known to be committed.
    async fn catch_up(&mut self, out: &mut Outbox, wakes: &mut Wakes) -> Result<(), End> {
        loop {
            // A page may buffer no frame at all (every row filtered out), so the client's
            // leaving is checked here, not only when a frame is sent.
            if out.frames.is_closed() {
                return Err(End::Gone);
            }
            wakes.reading();
            // A read may take long (a busy store, a large filtered page): keepalives go on, and
            // a client that leaves meanwhile ends the stream at once.
            let page = {
                let mut read =
                    pin!(
                        self.committed
                            .read(self.tenant, &self.query, &self.cursor, PAGE)
                    );
                loop {
                    let keepalive_at = out.keepalive_at();
                    tokio::select! {
                        biased;
                        () = out.frames.closed() => return Err(End::Gone),
                        page = &mut read => break page.map_err(End::Failed)?,
                        () = out.clock.sleep_until(keepalive_at) => {
                            out.keepalive(self.cursor).await?;
                        }
                    }
                }
            };
            if let Some(gap) = &page.gap {
                out.send(gap_frame(gap)).await?;
            }
            for row in page.rows {
                let name = event_name(&row.row);
                if let Some(payload) = payload_or_log(row.row) {
                    out.send(frame(row.cursor, name, &payload.to_string()))
                        .await?;
                }
            }
            self.cursor = page.next;
            if !page.more {
                return Ok(());
            }
        }
    }

    /// Waits for a commit wake, sending keepalives while quiet and cutting the client off once
    /// the buffer has been full for [`DRAIN_TIMEOUT`].
    async fn idle(&mut self, out: &mut Outbox, wakes: &mut Wakes) -> Result<(), End> {
        loop {
            let keepalive_at = out.keepalive_at();
            let full = out.full_since.is_some();
            let cut_at = out
                .full_since
                .unwrap_or(out.last_frame)
                .saturating_add(DRAIN_TIMEOUT);
            tokio::select! {
                biased;
                () = out.frames.closed() => return Err(End::Gone),
                () = out.clock.sleep_until(cut_at), if full => return Err(End::Slow),
                // Drained: the permit goes back unused.
                room = async { out.frames.reserve().await.map(drop) }, if full => {
                    room.map_err(|_| End::Gone)?;
                    out.full_since = None;
                }
                woke = wakes.changed() => return woke.map_err(|_| End::WriterStopped),
                () = out.clock.sleep_until(keepalive_at) => out.keepalive(self.cursor).await?,
            }
        }
    }
}

impl Outbox {
    /// When a keepalive is due: [`KEEPALIVE`] after the latest frame.
    fn keepalive_at(&self) -> UtcMillis {
        self.last_frame.saturating_add(KEEPALIVE)
    }

    /// Buffers a keepalive carrying `cursor`.
    async fn keepalive(&mut self, cursor: StreamCursor) -> Result<(), End> {
        self.send(Bytes::from(format!(": keepalive\nid: {cursor}\n\n")))
            .await
    }

    /// Buffers `frame`, waiting for room until the buffer has been full for [`DRAIN_TIMEOUT`].
    async fn send(&mut self, frame: Bytes) -> Result<(), End> {
        let permit = match self.frames.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Closed(())) => return Err(End::Gone),
            Err(TrySendError::Full(())) => {
                let now = self.clock.now();
                let cut_at = self
                    .full_since
                    .get_or_insert(now)
                    .saturating_add(DRAIN_TIMEOUT);
                // The deadline first: room that appears only once it has passed came too late.
                tokio::select! {
                    biased;
                    () = self.clock.sleep_until(cut_at) => return Err(End::Slow),
                    permit = self.frames.reserve() => permit.map_err(|_| End::Gone)?,
                }
            }
        };
        permit.send(frame);
        let now = self.clock.now();
        self.last_frame = now;
        // There was room for this frame, so the buffer was drained since it was last full.
        self.full_since = (self.frames.capacity() == 0).then_some(now);
        Ok(())
    }
}

const fn event_name(row: &CommittedRow) -> &'static str {
    match row {
        CommittedRow::Event(_) => "event",
        CommittedRow::Transition(_) => "alert",
    }
}

/// The frame of a gap: its id is the cursor that knows of the prune.
fn gap_frame(gap: &Gap) -> Bytes {
    let topics: Vec<&str> = gap.topics.iter().map(|topic| topic.as_str()).collect();
    let data = json!({
        "topics": topics,
        "pruned_through": StreamCursor::after(gap.pruned_through).to_string(),
    });
    frame(gap.cursor, "gap", &data.to_string())
}

/// One SSE frame. `data` is compact JSON, so it is one line.
fn frame(id: StreamCursor, event: &str, data: &str) -> Bytes {
    Bytes::from(format!("id: {id}\nevent: {event}\ndata: {data}\n\n"))
}
