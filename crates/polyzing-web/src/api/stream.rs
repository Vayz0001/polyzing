//! `GET /v1/stream`: server-sent events of committed rows in commit order, resumable by cursor,
//! with `gap` events, keepalives and slow-client disconnects (A §7.6).
//!
//! Frames: `event: event` with an EventPayload and `event: alert` with an AlertPayload, each with
//! its cursor as `id:`; `event: gap` with `{"restart", "topics"}` when retention passed the
//! cursor, its `id:` the restart cursor; and a `: keepalive` comment after 15 s without a frame,
//! which carries the current cursor as `id:` so a filtered stream resumes past the rows it read.
//! The cursor is `Last-Event-ID`, else `?after=`, else the live tail. Topics need their read
//! scope; without `topics` the stream reads every topic the credential may.
//!
//! Each stream is one task that reads through `CommittedRead` (on connect, then at most once per
//! 100 ms on commit wakes) into a 256-frame buffer the response body drains. A client that leaves
//! the buffer full for 30 s has its stream ended: it gets what is buffered, then the response
//! ends, and it resumes with `Last-Event-ID`. The task also ends when the client goes or the
//! writer stops.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::convert::Infallible;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::stream;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::TenantId;
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::events::{EventFilter, StreamTopic};
use serde_json::json;
use tokio::sync::mpsc::{self, error::TrySendError};

use crate::api::reader::{
    CommittedRow, PageContent, Params, StreamCursor, StreamQuery, Topics, Wakes, invalid,
    payload_or_log,
};
use crate::ctx::{AppCtx, CommittedRead, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// Frames a stream buffers for its client (A §7.6).
pub const BUFFER: usize = 256;

/// How long a stream stays quiet before it sends a keepalive (A §7.6).
pub const KEEPALIVE: Duration = Duration::from_secs(15);

/// How long a full buffer may wait for its client before the stream ends (A §7.6).
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// The most rows one read of a stream takes: as many as the buffer holds.
const PAGE: NonZeroU32 = match NonZeroU32::new(256) {
    Some(page) => page,
    None => NonZeroU32::MIN,
};

/// Proxies such as nginx buffer responses unless told not to, which would hold frames back.
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

/// This module's route: `GET /v1/stream`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/stream", get(stream_handler::<S>))
}

async fn stream_handler<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    match open(&ctx, &principal, query.as_deref(), &headers) {
        Ok((query, cursor)) => start(Feed {
            committed: Arc::clone(&ctx.committed),
            last_frame: ctx.clock.now(),
            clock: Arc::clone(&ctx.clock),
            tenant: principal.tenant(),
            query,
            cursor,
        }),
        Err(problem) => problem.into_response(),
    }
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

/// Starts `feed` on its own task and answers with the body that drains its buffer.
fn start(feed: Feed) -> Response {
    let (frames, buffered) = mpsc::channel(BUFFER);
    tokio::spawn(feed.run(frames));
    let body = Body::from_stream(stream::unfold(buffered, |mut buffered| async move {
        let frame = buffered.recv().await?;
        Some((Ok::<_, Infallible>(frame), buffered))
    }));
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/event-stream"),
            (CACHE_CONTROL, "no-store"),
            (X_ACCEL_BUFFERING, "no"),
        ],
        body,
    )
        .into_response()
}

/// One stream's reading side.
struct Feed {
    committed: Arc<dyn CommittedRead>,
    clock: Arc<dyn Clock>,
    tenant: TenantId,
    query: StreamQuery,
    /// Where the next read starts; every row at or below it has been buffered or filtered out.
    cursor: StreamCursor,
    /// When the latest frame was buffered; the keepalive counts from it.
    last_frame: UtcMillis,
}

/// Why a stream ended.
enum End {
    /// The client went away.
    Gone,
    /// The client left the buffer full for [`DRAIN_TIMEOUT`].
    Slow,
    /// The writer stopped.
    WriterStopped,
    /// A read failed; the client resumes from its last cursor.
    Failed(StoreError),
}

impl Feed {
    async fn run(mut self, frames: mpsc::Sender<Bytes>) {
        let mut wakes = Wakes::new(self.committed.commits(), Arc::clone(&self.clock));
        let end = loop {
            if let Err(end) = self.catch_up(&frames, &mut wakes).await {
                break end;
            }
            if let Err(end) = self.idle(&frames, &mut wakes).await {
                break end;
            }
        };
        let tenant = self.tenant;
        match end {
            End::Gone | End::WriterStopped => tracing::debug!(%tenant, "stream: ended"),
            End::Slow => tracing::info!(
                %tenant,
                "stream: the client left its buffer full for 30 s; ended"
            ),
            End::Failed(error) => tracing::warn!(%tenant, %error, "stream: a read failed; ended"),
        }
    }

    /// Reads and buffers rows until no more are known to be committed.
    async fn catch_up(
        &mut self,
        frames: &mpsc::Sender<Bytes>,
        wakes: &mut Wakes,
    ) -> Result<(), End> {
        loop {
            wakes.reading();
            let page = self
                .committed
                .read(self.tenant, &self.query, &self.cursor, PAGE)
                .await
                .map_err(End::Failed)?;
            let more = match page.content {
                PageContent::Gap { topics } => {
                    let topics: Vec<&str> = topics.iter().map(|topic| topic.as_str()).collect();
                    let data = json!({"restart": page.next.to_string(), "topics": topics});
                    self.send(frames, frame(page.next, "gap", &data.to_string()))
                        .await?;
                    true
                }
                PageContent::Rows { rows, more } => {
                    for row in rows {
                        let (cursor, name) = (StreamCursor::after(row.seq()), event_name(&row));
                        if let Some(payload) = payload_or_log(row) {
                            self.send(frames, frame(cursor, name, &payload.to_string()))
                                .await?;
                        }
                    }
                    more
                }
            };
            self.cursor = page.next;
            if !more {
                return Ok(());
            }
        }
    }

    /// Waits for a commit wake, sending keepalives while quiet.
    async fn idle(&mut self, frames: &mpsc::Sender<Bytes>, wakes: &mut Wakes) -> Result<(), End> {
        loop {
            let keepalive_at = self.last_frame.saturating_add(KEEPALIVE);
            tokio::select! {
                biased;
                () = frames.closed() => return Err(End::Gone),
                woke = wakes.changed() => return woke.map_err(|_| End::WriterStopped),
                () = self.clock.sleep_until(keepalive_at) => {
                    let keepalive = format!(": keepalive\nid: {}\n\n", self.cursor);
                    self.send(frames, Bytes::from(keepalive)).await?;
                }
            }
        }
    }

    /// Buffers `frame`, waiting at most [`DRAIN_TIMEOUT`] for room.
    async fn send(&mut self, frames: &mpsc::Sender<Bytes>, frame: Bytes) -> Result<(), End> {
        let permit = match frames.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Closed(())) => return Err(End::Gone),
            Err(TrySendError::Full(())) => {
                let deadline = self.clock.now().saturating_add(DRAIN_TIMEOUT);
                // The deadline first: room that appears only once it has passed came too late.
                tokio::select! {
                    biased;
                    () = self.clock.sleep_until(deadline) => return Err(End::Slow),
                    permit = frames.reserve() => permit.map_err(|_| End::Gone)?,
                }
            }
        };
        permit.send(frame);
        self.last_frame = self.clock.now();
        Ok(())
    }
}

const fn event_name(row: &CommittedRow) -> &'static str {
    match row {
        CommittedRow::Event(_) => "event",
        CommittedRow::Transition(_) => "alert",
    }
}

/// One SSE frame. `data` is compact JSON, so it is one line.
fn frame(id: StreamCursor, event: &str, data: &str) -> Bytes {
    Bytes::from(format!("id: {id}\nevent: {event}\ndata: {data}\n\n"))
}
