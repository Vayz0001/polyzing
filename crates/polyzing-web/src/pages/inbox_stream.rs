//! The inbox's live rows: htmx SSE fragments from `CommittedRead` (A §9).
//!
//! `GET /inbox/stream` answers a browser session (the inbox page's `sse-connect`) with one
//! [`ROW_EVENT`] frame per committed alert transition that passes the inbox's filters: its `id:`
//! is the stream cursor after the row and its data is the row's HTML (`_alert_row.html`), one
//! `data:` line per line, which the htmx SSE extension puts at the top of the list. The cursor is
//! `Last-Event-ID`, else `?after=` (the page names where its list ends), else the live tail.
//!
//! Rows are read as `/v1/stream` reads them: through `CommittedRead`, on connect and then at most
//! once per 100 ms on commit wakes, so the high-water rule of `api::reader` holds here too. A
//! `: keepalive` comment carrying the cursor goes out after 15 quiet seconds. A client that leaves
//! ends its stream; one that leaves a frame unread for 30 s is dropped and reconnects. Session
//! streams are not counted against the 8 streams of an API key.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::convert::Infallible;
use std::num::NonZeroU32;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::TenantId;
use polyzing_store::alerts::TransitionRow;
use polyzing_store::error::StoreError;
use polyzing_store::events::EventFilter;
use tokio::sync::mpsc;

use super::inbox::{AlertRow, Filters, LiveRow, rule_names};
use crate::api::reader::{CommittedRow, Params, StreamCursor, StreamQuery, Topics, Wakes, invalid};
use crate::api::stream::{DRAIN_TIMEOUT, KEEPALIVE};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// The SSE event name of a live row, which the inbox list's `sse-swap` names.
pub const ROW_EVENT: &str = "inbox-row";

/// Frames buffered for the browser.
const BUFFER: usize = 64;

/// The most transitions one read takes.
const PAGE: NonZeroU32 = match NonZeroU32::new(100) {
    Some(page) => page,
    None => NonZeroU32::MIN,
};

/// Proxies such as nginx buffer responses unless told not to.
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

/// This module's route: `GET /inbox/stream`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/inbox/stream", get(stream::<S>))
}

async fn stream<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Err(problem) = principal.owner() {
        return problem.into_response();
    }
    let (filters, cursor) = match open(&ctx, query.as_deref(), &headers) {
        Ok(opened) => opened,
        Err(problem) => return problem.into_response(),
    };
    let query = StreamQuery {
        topics: Topics::Alerts,
        events: EventFilter::default(),
        rules: filters.rule.into_iter().collect(),
        min_severity: None,
    };
    let (frames, buffered) = mpsc::channel(BUFFER);
    let live = Live {
        ctx,
        tenant: principal.tenant(),
        filters,
        query,
        cursor,
    };
    tokio::spawn(live.run(frames));
    let body = futures_util::stream::unfold(buffered, |mut buffered| async move {
        buffered
            .recv()
            .await
            .map(|frame| (Ok::<_, Infallible>(frame), buffered))
    });
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/event-stream"),
            (CACHE_CONTROL, "no-store"),
            (X_ACCEL_BUFFERING, "no"),
        ],
        Body::from_stream(body),
    )
        .into_response()
}

/// The filters and the starting cursor of a request.
fn open<S>(
    ctx: &AppCtx<S>,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Result<(Filters, StreamCursor), Problem> {
    let names: Vec<&str> = Filters::NAMES.into_iter().chain(["after"]).collect();
    let params = Params::parse(query, &names)?;
    let filters = Filters::parse(&params)?;
    let not_ours = || invalid("", "Last-Event-ID is not a cursor this server handed out");
    let resumed = match headers.get("last-event-id").map(HeaderValue::to_str) {
        None | Some(Ok("")) => None,
        Some(Ok(text)) => Some(text.parse().map_err(|_| not_ours())?),
        Some(Err(_)) => return Err(not_ours()),
    };
    let cursor = match (resumed, params.after()?) {
        (Some(cursor), _) | (None, Some(cursor)) => cursor,
        (None, None) => StreamCursor::after(*ctx.committed.commits().borrow()),
    };
    Ok((filters, cursor))
}

/// One browser's live tail.
struct Live<S> {
    ctx: AppCtx<S>,
    tenant: TenantId,
    filters: Filters,
    query: StreamQuery,
    /// Every transition at or below it has been sent or filtered out.
    cursor: StreamCursor,
}

/// Why a live tail ended.
enum End {
    /// The browser left, or did not read for 30 s.
    Gone,
    /// The writer stopped.
    WriterStopped,
    /// A read failed; the browser reconnects from its last cursor.
    Failed(StoreError),
}

impl<S: WebStore> Live<S> {
    async fn run(mut self, frames: mpsc::Sender<Bytes>) {
        let clock = Arc::clone(&self.ctx.clock);
        let mut wakes = Wakes::new(self.ctx.committed.commits(), Arc::clone(&clock));
        let mut last_frame = clock.now();
        let end = loop {
            if let Err(end) = self.catch_up(&frames, &mut wakes, &mut last_frame).await {
                break end;
            }
            let woke = loop {
                let keepalive_at = last_frame.saturating_add(KEEPALIVE);
                tokio::select! {
                    biased;
                    () = frames.closed() => break Err(End::Gone),
                    woke = wakes.changed() => break woke.map_err(|_| End::WriterStopped),
                    () = clock.sleep_until(keepalive_at) => {
                        let keepalive = Bytes::from(format!(": keepalive\nid: {}\n\n", self.cursor));
                        if !send(&frames, clock.as_ref(), keepalive).await {
                            break Err(End::Gone);
                        }
                        last_frame = clock.now();
                    }
                }
            };
            if let Err(end) = woke {
                break end;
            }
        };
        let tenant = self.tenant;
        match end {
            End::Gone | End::WriterStopped => tracing::debug!(%tenant, "inbox stream: ended"),
            End::Failed(error) => {
                tracing::warn!(%tenant, %error, "inbox stream: a read failed; ended");
            }
        }
    }

    /// Sends a frame for every committed transition after the cursor that passes the filters.
    async fn catch_up(
        &mut self,
        frames: &mpsc::Sender<Bytes>,
        wakes: &mut Wakes,
        last_frame: &mut UtcMillis,
    ) -> Result<(), End> {
        loop {
            wakes.reading();
            let read = self
                .ctx
                .committed
                .read(self.tenant, &self.query, &self.cursor, PAGE);
            let page = tokio::select! {
                biased;
                () = frames.closed() => return Err(End::Gone),
                page = read => page.map_err(End::Failed)?,
            };
            for row in page.rows {
                let CommittedRow::Transition(transition) = row.row else {
                    continue;
                };
                if let Some(html) = self.fragment(&transition).await.map_err(End::Failed)? {
                    if !send(frames, self.ctx.clock.as_ref(), frame(row.cursor, &html)).await {
                        return Err(End::Gone);
                    }
                    *last_frame = self.ctx.clock.now();
                }
            }
            self.cursor = page.next;
            if !page.more {
                return Ok(());
            }
        }
    }

    /// The row of the transition's alert as it stands now, or `None` when the filters leave it
    /// out or the alert is gone.
    async fn fragment(&self, transition: &TransitionRow) -> Result<Option<String>, StoreError> {
        let tenant = self.tenant;
        let alert = transition.transition.alert_id;
        let (detail, rule) = tokio::try_join!(
            self.ctx.store.alert(tenant, alert),
            self.ctx.store.rule(tenant, transition.transition.rule_id),
        )?;
        let Some(detail) = detail.filter(|detail| self.filters.admits(&detail.summary)) else {
            return Ok(None);
        };
        let names = rule_names(rule.as_slice());
        let row = AlertRow::new(&detail, &names);
        match (LiveRow {
            row: &row,
            live: true,
        })
        .render()
        {
            Ok(html) => Ok(Some(html)),
            Err(error) => {
                tracing::error!(%error, "inbox stream: a row could not be rendered; skipped");
                Ok(None)
            }
        }
    }
}

/// Buffers `frame`, or gives up when the browser has left or not read for [`DRAIN_TIMEOUT`].
async fn send(frames: &mpsc::Sender<Bytes>, clock: &dyn Clock, frame: Bytes) -> bool {
    let deadline = clock.now().saturating_add(DRAIN_TIMEOUT);
    tokio::select! {
        biased;
        sent = frames.send(frame) => sent.is_ok(),
        () = clock.sleep_until(deadline) => false,
    }
}

/// One [`ROW_EVENT`] frame: every line of `html` is a `data:` line. CR and LF both end an SSE
/// line, so each is a line break here and no line of the fragment can end the frame early.
fn frame(id: StreamCursor, html: &str) -> Bytes {
    let mut text = format!("id: {id}\nevent: {ROW_EVENT}\n");
    for line in html.split(['\r', '\n']) {
        text.push_str("data: ");
        text.push_str(line);
        text.push('\n');
    }
    text.push('\n');
    Bytes::from(text)
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::Seq;

    use super::*;

    #[test]
    fn every_line_of_the_fragment_is_a_data_line() {
        let cursor = StreamCursor::after(Seq::new(7).unwrap());
        let frame = String::from_utf8(frame(cursor, "<li>\r\n  a\rb\n</li>").to_vec()).unwrap();
        assert_eq!(
            frame,
            "id: c1_0000000000000007\nevent: inbox-row\ndata: <li>\ndata: \ndata:   a\n\
             data: b\ndata: </li>\n\n"
        );
    }
}
