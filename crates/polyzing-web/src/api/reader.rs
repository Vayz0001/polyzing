//! `CommittedReader`: committed rows after a `seq` cursor, wakes coalesced to one read per stream
//! per 100 ms, and gaps when a cursor is below a requested topic's `pruned_through_seq` (A §7.6),
//! behind `crate::ctx::CommittedRead`; and the query, cursor and page handling that the stream
//! and the pull endpoints share.
//!
//! A read takes the writer's high-water `seq` first, then each requested topic's rows after the
//! cursor, then the topics' retention marks. Rows above the high-water mark are dropped, and the
//! cursor advances only to the lowest of that mark and the last `seq` of any topic that returned
//! a full page, so a row committed between the reads of the two topics is never skipped
//! (`EventStore::events_after`).
//!
//! A gap never skips a row: rows that outlived a prune (A §10.4) and the other topic's rows are
//! read as usual, and the gap only says that rows of the named topics up to their mark may be
//! missing. The cursor remembers each topic's mark, so each prune is reported once.
//!
//! Frozen by U00b3: the names `StreamQuery`, `StreamCursor` and `StreamPage`, which
//! `CommittedRead`'s signature uses.

use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::{BoxFuture, try_join, try_join_all};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::json::{JsonError, alert_v1};
use polyzing_core::ids::{RuleId, Seq, TenantId};
use polyzing_core::seams::EngineUnavailable;
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertFilter, AlertStore, TransitionRow};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    BadCursor, EventFilter, EventStore, SeqCursor, StoredEvent, StreamTopic,
};
use serde_json::{Map, Value};
use tokio::sync::watch;

use crate::ctx::CommittedRead;
use crate::problem::{FieldError, Problem, about_blank};

/// The shortest time between a stream's last read and a read a commit wakes it for (A §7.6).
pub const WAKE_INTERVAL: Duration = Duration::from_millis(100);

/// The topics a read covers (A §7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Topics {
    /// Alert transitions.
    Alerts,
    /// Connector and system events.
    Events,
    /// Both, merged in `seq` order.
    Both,
}

impl Topics {
    /// The topics, alerts first.
    #[must_use]
    pub const fn list(self) -> &'static [StreamTopic] {
        match self {
            Self::Alerts => &[StreamTopic::Alerts],
            Self::Events => &[StreamTopic::Events],
            Self::Both => &[StreamTopic::Alerts, StreamTopic::Events],
        }
    }

    /// Whether `topic` is one of them.
    #[must_use]
    pub fn includes(self, topic: StreamTopic) -> bool {
        self.list().contains(&topic)
    }
}

/// What a stream or pull reads: the topics (alerts, events or both) and the filters by kind,
/// source, rule and minimum severity (A §7.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamQuery {
    /// The topics read.
    pub topics: Topics,
    /// Kinds and sources. They select events and leave transitions alone.
    pub events: EventFilter,
    /// Rules. They select transitions and leave events alone; empty selects every rule.
    pub rules: Vec<RuleId>,
    /// The lowest severity read, of events and transitions alike.
    pub min_severity: Option<Severity>,
}

/// An opaque cursor: the SSE `id:`, `Last-Event-ID` and `?after=`, encoding a `seq` (A §7.6).
/// Rows after it have a greater `seq`.
///
/// It also carries, per topic, the retention mark its holder has been told about while that
/// mark is above its `seq`: a read reports a topic's gap only for a mark of that topic above both,
/// so a client paging through rows that outlived a prune (A §10.4) hears of each prune once.
/// Its text is [`SeqCursor`]'s, `c1_` and 16 hex digits, when it carries no mark, and `c2_` and
/// 48 lowercase hex digits (the `seq`, then the alerts' and the events' marks, 0 for none) when it
/// does. One cursor has one text form, of a fixed length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StreamCursor {
    seq: Seq,
    /// The alerts' mark its holder knows of, kept only while above `seq`; [`Seq::ZERO`] otherwise.
    alerts: Seq,
    /// The events' mark, as `alerts`.
    events: Seq,
}

impl StreamCursor {
    /// The cursor before every row.
    pub const START: Self = Self::after(Seq::ZERO);

    const MARKED_PREFIX: &'static str = "c2_";

    /// Hex digits of one number in the marked form.
    const DIGITS: usize = 16;

    /// The cursor after `seq`.
    #[must_use]
    pub const fn after(seq: Seq) -> Self {
        Self {
            seq,
            alerts: Seq::ZERO,
            events: Seq::ZERO,
        }
    }

    /// The cursor after `seq` whose holder knows the marks this one knows.
    #[must_use]
    pub fn at(self, seq: Seq) -> Self {
        Self::normalized(seq, self.alerts, self.events)
    }

    /// This cursor, its holder also knowing of `topic`'s mark `mark`.
    #[must_use]
    pub fn knowing(self, topic: StreamTopic, mark: Seq) -> Self {
        match topic {
            StreamTopic::Alerts => Self::normalized(self.seq, self.alerts.max(mark), self.events),
            StreamTopic::Events => Self::normalized(self.seq, self.alerts, self.events.max(mark)),
        }
    }

    /// The `seq` rows after this cursor are above.
    #[must_use]
    pub const fn seq(self) -> Seq {
        self.seq
    }

    /// The highest of `topic`'s marks its holder knows of, or its `seq` when that is higher: a
    /// mark of `topic` at or below it is no news.
    #[must_use]
    pub fn known_pruned(self, topic: StreamTopic) -> Seq {
        let known = match topic {
            StreamTopic::Alerts => self.alerts,
            StreamTopic::Events => self.events,
        };
        self.seq.max(known)
    }

    fn normalized(seq: Seq, alerts: Seq, events: Seq) -> Self {
        let above = |mark: Seq| if mark > seq { mark } else { Seq::ZERO };
        Self {
            seq,
            alerts: above(alerts),
            events: above(events),
        }
    }
}

impl fmt::Display for StreamCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.alerts == Seq::ZERO && self.events == Seq::ZERO {
            return SeqCursor::after(self.seq).fmt(f);
        }
        write!(
            f,
            "{}{:016x}{:016x}{:016x}",
            Self::MARKED_PREFIX,
            self.seq.get(),
            self.alerts.get(),
            self.events.get()
        )
    }
}

impl FromStr for StreamCursor {
    type Err = BadCursor;

    fn from_str(text: &str) -> Result<Self, BadCursor> {
        let Some(digits) = text.strip_prefix(Self::MARKED_PREFIX) else {
            return text
                .parse()
                .map(|cursor: SeqCursor| Self::after(cursor.seq()));
        };
        // Length and alphabet first, so no number is parsed out of text of any other size.
        let canonical = digits.len() == 3 * Self::DIGITS
            && digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !canonical {
            return Err(BadCursor);
        }
        let number = |index: usize| {
            digits
                .get(index * Self::DIGITS..(index + 1) * Self::DIGITS)
                .and_then(|hex| i64::from_str_radix(hex, 16).ok())
                .and_then(Seq::new)
                .ok_or(BadCursor)
        };
        let (seq, alerts, events) = (number(0)?, number(1)?, number(2)?);
        let cursor = Self::normalized(seq, alerts, events);
        // One text form: every mark is above the seq or 0, and one of them is above it.
        if cursor.alerts != alerts || cursor.events != events || cursor == Self::after(seq) {
            return Err(BadCursor);
        }
        Ok(cursor)
    }
}

/// One read: every retained row after the cursor that the query selects, up to `next`, in `seq`
/// order, and the gap when a requested topic's retention passed the cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamPage {
    /// Where the next read starts: past the rows returned and any the filters skipped.
    pub next: StreamCursor,
    /// The rows, each with the cursor after it.
    pub rows: Vec<PageRow>,
    /// More rows are known to follow `next` already: read again without waiting for a commit.
    pub more: bool,
    /// Requested topics whose retention marks passed the cursor, which its holder had not heard
    /// of. The rows still include every row of theirs that outlived the prune.
    pub gap: Option<Gap>,
}

/// A row of a page with the cursor after it: what a client resumes from once it has the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageRow {
    /// The cursor after the row.
    pub cursor: StreamCursor,
    /// The row.
    pub row: CommittedRow,
}

/// Rows of these topics after the cursor, up to `pruned_through`, may have been pruned before
/// they were read (A §7.6, §10.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    /// The read's cursor, now knowing of these topics' marks: a client that resumes from it is
    /// not told of them again.
    pub cursor: StreamCursor,
    /// The topics whose marks passed the cursor.
    pub topics: Vec<StreamTopic>,
    /// The highest of their marks.
    pub pruned_through: Seq,
}

/// A committed row of either topic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommittedRow {
    /// A connector or system event.
    Event(StoredEvent),
    /// An alert transition.
    Transition(TransitionRow),
}

impl CommittedRow {
    /// Its commit order.
    #[must_use]
    pub const fn seq(&self) -> Seq {
        match self {
            Self::Event(event) => event.seq,
            Self::Transition(row) => row.seq,
        }
    }

    /// Its topic.
    #[must_use]
    pub const fn topic(&self) -> StreamTopic {
        match self {
            Self::Event(_) => StreamTopic::Events,
            Self::Transition(_) => StreamTopic::Alerts,
        }
    }

    const fn severity(&self) -> Severity {
        match self {
            Self::Event(event) => event.severity,
            Self::Transition(row) => row.transition.severity,
        }
    }

    /// The row as the API sends it: an event's `polyzing.event/v1` payload as committed, or a
    /// transition's `polyzing.alert/v1` payload, which never includes the event here.
    ///
    /// # Errors
    ///
    /// [`JsonError::TimeOutOfRange`] for a transition time RFC 3339 cannot write.
    pub fn into_payload(self) -> Result<Value, JsonError> {
        match self {
            Self::Event(event) => Ok(event.payload),
            Self::Transition(row) => alert_v1(&row.transition, None),
        }
    }
}

/// [`CommittedRead`] over a store and the writer's high-water `seq`.
#[derive(Debug)]
pub struct CommittedReader<S> {
    store: Arc<S>,
    commits: watch::Receiver<Seq>,
}

impl<S> CommittedReader<S> {
    /// A reader of `store`; `commits` is the writer's high-water mark, which changes after each
    /// commit and closes once the writer has stopped.
    #[must_use]
    pub const fn new(store: Arc<S>, commits: watch::Receiver<Seq>) -> Self {
        Self { store, commits }
    }
}

impl<S: EventStore + AlertStore + 'static> CommittedRead for CommittedReader<S> {
    fn commits(&self) -> watch::Receiver<Seq> {
        let mut commits = self.commits.clone();
        commits.mark_unchanged();
        commits
    }

    fn read<'a>(
        &'a self,
        tenant: TenantId,
        query: &'a StreamQuery,
        after: &'a StreamCursor,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<StreamPage>> {
        let high = *self.commits.borrow();
        Box::pin(read_page(
            self.store.as_ref(),
            high,
            tenant,
            query,
            *after,
            limit,
        ))
    }
}

async fn read_page<S: EventStore + AlertStore>(
    store: &S,
    high: Seq,
    tenant: TenantId,
    query: &StreamQuery,
    after: StreamCursor,
    limit: NonZeroU32,
) -> StoreResult<StreamPage> {
    let from = after.seq();
    let alerts = AlertFilter {
        rules: query.rules.clone(),
        min_severity: query.min_severity,
        ..AlertFilter::default()
    };
    let events = async {
        if query.topics.includes(StreamTopic::Events) {
            store.events_after(tenant, from, &query.events, limit).await
        } else {
            Ok(Vec::new())
        }
    };
    let transitions = async {
        if query.topics.includes(StreamTopic::Alerts) {
            store.transitions_after(tenant, from, &alerts, limit).await
        } else {
            Ok(Vec::new())
        }
    };
    let (events, transitions) = try_join(events, transitions).await?;
    // The marks are read after the rows: a prune that committed before the rows were read shows
    // in its mark, so a cursor below pruned rows is never answered as if nothing were missing.
    let marks = try_join_all(query.topics.list().iter().map(|&topic| async move {
        let mark = store.pruned_through(tenant, topic).await?;
        let news = mark.filter(|mark| *mark > after.known_pruned(topic));
        Ok::<_, StoreError>(news.map(|mark| (topic, mark)))
    }))
    .await?;
    let passed: Vec<(StreamTopic, Seq)> = marks.into_iter().flatten().collect();
    let known = passed
        .iter()
        .fold(after, |cursor, (topic, mark)| cursor.knowing(*topic, *mark));
    let gap = passed
        .iter()
        .map(|(_, mark)| *mark)
        .max()
        .map(|pruned_through| Gap {
            cursor: known,
            topics: passed.iter().map(|(topic, _)| *topic).collect(),
            pruned_through,
        });
    let mut page = merge(
        after,
        high,
        limit,
        events,
        transitions,
        query.min_severity,
        known,
    );
    page.gap = gap;
    Ok(page)
}

/// Merges two topics' reads into one page, following the high-water rule of the module doc;
/// the page's cursors carry the marks `known` knows of.
fn merge(
    after: StreamCursor,
    high: Seq,
    limit: NonZeroU32,
    events: Vec<StoredEvent>,
    transitions: Vec<TransitionRow>,
    min_severity: Option<Severity>,
    known: StreamCursor,
) -> StreamPage {
    let cap = usize::try_from(limit.get()).unwrap_or(usize::MAX);
    let full_last = |len: usize, last: Option<Seq>| last.filter(|_| len >= cap);
    let boundary = [
        Some(high),
        full_last(events.len(), events.last().map(|event| event.seq)),
        full_last(transitions.len(), transitions.last().map(|row| row.seq)),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(high);
    let mut rows: Vec<CommittedRow> = events
        .into_iter()
        .map(CommittedRow::Event)
        .chain(transitions.into_iter().map(CommittedRow::Transition))
        .filter(|row| row.seq() <= boundary)
        .filter(|row| min_severity.is_none_or(|lowest| row.severity() >= lowest))
        .collect();
    rows.sort_unstable_by_key(CommittedRow::seq);
    let truncated = rows.len() > cap;
    rows.truncate(cap);
    let next = match rows.last() {
        Some(last) if truncated => last.seq(),
        _ => boundary.max(after.seq()),
    };
    StreamPage {
        next: known.at(next),
        rows: rows
            .into_iter()
            .map(|row| PageRow {
                cursor: known.at(row.seq()),
                row,
            })
            .collect(),
        more: truncated || boundary < high,
        gap: None,
    }
}

/// The writer has stopped, so no commit will wake a stream again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the writer has stopped")]
pub struct WriterStopped;

/// A stream's wakes: a commit after its last read, at most one per [`WAKE_INTERVAL`] after that
/// read, so a burst of commits costs a stream one read (A §7.6).
#[derive(Debug)]
pub struct Wakes {
    commits: watch::Receiver<Seq>,
    clock: Arc<dyn Clock>,
    last_read: UtcMillis,
    /// A commit arrived after the last read. Kept when [`Wakes::changed`] is cancelled while it
    /// waits out the interval, so the commit still wakes the next call.
    pending: bool,
}

impl Wakes {
    /// The wakes of `commits` (`CommittedRead::commits`), timed on `clock`.
    #[must_use]
    pub fn new(commits: watch::Receiver<Seq>, clock: Arc<dyn Clock>) -> Self {
        let last_read = clock.now();
        Self {
            commits,
            clock,
            last_read,
            pending: false,
        }
    }

    /// Call right before each read: only commits from now on wake the next
    /// [`Wakes::changed`], and the interval counts from now.
    pub fn reading(&mut self) {
        self.commits.mark_unchanged();
        self.pending = false;
        self.last_read = self.clock.now();
    }

    /// Resolves once a commit arrived after the last read and [`WAKE_INTERVAL`] has passed
    /// since that read. Cancel-safe.
    ///
    /// # Errors
    ///
    /// [`WriterStopped`] once the writer has stopped.
    pub async fn changed(&mut self) -> Result<(), WriterStopped> {
        if !self.pending {
            self.commits.changed().await.map_err(|_| WriterStopped)?;
            self.pending = true;
        }
        let earliest = self.last_read.saturating_add(WAKE_INTERVAL);
        if self.clock.now() < earliest {
            self.clock.sleep_until(earliest).await;
        }
        Ok(())
    }
}

// --- Shared by the stream and the pull endpoints ------------------------------------------------

/// The most rows a pull returns when the request names no `limit`.
pub(crate) const DEFAULT_LIMIT: NonZeroU32 = match NonZeroU32::new(100) {
    Some(limit) => limit,
    None => NonZeroU32::MIN,
};

/// The largest `limit` a pull accepts.
const MAX_LIMIT: u32 = 1_000;

/// The most values one list parameter (`kinds`, `sources`, `rules`) takes.
const MAX_LIST: usize = 100;

/// Why a stream or pull request failed.
#[derive(Debug)]
pub(crate) enum ApiError {
    /// A problem of A §8.4.
    Problem(Problem),
    /// A problem with a detail for the client.
    Explained(Problem, &'static str),
    /// No such object for this tenant: `about:blank` 404.
    NotFound,
    /// The store failed.
    Store(StoreError),
    /// The engine did not take a request.
    Engine(EngineUnavailable),
    /// A stored value could not be written as JSON.
    Unwritable(JsonError),
}

impl From<Problem> for ApiError {
    fn from(problem: Problem) -> Self {
        Self::Problem(problem)
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::NotFound,
            error => Self::Store(error),
        }
    }
}

impl From<JsonError> for ApiError {
    fn from(error: JsonError) -> Self {
        Self::Unwritable(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let retry_soon = Problem::Unavailable {
            retry_after: Some(Duration::from_secs(1)),
        };
        match self {
            Self::Problem(problem) => problem.into_response(),
            Self::Explained(problem, detail) => problem.response(Some(detail)),
            Self::NotFound => about_blank(StatusCode::NOT_FOUND, None),
            Self::Store(error) => {
                tracing::warn!(%error, "api: a store call failed");
                retry_soon.into_response()
            }
            Self::Engine(error) => {
                tracing::warn!(%error, "api: the engine did not take a request");
                retry_soon.response(Some("The engine is busy or stopping; retry."))
            }
            Self::Unwritable(error) => {
                tracing::error!(%error, "api: a stored value could not be written as JSON");
                about_blank(StatusCode::INTERNAL_SERVER_ERROR, None)
            }
        }
    }
}

/// What a request with an API key in its URL is told. The key is never echoed.
const KEY_IN_URL: &str = "API keys go only in the Authorization header, never in a URL: \
                          treat this key as exposed and revoke it";

/// A request's query parameters: decoded, each named once, each one the endpoint knows.
#[derive(Debug)]
pub(crate) struct Params {
    pairs: Vec<(String, String)>,
}

impl Params {
    /// Parses `query`, the raw query string, allowing the names in `allowed`.
    ///
    /// # Errors
    ///
    /// `/validation` for an unknown or repeated name, or a name or value that holds an API key
    /// (keys never travel in URLs, A §7.6).
    pub(crate) fn parse(query: Option<&str>, allowed: &[&str]) -> Result<Self, Problem> {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            if holds_key(&name) || holds_key(&value) {
                return Err(invalid("", KEY_IN_URL));
            }
            if !allowed.contains(&name.as_ref()) {
                return Err(invalid(&name, "unknown parameter"));
            }
            if pairs.iter().any(|(seen, _)| *seen == name) {
                return Err(invalid(&name, "given more than once"));
            }
            pairs.push((name.into_owned(), value.into_owned()));
        }
        Ok(Self { pairs })
    }

    /// The value of `name`; an empty value counts as absent, so `?kinds=` selects everything.
    fn value(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(seen, value)| seen == name && !value.is_empty())
            .map(|(_, value)| value.as_str())
    }

    /// The parsed value of `name`, if given.
    pub(crate) fn one<T>(&self, name: &str) -> Result<Option<T>, Problem>
    where
        T: FromStr,
        T::Err: fmt::Display,
    {
        self.value(name)
            .map(|text| text.parse().map_err(|error| invalid(name, error)))
            .transpose()
    }

    /// The comma-separated values of `name`, parsed; empty when not given.
    pub(crate) fn list<T>(&self, name: &str) -> Result<Vec<T>, Problem>
    where
        T: FromStr,
        T::Err: fmt::Display,
    {
        let Some(text) = self.value(name) else {
            return Ok(Vec::new());
        };
        let values: Vec<&str> = text.split(',').collect();
        if values.len() > MAX_LIST {
            return Err(invalid(name, format_args!("at most {MAX_LIST} values")));
        }
        values
            .into_iter()
            .map(|value| value.parse().map_err(|error| invalid(name, error)))
            .collect()
    }

    /// `after`, the cursor rows are read after.
    pub(crate) fn after(&self) -> Result<Option<StreamCursor>, Problem> {
        self.one("after")
    }

    /// `limit`: 1 to 1,000, [`DEFAULT_LIMIT`] when not given.
    pub(crate) fn limit(&self) -> Result<NonZeroU32, Problem> {
        let Some(limit) = self.one::<u32>("limit")? else {
            return Ok(DEFAULT_LIMIT);
        };
        NonZeroU32::new(limit)
            .filter(|limit| limit.get() <= MAX_LIMIT)
            .ok_or_else(|| invalid("limit", format_args!("from 1 to {MAX_LIMIT}")))
    }
}

/// Characters of an API key after `pzk_`: the key id's base32, then `_`, then the secret's
/// unpadded base64url (`polyzing_core::crypto::ApiKey`, A §8.3).
const KEY_ID_CHARS: usize = 16;
const KEY_SECRET_CHARS: usize = 43;

/// Whether `text` holds an API key's shape: `pzk_` (in any case), 16 base32 characters, `_` and
/// 43 base64url characters. Text that merely contains `pzk_`, such as a kind, is no key.
fn holds_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    let base32 = |byte: &u8| byte.is_ascii_alphabetic() || (b'2'..=b'7').contains(byte);
    let base64url = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    (0..bytes.len()).any(|start| {
        let Some(rest) = bytes
            .get(start..)
            .filter(|rest| {
                rest.get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"pzk_"))
            })
            .and_then(|rest| rest.get(4..))
        else {
            return false;
        };
        rest.get(..KEY_ID_CHARS)
            .is_some_and(|id| id.iter().all(base32))
            && rest.get(KEY_ID_CHARS) == Some(&b'_')
            && rest
                .get(KEY_ID_CHARS + 1..KEY_ID_CHARS + 1 + KEY_SECRET_CHARS)
                .is_some_and(|secret| secret.iter().all(base64url))
    })
}

/// `/validation` for the parameter `name` (the whole request when empty): the pointer treats
/// the query as an object of its parameters.
pub(crate) fn invalid(name: &str, detail: impl fmt::Display) -> Problem {
    let pointer = if name.is_empty() {
        String::new()
    } else {
        format!("/{}", name.replace('~', "~0").replace('/', "~1"))
    };
    Problem::Validation(vec![FieldError {
        pointer,
        detail: detail.to_string(),
    }])
}

/// A pull's page: from `after`, or from the oldest retained row when the request named no
/// cursor. A first pull asked for every retained row, so it has missed nothing and is told of
/// no gap; its cursors still carry the marks, so later pages report only newer prunes.
pub(crate) async fn pull(
    committed: &dyn CommittedRead,
    tenant: TenantId,
    query: &StreamQuery,
    after: Option<StreamCursor>,
    limit: NonZeroU32,
) -> StoreResult<StreamPage> {
    let mut page = committed
        .read(tenant, query, &after.unwrap_or(StreamCursor::START), limit)
        .await?;
    if after.is_none() {
        page.gap = None;
    }
    Ok(page)
}

/// A pull's JSON body: the payloads under `key`, then `next`, `more` and `gap`.
pub(crate) fn page_json(key: &str, page: StreamPage) -> Value {
    let items = page
        .rows
        .into_iter()
        .filter_map(|row| payload_or_log(row.row))
        .collect();
    let mut body = Map::new();
    body.insert(key.to_owned(), Value::Array(items));
    body.insert("next".to_owned(), page.next.to_string().into());
    body.insert("more".to_owned(), page.more.into());
    body.insert("gap".to_owned(), page.gap.is_some().into());
    Value::Object(body)
}

/// The row's payload, or `None` with an error logged: one row that cannot be written (a time
/// outside the years 0000 to 9999, which the engine never commits) must not stop a cursor for
/// good.
pub(crate) fn payload_or_log(row: CommittedRow) -> Option<Value> {
    let seq = row.seq().get();
    match row.into_payload() {
        Ok(payload) => Some(payload),
        Err(error) => {
            tracing::error!(%seq, %error, "api: a committed row could not be written; skipped");
            None
        }
    }
}
