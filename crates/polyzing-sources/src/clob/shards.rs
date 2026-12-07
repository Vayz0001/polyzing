//! Book shards of at most 300 tokens, each a task that reads its socket, keeps books and detectors
//! and offers edges without awaiting the engine, coalescing per `(rule_version, group)` (A §3.6).
//!
//! A shard task owns one socket at a time, its tokens' [`Book`]s and a detector [`Registry`]. Book
//! frames never leave the task. The net crate's [`Reader`] stamps frames on receipt and never waits
//! for the shard; a writer task sends what the shard queues, each send bounded by
//! [`SEND_TIMEOUT`]; REST snapshots run in tasks of their own. So the read loop never awaits the
//! engine, the network or the budget: it waits only for the next thing to do.
//!
//! Liveness: every [`PING_EVERY`] the shard sends `PING`, and a `PONG` must follow within
//! [`PONG_WITHIN`]. A `PONG` counts by the time the reader received it, not when the shard got to it:
//! when the deadline passes while received frames still wait in the reader's buffer, the shard
//! reads on, and gives up once the buffer is drained, or a frame received after the deadline is
//! read, without a `PONG` received in time. A burst of frames therefore never trips it, and a
//! silent socket does, however much other traffic it carries. A `PING`'s window opens when its
//! write completes, so a slow write never shortens it, and a `PONG` received earlier answers an
//! earlier `PING`. A close (1006, 1013 or any other),
//! a read error, a failed send and a lost frame ([`ReaderEvent::Overflow`]) all end the socket;
//! the shard reconnects after a full-jitter backoff, and every book starts a new epoch, which
//! clears its windows (A §3.6, §3.11).
//!
//! Edges go to the edges lane with [`EdgeSink::try_send`]. While it is full the shard keeps the
//! latest edge per `(rule, rule_version, group)` in first-refused order, counts the ones it replaced,
//! and offers the kept ones when [`EdgeSink::ready`] completes, connected or not. Each edge carries
//! its incident number, so an open, clear, open coalesced to its last open still clears the first
//! alert (A §3.6).
//!
//! Each applied frame is observed at its server time, or local time when that is more than 5 s
//! off ([`observation_time`]). Every [`SWEEP_EVERY`] the shard observes again, at local time, the synced
//! books no frame touched since, so a quiet token's windows move on and an open incident can
//! clear; and it queues REST snapshots for quiet tokens and for books a mismatch left desynced.
//! A REST answer for a socket that has since ended is dropped: its book belongs to the old epoch.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use polyzing_core::book::{Book, ChangeOutcome, Origin, PriceChange, Snapshot, SnapshotOutcome};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::detect::registry::{RegisterError, Registration, Registry};
use polyzing_core::detect::window::observation_time;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::kinds::{GroupKey, SignalEdge};
use polyzing_core::ids::{ConditionId, RuleId, RuleVersion, TokenId};
use polyzing_core::seams::{EdgeRefused, EdgeSink, EngineStopped};
use polyzing_net::backoff::{Backoff, CONNECT};
use polyzing_net::ws::{
    Frame, Reader, ReaderEvent, ReaderLimits, WsConnector, WsError, WsStream, connect_with_retry,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use url::Url;

use super::MarketHint;
use super::resnapshot::{QUIET_AFTER, Queue, RETRY_AFTER, ResnapshotError, Resnapshots, RestBook};
use super::ws::{
    self, ENDPOINT, MarketEvent, PING, PING_EVERY, PONG_WITHIN, Parsed, initial, parse_frame,
};
use crate::data_api::types::ParseNotes;

/// How long one send on a socket may take before the socket counts as broken.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// How often a shard observes quiet books again and looks for books to snapshot over REST.
pub const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// How long a lifecycle hint is remembered, so the same hint again is coalesced.
pub const HINT_MEMORY: Duration = Duration::from_secs(10 * 60);

/// The most hints remembered; past it the oldest are forgotten.
const MAX_REMEMBERED_HINTS: usize = 10_000;

/// The frames a shard's reader holds: room for a burst of thousands while the shard catches up.
const READER_FRAMES: NonZeroUsize = NonZeroUsize::MIN.saturating_add((1 << 14) - 1);

/// What a shard has done since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShardStats {
    /// Sockets connected.
    pub connects: u64,
    /// Sockets that ended: closed, failed, lost frames or went silent.
    pub disconnects: u64,
    /// Sockets given up because no `PONG` came.
    pub silent: u64,
    /// Frames the reader received, read or not yet.
    pub received: u64,
    /// `PONG`s received in time.
    pub pongs: u64,
    /// `PONG`s received in time but read after their deadline had passed, behind other frames.
    pub pongs_after_deadline: u64,
    /// Text frames read.
    pub frames: u64,
    /// Frames and events that did not parse.
    pub rejected: u64,
    /// Frames the reader dropped because the shard fell behind.
    pub lost: u64,
    /// Best-level mismatches seen.
    pub mismatches: u64,
    /// REST requests started.
    pub rest_requests: u64,
    /// REST answers dropped because the socket they were asked for had ended.
    pub rest_discarded: u64,
    /// Edges the edges lane took.
    pub edges_sent: u64,
    /// Edges replaced by a newer one of the same rule version and group while the lane was full.
    pub edges_coalesced: u64,
    /// Edges dropped because the engine stopped.
    pub edges_dropped: u64,
    /// Lifecycle hints sent.
    pub hints_sent: u64,
    /// Lifecycle hints coalesced with an earlier one for the same condition.
    pub hints_coalesced: u64,
}

impl ShardStats {
    /// The sums of `self` and `other`.
    #[must_use]
    pub const fn plus(self, other: Self) -> Self {
        Self {
            connects: self.connects.saturating_add(other.connects),
            disconnects: self.disconnects.saturating_add(other.disconnects),
            silent: self.silent.saturating_add(other.silent),
            received: self.received.saturating_add(other.received),
            pongs: self.pongs.saturating_add(other.pongs),
            pongs_after_deadline: self
                .pongs_after_deadline
                .saturating_add(other.pongs_after_deadline),
            frames: self.frames.saturating_add(other.frames),
            rejected: self.rejected.saturating_add(other.rejected),
            lost: self.lost.saturating_add(other.lost),
            mismatches: self.mismatches.saturating_add(other.mismatches),
            rest_requests: self.rest_requests.saturating_add(other.rest_requests),
            rest_discarded: self.rest_discarded.saturating_add(other.rest_discarded),
            edges_sent: self.edges_sent.saturating_add(other.edges_sent),
            edges_coalesced: self.edges_coalesced.saturating_add(other.edges_coalesced),
            edges_dropped: self.edges_dropped.saturating_add(other.edges_dropped),
            hints_sent: self.hints_sent.saturating_add(other.hints_sent),
            hints_coalesced: self.hints_coalesced.saturating_add(other.hints_coalesced),
        }
    }
}

#[derive(Debug, Default)]
struct Counters {
    connects: AtomicU64,
    disconnects: AtomicU64,
    silent: AtomicU64,
    received: AtomicU64,
    pongs: AtomicU64,
    pongs_after_deadline: AtomicU64,
    frames: AtomicU64,
    rejected: AtomicU64,
    lost: AtomicU64,
    mismatches: AtomicU64,
    rest_requests: AtomicU64,
    rest_discarded: AtomicU64,
    edges_sent: AtomicU64,
    edges_coalesced: AtomicU64,
    edges_dropped: AtomicU64,
    hints_sent: AtomicU64,
    hints_coalesced: AtomicU64,
}

fn bump(counter: &AtomicU64, by: u64) {
    counter.fetch_add(by, Ordering::Relaxed);
}

impl Counters {
    fn snapshot(&self) -> ShardStats {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ShardStats {
            connects: read(&self.connects),
            disconnects: read(&self.disconnects),
            silent: read(&self.silent),
            received: read(&self.received),
            pongs: read(&self.pongs),
            pongs_after_deadline: read(&self.pongs_after_deadline),
            frames: read(&self.frames),
            rejected: read(&self.rejected),
            lost: read(&self.lost),
            mismatches: read(&self.mismatches),
            rest_requests: read(&self.rest_requests),
            rest_discarded: read(&self.rest_discarded),
            edges_sent: read(&self.edges_sent),
            edges_coalesced: read(&self.edges_coalesced),
            edges_dropped: read(&self.edges_dropped),
            hints_sent: read(&self.hints_sent),
            hints_coalesced: read(&self.hints_coalesced),
        }
    }
}

/// What every shard of one market-state task shares.
pub(crate) struct ShardDeps {
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) connector: Arc<WsConnector>,
    pub(crate) url: Url,
    pub(crate) resnapshots: Resnapshots,
    pub(crate) edges: Arc<dyn EdgeSink>,
}

impl fmt::Debug for ShardDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardDeps")
            .field("url", &self.url.origin().ascii_serialization())
            .field("resnapshots", &self.resnapshots)
            .finish_non_exhaustive()
    }
}

/// What a shard reads: tokens' books, or only lifecycle hints.
#[derive(Debug)]
pub(crate) enum Role {
    /// Books and detectors of its tokens.
    Books,
    /// No token: `new_market` and `market_resolved` hints for lifecycle (U36).
    Lifecycle(Hints),
}

impl Role {
    /// Only the lifecycle socket asks for the custom events: book shards would get every
    /// `new_market` of the exchange for nothing, since their `price_change` frames already
    /// report best levels.
    const fn custom_features(&self) -> bool {
        matches!(self, Self::Lifecycle(_))
    }
}

/// Lifecycle hints on their way out, each hint per condition and kind sent once within
/// [`HINT_MEMORY`].
#[derive(Debug)]
pub(crate) struct Hints {
    sender: broadcast::Sender<MarketHint>,
    seen: HashMap<(ConditionId, HintKind), UtcMillis>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HintKind {
    Listed,
    Resolved,
}

impl Hints {
    pub(crate) fn new(sender: broadcast::Sender<MarketHint>) -> Self {
        Self {
            sender,
            seen: HashMap::new(),
        }
    }

    /// Sends `hint` unless the same kind of hint for its condition went out within
    /// [`HINT_MEMORY`]; says whether it went out.
    fn offer(&mut self, hint: MarketHint, now: UtcMillis) -> bool {
        let key = match &hint {
            MarketHint::Listed { condition_id, .. } => (*condition_id, HintKind::Listed),
            MarketHint::Resolved { condition_id, .. } => (*condition_id, HintKind::Resolved),
        };
        let fresh = |at: &UtcMillis| now.saturating_duration_since(*at) < HINT_MEMORY;
        if self.seen.get(&key).is_some_and(fresh) {
            return false;
        }
        if self.seen.len() >= MAX_REMEMBERED_HINTS {
            self.seen.retain(|_, at| fresh(at));
            if self.seen.len() >= MAX_REMEMBERED_HINTS {
                self.seen.clear();
            }
        }
        self.seen.insert(key, now);
        // Without receivers nobody needs hints: that is no failure.
        let _ = self.sender.send(hint);
        true
    }
}

/// What the market-state task asks of a shard.
#[derive(Debug)]
pub(crate) enum Command {
    /// Add a rule version's detector; the shard subscribes the token if it is new.
    Register {
        registration: Registration,
        /// Boxed: a plan's limits are many times larger than the other commands.
        limits: Box<Limits>,
        reply: oneshot::Sender<Result<(), RegisterError>>,
    },
    /// Remove a rule version; tokens no detector watches any more are unsubscribed.
    Unregister {
        rule_id: RuleId,
        rule_version: RuleVersion,
    },
    /// Remove one token from a rule version that keeps its others; the token is unsubscribed if
    /// no detector watches it any more.
    UnregisterToken {
        rule_id: RuleId,
        rule_version: RuleVersion,
        token: TokenId,
    },
    /// Remove rule version `gone`'s detector from the registration's token, then add the
    /// registration, in one step: the token keeps its book while it stays watched, even when the
    /// swap is what makes room under the tenant's limits.
    Replace {
        gone: (RuleId, RuleVersion),
        registration: Registration,
        /// Boxed like [`Command::Register`]'s.
        limits: Box<Limits>,
        reply: oneshot::Sender<Result<(), RegisterError>>,
    },
}

/// The shard's task has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ShardStopped;

/// The market-state task's end of a shard. Dropping it stops the shard.
#[derive(Debug)]
pub(crate) struct ShardHandle {
    commands: mpsc::UnboundedSender<Command>,
    counters: Arc<Counters>,
    task: JoinHandle<()>,
}

impl ShardHandle {
    /// Starts a shard; it connects at once.
    pub(crate) fn spawn(deps: Arc<ShardDeps>, role: Role) -> Self {
        let (commands, received) = mpsc::unbounded_channel();
        let counters = Arc::new(Counters::default());
        let shard = Shard {
            deps,
            role,
            commands: received,
            counters: Arc::clone(&counters),
            registry: Registry::new(),
            tokens: HashMap::new(),
            edges: Coalescer::default(),
            queue: Queue::default(),
            rest: JoinSet::new(),
            socket: 0,
            to_subscribe: Vec::new(),
            to_unsubscribe: Vec::new(),
        };
        let task = tokio::spawn(shard.run());
        Self {
            commands,
            counters,
            task,
        }
    }

    /// Hands `command` to the shard.
    pub(crate) fn send(&self, command: Command) -> Result<(), ShardStopped> {
        self.commands.send(command).map_err(|_| ShardStopped)
    }

    pub(crate) fn stats(&self) -> ShardStats {
        self.counters.snapshot()
    }

    /// Stops the shard and waits until it has.
    pub(crate) async fn stop(mut self) {
        self.task.abort();
        if let Err(err) = (&mut self.task).await
            && err.is_panic()
        {
            tracing::error!("a market-state shard panicked");
        }
    }
}

impl Drop for ShardHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The message type of the net crate's sockets, named through [`WsStream`]'s items because this
/// crate does not depend on tokio-websockets itself.
type WsMessage = <<WsStream as Stream>::Item as SocketItem>::Message;

trait SocketItem {
    type Message;
}

impl<M, E> SocketItem for Result<M, E> {
    type Message = M;
}

/// Why a socket's session ended.
enum Ended {
    /// The market-state task dropped its handle.
    Stopped,
    /// The socket closed, failed, lost frames or went silent: reconnect after a backoff.
    Broken,
}

/// One token's book and timers.
#[derive(Debug)]
struct TokenState {
    /// Created by the first snapshot, which brings the tick.
    book: Option<Book>,
    /// When the token was subscribed on the current socket.
    since: UtcMillis,
    /// When the last socket `book` came.
    last_book: Option<UtcMillis>,
    /// When the last REST request for it started.
    last_rest: Option<UtcMillis>,
    /// A best-level mismatch left the book desynced and no snapshot has repaired it yet.
    repair: bool,
    /// When it was last observed, in local time.
    observed: UtcMillis,
}

impl TokenState {
    const fn new(now: UtcMillis) -> Self {
        Self {
            book: None,
            since: now,
            last_book: None,
            last_rest: None,
            repair: false,
            observed: now,
        }
    }

    /// Applies `snapshot`, creating the book with its tick if there is none yet; an applied one
    /// repairs a mismatch.
    fn apply(&mut self, snapshot: &Snapshot, origin: Origin) -> Option<SnapshotOutcome> {
        let outcome = match &mut self.book {
            Some(book) => book.apply_snapshot(snapshot, origin),
            None => {
                let mut book = Book::new(snapshot.tick?);
                let outcome = book.apply_snapshot(snapshot, origin);
                self.book = Some(book);
                outcome
            }
        };
        if outcome == SnapshotOutcome::Applied {
            self.repair = false;
        }
        Some(outcome)
    }

    /// Applies `change` to the book, if there is one yet; a mismatch leaves a repair outstanding.
    fn change(&mut self, change: &PriceChange) -> Option<ChangeOutcome> {
        let outcome = self.book.as_mut()?.apply_price_change(change);
        if outcome == ChangeOutcome::Mismatch {
            self.repair = true;
        }
        Some(outcome)
    }

    /// Whether the token is due a REST snapshot at `now`: no socket `book` and no REST attempt for
    /// [`QUIET_AFTER`] (a quiet token, or one whose first book never came), or a mismatch repair
    /// outstanding and no REST attempt for [`RETRY_AFTER`].
    fn wants_rest(&self, now: UtcMillis) -> bool {
        let since = |at: UtcMillis| now.saturating_duration_since(at);
        let tried = self.last_rest.unwrap_or(self.since).max(self.since);
        let fresh = self.last_book.unwrap_or(self.since).max(tried);
        since(fresh) >= QUIET_AFTER || (self.repair && since(tried) >= RETRY_AFTER)
    }

    fn needs_snapshot(&self) -> bool {
        self.book.as_ref().is_none_or(Book::needs_snapshot)
    }

    /// Starts the token over on a socket subscribed at `now`: its book begins a new epoch, with no
    /// repair outstanding.
    fn reconnect(&mut self, now: UtcMillis) {
        if let Some(book) = &mut self.book {
            book.reconnect();
        }
        self.since = now;
        self.last_book = None;
        // The new socket sends a fresh book: a repair of the old epoch is moot, and a book that
        // does not come is a quiet one.
        self.repair = false;
    }
}

/// The liveness probe of one socket: when the next `PING` goes, and whether the socket answers.
///
/// A `PONG` counts for the oldest `PING` still waiting when the reader received it between that
/// `PING` and its deadline, however late the shard reads it; one received before it answers an
/// earlier `PING`. When the deadline passes while received frames wait to be read, the shard reads
/// on: a `PONG` received in time among them keeps the socket, and an empty buffer or a frame
/// received after the deadline shows that none came. So a burst never trips the watchdog, and
/// steady traffic without a `PONG` cannot hold it off. A `PING` that falls due meanwhile gets a
/// deadline of its own.
#[derive(Debug)]
struct Watchdog {
    next_ping: UtcMillis,
    /// The `PING`s waiting for their `PONG`, oldest first.
    probes: VecDeque<Probe>,
    /// The oldest probe's deadline passed while frames received before it waited to be read.
    draining: bool,
    /// When the latest `PONG` no open probe took was received: the shard can read a `PONG`
    /// before the writer's report that its `PING` was written.
    unmatched: Option<UtcMillis>,
}

/// One `PING`: when it was sent and by when its `PONG` must be received.
#[derive(Clone, Copy, Debug)]
struct Probe {
    sent: UtcMillis,
    due: UtcMillis,
}

/// What a `PONG` counted as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pong {
    /// Received and read by its deadline.
    Timely,
    /// Received by its deadline, read after it had passed.
    ReadLate,
    /// Received after its deadline: it does not count.
    Late,
    /// No `PING` known to be waiting when it was received: it answers one already settled, or
    /// one whose write is reported later ([`Watchdog::sent`]).
    Unasked,
}

impl Watchdog {
    fn new(now: UtcMillis) -> Self {
        Self {
            next_ping: now.saturating_add(PING_EVERY),
            probes: VecDeque::new(),
            draining: false,
            unmatched: None,
        }
    }

    /// When the shard must next look: the next `PING`, or the oldest deadline unless it has
    /// passed.
    fn wake_at(&self) -> UtcMillis {
        match self.probes.front() {
            Some(probe) if !self.draining => probe.due.min(self.next_ping),
            _ => self.next_ping,
        }
    }

    /// Whether a `PING` is due at `now`; its window opens once it is written ([`Self::sent`]).
    fn ping(&mut self, now: UtcMillis) -> bool {
        if now < self.next_ping {
            return false;
        }
        self.next_ping = now.saturating_add(PING_EVERY);
        true
    }

    /// A `PING` finished its write at `at`: its `PONG` must be received within [`PONG_WITHIN`].
    /// A `PONG` already read but received within that window answers it at once.
    fn sent(&mut self, at: UtcMillis) -> Option<Pong> {
        let due = at.saturating_add(PONG_WITHIN);
        // Clock::now is wall time, not monotonic: a host clock stepping back can let a kept PONG
        // settle one probe, delaying a dead socket's detection by at most one probe interval.
        if self
            .unmatched
            .take()
            .is_some_and(|received| at <= received && received <= due)
        {
            return Some(Pong::Timely);
        }
        self.probes.push_back(Probe { sent: at, due });
        None
    }

    /// Looks at the oldest deadline at `now`, with `waiting` received frames not read yet; says
    /// whether the socket is silent: the deadline has passed and no frame waits that could be its
    /// `PONG`.
    fn expired(&mut self, now: UtcMillis, waiting: u64) -> bool {
        if self.draining || !self.probes.front().is_some_and(|probe| now >= probe.due) {
            return false;
        }
        self.unmatched = None;
        if waiting == 0 {
            return true;
        }
        self.draining = true;
        false
    }

    /// Takes a `PONG` the reader received at `received_at`.
    fn pong(&mut self, received_at: UtcMillis) -> Pong {
        let Some(probe) = self.probes.front() else {
            self.unmatched = Some(received_at);
            return Pong::Unasked;
        };
        if received_at < probe.sent {
            self.unmatched = Some(received_at);
            return Pong::Unasked;
        }
        if received_at > probe.due {
            return Pong::Late;
        }
        self.probes.pop_front();
        let read_late = self.draining;
        self.draining = false;
        if read_late {
            Pong::ReadLate
        } else {
            Pong::Timely
        }
    }

    /// Whether, past the deadline, the frame just read shows that no `PONG` came in time: it was
    /// received after the deadline, so every frame received before it has been read.
    fn read_after_deadline(&self, received_at: UtcMillis) -> bool {
        self.draining
            && self
                .probes
                .front()
                .is_some_and(|probe| received_at > probe.due)
    }

    /// Whether, past the deadline, every frame received has been read without a `PONG`.
    const fn drained(&self, waiting: u64) -> bool {
        self.draining && waiting == 0
    }
}

/// An edge's coalescing key.
type EdgeKey = (RuleId, RuleVersion, GroupKey);

/// Edges the edges lane refused, the latest per key, in first-refused order.
#[derive(Debug, Default)]
struct Coalescer {
    order: VecDeque<EdgeKey>,
    kept: HashMap<EdgeKey, SignalEdge>,
}

impl Coalescer {
    fn has_kept(&self) -> bool {
        !self.kept.is_empty()
    }

    /// Offers `edge` to the lane, or keeps it behind the edges already waiting.
    fn offer(&mut self, edge: SignalEdge, sink: &dyn EdgeSink, counters: &Counters) {
        if self.has_kept() {
            self.keep(edge, counters);
            return;
        }
        match sink.try_send(edge) {
            Ok(()) => bump(&counters.edges_sent, 1),
            Err(EdgeRefused::Full(edge)) => self.keep(edge, counters),
            Err(EdgeRefused::Stopped(_)) => bump(&counters.edges_dropped, 1),
        }
    }

    fn keep(&mut self, edge: SignalEdge, counters: &Counters) {
        let key = (edge.rule_id, edge.rule_version, edge.group.clone());
        if self.kept.insert(key.clone(), edge).is_some() {
            bump(&counters.edges_coalesced, 1);
            metrics::counter!("clob_edges_coalesced_total").increment(1);
        } else {
            self.order.push_back(key);
        }
    }

    /// Offers the kept edges, oldest key first, until the lane is full again.
    fn flush(&mut self, sink: &dyn EdgeSink, counters: &Counters) {
        while let Some(key) = self.order.pop_front() {
            let Some(edge) = self.kept.remove(&key) else {
                continue;
            };
            match sink.try_send(edge) {
                Ok(()) => bump(&counters.edges_sent, 1),
                Err(EdgeRefused::Full(edge)) => {
                    self.kept.insert(key.clone(), edge);
                    self.order.push_front(key);
                    return;
                }
                Err(EdgeRefused::Stopped(_)) => {
                    self.drop_all(counters);
                    bump(&counters.edges_dropped, 1);
                    return;
                }
            }
        }
    }

    fn drop_all(&mut self, counters: &Counters) {
        bump(&counters.edges_dropped, len(self.kept.len()));
        self.kept.clear();
        self.order.clear();
    }
}

fn len(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// A finished REST request: the socket it was asked for, its tokens and the books.
type RestDone = (u64, Vec<TokenId>, Result<Vec<RestBook>, ResnapshotError>);

/// One shard's task state.
struct Shard {
    deps: Arc<ShardDeps>,
    role: Role,
    commands: mpsc::UnboundedReceiver<Command>,
    counters: Arc<Counters>,
    registry: Registry,
    tokens: HashMap<TokenId, TokenState>,
    edges: Coalescer,
    queue: Queue,
    rest: JoinSet<RestDone>,
    /// The sockets served so far; REST requests carry the one they were asked for.
    socket: u64,
    /// Tokens added since the last subscribe message.
    to_subscribe: Vec<TokenId>,
    /// Tokens removed since the last unsubscribe message.
    to_unsubscribe: Vec<TokenId>,
}

impl Shard {
    /// Connects, serves the socket and reconnects, until the handle is dropped.
    async fn run(mut self) {
        let deps = Arc::clone(&self.deps);
        let mut connects = Backoff::full_jitter(CONNECT);
        let mut breaks = Backoff::full_jitter(CONNECT);
        loop {
            let connected = {
                let connecting = connect_with_retry(&deps.connector, &deps.url, &mut connects);
                tokio::pin!(connecting);
                loop {
                    tokio::select! {
                        biased;
                        command = self.commands.recv() => match command {
                            Some(command) => self.command(command),
                            None => return,
                        },
                        ready = self.deps.edges.ready(), if self.edges.has_kept() => {
                            self.on_ready(ready);
                        }
                        connected = &mut connecting => break connected,
                    }
                }
            };
            let stream = match connected {
                Ok(stream) => stream,
                // Going round again waits the down period before the next attempt.
                Err(WsError::Down { .. }) => continue,
                Err(err) => {
                    tracing::warn!(error = %err, "the CLOB socket cannot be connected");
                    if self.idle(CONNECT.down_every).await {
                        continue;
                    }
                    return;
                }
            };
            bump(&self.counters.connects, 1);
            match self.serve(stream, &mut breaks).await {
                Ended::Stopped => return,
                Ended::Broken => {
                    bump(&self.counters.disconnects, 1);
                    let delay = breaks.next_delay();
                    if !self.idle(delay).await {
                        return;
                    }
                }
            }
        }
    }

    /// Takes commands and offers kept edges for `duration`; false once the handle is dropped.
    async fn idle(&mut self, duration: Duration) -> bool {
        let wait = self.deps.clock.sleep(duration);
        tokio::pin!(wait);
        loop {
            tokio::select! {
                biased;
                command = self.commands.recv() => match command {
                    Some(command) => self.command(command),
                    None => return false,
                },
                ready = self.deps.edges.ready(), if self.edges.has_kept() => self.on_ready(ready),
                () = &mut wait => return true,
            }
        }
    }

    /// Serves one connected socket until it ends.
    async fn serve(&mut self, stream: WsStream, breaks: &mut Backoff) -> Ended {
        let clock = Arc::clone(&self.deps.clock);
        let (sink, stream) = stream.split();
        let counters = Arc::clone(&self.counters);
        let stream = stream.inspect(move |_| bump(&counters.received, 1));
        let mut reader =
            Reader::spawn(stream, Arc::clone(&clock), ReaderLimits::new(READER_FRAMES));
        let (outgoing, queued) = mpsc::unbounded_channel();
        let (pings, mut pinged) = mpsc::unbounded_channel();
        let mut writer = JoinSet::new();
        writer.spawn(write(sink, queued, Arc::clone(&clock), pings));
        let now = clock.now();
        self.socket = self.socket.wrapping_add(1);
        for state in self.tokens.values_mut() {
            state.reconnect(now);
        }
        // Snapshots queued for the old epoch: the new socket's books replace them.
        self.queue = Queue::default();
        self.to_subscribe.clear();
        self.to_unsubscribe.clear();
        let mut tokens: Vec<TokenId> = self.tokens.keys().copied().collect();
        tokens.sort_unstable();
        // A failed send shows as the writer ending.
        let _ = outgoing.send(Outgoing::Message(WsMessage::text(initial(
            &tokens,
            self.role.custom_features(),
        ))));
        let mut watchdog = Watchdog::new(now);
        let mut next_sweep = now.saturating_add(SWEEP_EVERY);
        // Frames taken from the reader, lost ones included, to tell whether any still wait.
        let mut taken: u64 = 0;
        loop {
            self.flush_subscriptions(&outgoing);
            self.start_rest();
            let waiting = reader.stats().received.saturating_sub(taken);
            if watchdog.drained(waiting) {
                bump(&self.counters.silent, 1);
                return Ended::Broken;
            }
            tokio::select! {
                biased;
                () = clock.sleep_until(watchdog.wake_at().min(next_sweep)) => {
                    let now = clock.now();
                    let waiting = reader.stats().received.saturating_sub(taken);
                    if watchdog.expired(now, waiting) {
                        bump(&self.counters.silent, 1);
                        return Ended::Broken;
                    }
                    if watchdog.ping(now) {
                        let _ = outgoing.send(Outgoing::Ping);
                    }
                    if now >= next_sweep {
                        self.sweep(now);
                        next_sweep = now.saturating_add(SWEEP_EVERY);
                    }
                }
                command = self.commands.recv() => match command {
                    Some(command) => self.command(command),
                    None => return Ended::Stopped,
                },
                _ = writer.join_next() => return Ended::Broken,
                // Ahead of the reader, though a PONG can still be read first: the watchdog keeps it.
                Some(at) = pinged.recv() => {
                    if let Some(pong) = watchdog.sent(at) {
                        self.on_pong(pong, breaks);
                    }
                }
                ready = self.deps.edges.ready(), if self.edges.has_kept() => self.on_ready(ready),
                Some(done) = self.rest.join_next(), if !self.rest.is_empty() => self.on_rest(done),
                event = reader.recv() => match event {
                    Some(ReaderEvent::Frame(frame)) => {
                        taken = taken.saturating_add(1);
                        if self.on_frame(&frame) {
                            self.on_pong(watchdog.pong(frame.received_at), breaks);
                        }
                        if watchdog.read_after_deadline(frame.received_at) {
                            bump(&self.counters.silent, 1);
                            return Ended::Broken;
                        }
                    }
                    Some(ReaderEvent::Overflow { dropped }) => {
                        // A lost frame leaves every book unknown: start over on a new socket.
                        bump(&self.counters.lost, dropped);
                        return Ended::Broken;
                    }
                    Some(ReaderEvent::Closed | ReaderEvent::Failed(_)) | None => return Ended::Broken,
                },
            }
        }
    }

    fn on_pong(&self, pong: Pong, breaks: &mut Backoff) {
        match pong {
            Pong::Timely => {}
            Pong::ReadLate => bump(&self.counters.pongs_after_deadline, 1),
            Pong::Late | Pong::Unasked => {
                tracing::debug!(
                    ?pong,
                    "a PONG that answers no waiting PING in time does not count"
                );
                return;
            }
        }
        bump(&self.counters.pongs, 1);
        breaks.reset();
    }

    /// Offers the kept edges once the lane has room, or drops them once the engine has stopped.
    fn on_ready(&mut self, ready: Result<(), EngineStopped>) {
        match ready {
            Ok(()) => self.edges.flush(self.deps.edges.as_ref(), &self.counters),
            Err(EngineStopped) => self.edges.drop_all(&self.counters),
        }
    }

    /// Takes one command; subscription changes go out with the next turn of the read loop.
    fn command(&mut self, command: Command) {
        match command {
            Command::Register {
                registration,
                limits,
                reply,
            } => {
                let token = registration.token;
                let registered = self.registry.register(registration, &limits);
                if registered.is_ok() && !self.tokens.contains_key(&token) {
                    self.tokens
                        .insert(token, TokenState::new(self.deps.clock.now()));
                    self.to_unsubscribe.retain(|other| *other != token);
                    self.to_subscribe.push(token);
                }
                // The caller may have given up waiting: nothing to undo then, it unregisters.
                let _ = reply.send(registered);
            }
            Command::Unregister {
                rule_id,
                rule_version,
            } => {
                self.registry.unregister(rule_id, rule_version);
                let gone: Vec<TokenId> = self
                    .tokens
                    .keys()
                    .filter(|token| !self.registry.watches(token))
                    .copied()
                    .collect();
                for token in gone {
                    self.tokens.remove(&token);
                    self.queue.remove(&token);
                    self.to_subscribe.retain(|other| *other != token);
                    self.to_unsubscribe.push(token);
                }
            }
            Command::UnregisterToken {
                rule_id,
                rule_version,
                token,
            } => {
                self.registry
                    .unregister_token(rule_id, rule_version, &token);
                self.drop_if_unwatched(token);
            }
            Command::Replace {
                gone: (rule_id, rule_version),
                registration,
                limits,
                reply,
            } => {
                let token = registration.token;
                self.registry
                    .unregister_token(rule_id, rule_version, &token);
                let registered = self.registry.register(registration, &limits);
                if registered.is_ok() {
                    self.watch(token);
                } else {
                    self.drop_if_unwatched(token);
                }
                // The caller may have given up waiting: nothing to undo then, it unregisters.
                let _ = reply.send(registered);
            }
        }
    }

    /// Starts reading `token` if it is new to the shard.
    fn watch(&mut self, token: TokenId) {
        if !self.tokens.contains_key(&token) {
            self.tokens
                .insert(token, TokenState::new(self.deps.clock.now()));
            self.to_unsubscribe.retain(|other| *other != token);
            self.to_subscribe.push(token);
        }
    }

    /// Stops reading `token` once no detector watches it.
    fn drop_if_unwatched(&mut self, token: TokenId) {
        if self.tokens.contains_key(&token) && !self.registry.watches(&token) {
            self.tokens.remove(&token);
            self.queue.remove(&token);
            self.to_subscribe.retain(|other| *other != token);
            self.to_unsubscribe.push(token);
        }
    }

    fn flush_subscriptions(&mut self, outgoing: &mpsc::UnboundedSender<Outgoing>) {
        if !self.to_subscribe.is_empty() {
            let message = ws::subscribe(&self.to_subscribe);
            self.to_subscribe.clear();
            let _ = outgoing.send(Outgoing::Message(WsMessage::text(message)));
        }
        if !self.to_unsubscribe.is_empty() {
            let message = ws::unsubscribe(&self.to_unsubscribe);
            self.to_unsubscribe.clear();
            let _ = outgoing.send(Outgoing::Message(WsMessage::text(message)));
        }
    }

    /// Takes one frame; says whether it was a `PONG`.
    fn on_frame(&mut self, frame: &Frame) -> bool {
        let Some(text) = frame.message.as_text() else {
            return false;
        };
        bump(&self.counters.frames, 1);
        let mut notes = ParseNotes::default();
        let parsed = parse_frame(text, &mut notes);
        self.deps.resnapshots.report(ENDPOINT, &notes);
        match parsed {
            Ok(Parsed::Pong) => true,
            Ok(Parsed::Events { events, rejected }) => {
                if let Some(first) = rejected.first() {
                    bump(&self.counters.rejected, len(rejected.len()));
                    tracing::debug!(
                        field = first.field(),
                        count = rejected.len(),
                        "market events that did not parse were skipped"
                    );
                }
                for event in events {
                    self.on_event(event, frame.received_at);
                }
                false
            }
            Err(_) => {
                // The error can quote the frame; only the fact is logged.
                bump(&self.counters.rejected, 1);
                tracing::debug!("a market frame that did not parse was skipped");
                false
            }
        }
    }

    fn on_event(&mut self, event: MarketEvent, received_at: UtcMillis) {
        match event {
            MarketEvent::Book {
                token, snapshot, ..
            } => {
                let Some(state) = self.tokens.get_mut(&token) else {
                    return;
                };
                state.last_book = Some(received_at);
                self.queue.remove(&token);
                match state.apply(&snapshot, Origin::Socket) {
                    Some(SnapshotOutcome::Applied) => {
                        self.observe(
                            &token,
                            observation_time(snapshot.timestamp, received_at),
                            received_at,
                        );
                    }
                    Some(SnapshotOutcome::Stale) => {}
                    None => bump(&self.counters.rejected, 1),
                }
            }
            MarketEvent::PriceChange { token, change } => {
                let Some(state) = self.tokens.get_mut(&token) else {
                    return;
                };
                match state.change(&change) {
                    Some(ChangeOutcome::Applied) => {}
                    Some(ChangeOutcome::Mismatch) => {
                        bump(&self.counters.mismatches, 1);
                        self.queue.push(token);
                    }
                    Some(ChangeOutcome::Stale | ChangeOutcome::NoSnapshot) | None => return,
                }
                self.observe(
                    &token,
                    observation_time(change.timestamp, received_at),
                    received_at,
                );
            }
            MarketEvent::TickSize {
                token,
                tick,
                timestamp,
            } => {
                let Some(book) = self
                    .tokens
                    .get_mut(&token)
                    .and_then(|state| state.book.as_mut())
                else {
                    return;
                };
                book.tick_size_change(tick, timestamp);
                self.observe(
                    &token,
                    observation_time(timestamp, received_at),
                    received_at,
                );
            }
            MarketEvent::Hint(hint) => {
                if let Role::Lifecycle(hints) = &mut self.role {
                    let counter = if hints.offer(hint, received_at) {
                        &self.counters.hints_sent
                    } else {
                        &self.counters.hints_coalesced
                    };
                    bump(counter, 1);
                }
            }
            MarketEvent::Ignored => {}
            MarketEvent::Unknown => metrics::counter!("clob_unknown_events_total").increment(1),
        }
    }

    /// Observes `token`'s book at `at` and offers the edges its detectors cross.
    fn observe(&mut self, token: &TokenId, at: UtcMillis, local: UtcMillis) {
        let Some(state) = self.tokens.get_mut(token) else {
            return;
        };
        let Some(book) = &state.book else {
            return;
        };
        state.observed = local;
        let mut crossed = Vec::new();
        self.registry.observe(token, book, at, &mut crossed);
        for edge in crossed {
            self.edges
                .offer(edge, self.deps.edges.as_ref(), &self.counters);
        }
    }

    /// Observes quiet synced books again at `now`, and queues REST snapshots for quiet tokens
    /// and for books still waiting for a repair.
    fn sweep(&mut self, now: UtcMillis) {
        let mut quiet = Vec::new();
        for (token, state) in &self.tokens {
            if !state.needs_snapshot()
                && now.saturating_duration_since(state.observed) >= SWEEP_EVERY
            {
                quiet.push(*token);
            }
            if state.wants_rest(now) {
                self.queue.push(*token);
            }
        }
        for token in quiet {
            self.observe(&token, now, now);
        }
    }

    /// Starts the next REST request when none is in flight.
    fn start_rest(&mut self) {
        if !self.rest.is_empty() || self.queue.is_empty() {
            return;
        }
        let batch = self.queue.take_batch();
        let now = self.deps.clock.now();
        for token in &batch {
            if let Some(state) = self.tokens.get_mut(token) {
                state.last_rest = Some(now);
            }
        }
        bump(&self.counters.rest_requests, 1);
        let resnapshots = self.deps.resnapshots.clone();
        let socket = self.socket;
        self.rest.spawn(async move {
            let fetched = resnapshots.fetch(&batch).await;
            (socket, batch, fetched)
        });
    }

    fn on_rest(&mut self, done: Result<RestDone, JoinError>) {
        let books = match done {
            // A book asked for on an ended socket belongs to its epoch: applied to the new one,
            // it would seed the new windows with an old price.
            Ok((socket, _, _)) if socket != self.socket => {
                bump(&self.counters.rest_discarded, 1);
                return;
            }
            Ok((_, _, Ok(books))) => books,
            Ok((_, batch, Err(err))) => {
                tracing::warn!(error = %err, tokens = batch.len(), "a REST book snapshot failed; it is asked again later");
                return;
            }
            Err(err) => {
                tracing::error!(
                    panicked = err.is_panic(),
                    "a REST book snapshot task ended abnormally"
                );
                return;
            }
        };
        let now = self.deps.clock.now();
        for RestBook { token, snapshot } in books {
            let Some(state) = self.tokens.get_mut(&token) else {
                continue;
            };
            if state.apply(&snapshot, Origin::Rest) == Some(SnapshotOutcome::Applied) {
                self.observe(&token, observation_time(snapshot.timestamp, now), now);
            }
        }
    }
}

/// What a shard hands its writer.
#[derive(Debug)]
enum Outgoing {
    /// A subscription message.
    Message(WsMessage),
    /// A `PING`, whose window opens when its write completes.
    Ping,
}

/// Sends what the shard queues, in order, each within [`SEND_TIMEOUT`], and reports on `pings`
/// the time each `PING`'s write completed, where its window opens: however long its write and the
/// messages ahead of it took, the reply gets its full window. Ends at the first failure or once
/// the shard drops its end.
async fn write<S: Sink<WsMessage> + Unpin>(
    mut sink: S,
    mut queued: mpsc::UnboundedReceiver<Outgoing>,
    clock: Arc<dyn Clock>,
    pings: mpsc::UnboundedSender<UtcMillis>,
) {
    while let Some(outgoing) = queued.recv().await {
        let (message, ping) = match outgoing {
            Outgoing::Message(message) => (message, false),
            Outgoing::Ping => (WsMessage::text(PING), true),
        };
        let sent = tokio::select! {
            biased;
            sent = sink.send(message) => sent.is_ok(),
            () = clock.sleep(SEND_TIMEOUT) => false,
        };
        if !sent {
            return;
        }
        if ping {
            // The shard gone, there is nobody to tell.
            let _ = pings.send(clock.now());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use polyzing_core::book::{
        Best, ChangeOutcome, Level, LevelChange, PriceChange, Snapshot, Tick,
    };
    use polyzing_core::clock::UtcMillis;
    use polyzing_core::money::parse_strict;
    use polyzing_core::rules::compile::BookSide;

    use std::sync::Arc;

    use futures_util::sink;
    use polyzing_core::clock::Clock;
    use polyzing_testkit::clock::ManualClock;
    use tokio::sync::{Notify, mpsc};

    use super::{Outgoing, Pong, TokenState, Watchdog, WsMessage, write};

    const T0: UtcMillis = UtcMillis::from_millis(1_796_181_685_000);

    fn at(seconds: u64) -> UtcMillis {
        T0.saturating_add(Duration::from_secs(seconds))
    }

    /// A watchdog whose socket opened at 0 s and sent its `PING` at 10 s, due back by 15 s.
    fn pinged() -> Watchdog {
        let mut watchdog = Watchdog::new(at(0));
        assert_eq!(watchdog.wake_at(), at(10));
        assert!(!watchdog.ping(at(9)));
        assert!(watchdog.ping(at(10)));
        assert_eq!(watchdog.sent(at(10)), None);
        assert_eq!(watchdog.wake_at(), at(15));
        watchdog
    }

    #[test]
    fn a_pong_read_by_its_deadline_keeps_the_socket() {
        let mut watchdog = pinged();
        assert_eq!(watchdog.pong(at(12)), Pong::Timely);
        assert!(!watchdog.expired(at(15), 0));
        assert_eq!(watchdog.wake_at(), at(20));
    }

    #[test]
    fn a_silent_socket_ends_at_its_deadline() {
        let mut watchdog = pinged();
        assert!(!watchdog.expired(at(14), 0));
        assert!(watchdog.expired(at(15), 0));
    }

    #[test]
    fn a_pong_received_in_time_counts_though_read_after_the_deadline() {
        let mut watchdog = pinged();
        // Three frames wait in the reader when the deadline passes.
        assert!(!watchdog.expired(at(15), 3));
        assert_eq!(watchdog.wake_at(), at(20));
        assert!(!watchdog.drained(2));
        assert!(!watchdog.read_after_deadline(at(14)));
        assert_eq!(watchdog.pong(at(14)), Pong::ReadLate);
        assert!(!watchdog.drained(0));
        assert!(!watchdog.expired(at(16), 0));
    }

    #[test]
    fn a_pong_received_after_its_deadline_does_not_count() {
        let mut watchdog = pinged();
        // The shard reaches the deadline late, with the late PONG already in the reader.
        assert!(!watchdog.expired(at(16), 1));
        assert_eq!(watchdog.pong(at(16)), Pong::Late);
        assert!(watchdog.read_after_deadline(at(16)));
        assert!(watchdog.drained(0));
    }

    #[test]
    fn steady_traffic_without_a_pong_ends_at_the_first_frame_received_after_the_deadline() {
        let mut watchdog = pinged();
        assert!(!watchdog.expired(at(15), 2));
        // Frames received by the deadline might be followed by its PONG; however many more keep
        // coming, the first one received after it shows none came.
        assert!(!watchdog.read_after_deadline(at(14)));
        assert!(!watchdog.read_after_deadline(at(15)));
        assert!(!watchdog.drained(5));
        assert!(watchdog.read_after_deadline(at(15).saturating_add(Duration::from_millis(1))));
    }

    #[test]
    fn a_pong_received_before_its_ping_was_sent_does_not_count() {
        let mut watchdog = Watchdog::new(at(0));
        // The PONG of an earlier PING, received at 9 s, is read only after the PING of 10 s.
        assert!(watchdog.ping(at(10)));
        assert_eq!(watchdog.sent(at(10)), None);
        assert_eq!(watchdog.pong(at(9)), Pong::Unasked);
        assert!(watchdog.expired(at(15), 0));
    }

    #[test]
    fn a_ping_sent_while_the_last_one_drains_gets_its_own_deadline() {
        let mut watchdog = pinged();
        assert!(!watchdog.expired(at(15), 3));
        // The next PING goes at 20 s while frames received before 15 s are still being read.
        assert!(watchdog.ping(at(20)));
        assert_eq!(watchdog.sent(at(20)), None);
        assert_eq!(watchdog.pong(at(14)), Pong::ReadLate);
        assert_eq!(watchdog.wake_at(), at(25));
        assert!(!watchdog.expired(at(24), 0));
        assert!(watchdog.expired(at(25), 0));
    }

    #[test]
    fn the_pong_of_an_overlapping_ping_counts_for_it() {
        let mut watchdog = pinged();
        assert!(!watchdog.expired(at(15), 3));
        assert!(watchdog.ping(at(20)));
        assert_eq!(watchdog.sent(at(20)), None);
        assert_eq!(watchdog.pong(at(14)), Pong::ReadLate);
        assert_eq!(watchdog.pong(at(21)), Pong::Timely);
        assert!(!watchdog.expired(at(25), 0));
        assert_eq!(watchdog.wake_at(), at(30));
    }

    #[tokio::test]
    async fn a_ping_held_behind_a_stalled_send_opens_its_window_when_written() {
        let clock = ManualClock::new(at(10));
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        // A socket whose first send stalls until the gate opens.
        let gate = Arc::new(Notify::new());
        let opened = Arc::clone(&gate);
        let socket = Box::pin(sink::unfold(0_u32, move |count, _: WsMessage| {
            let gate = Arc::clone(&opened);
            async move {
                if count == 0 {
                    gate.notified().await;
                }
                Ok::<u32, ()>(count + 1)
            }
        }));
        let (queue, queued) = mpsc::unbounded_channel();
        let (pings, mut pinged) = mpsc::unbounded_channel();
        let writer = tokio::spawn(write(socket, queued, Arc::clone(&shared), pings));
        let mut watchdog = Watchdog::new(at(0));
        queue
            .send(Outgoing::Message(WsMessage::text("subscribe")))
            .unwrap();
        // The writer waits on the subscription's send, within its send timeout.
        clock.wait_for_sleepers(1).await;
        assert!(watchdog.ping(at(10)));
        queue.send(Outgoing::Ping).unwrap();
        clock.advance(Duration::from_secs(3));
        gate.notify_one();
        let written = pinged.recv().await.unwrap();
        assert_eq!(written, at(13));
        assert_eq!(watchdog.sent(written), None);
        // A PONG received while the PING still waited answers an earlier one.
        assert_eq!(watchdog.pong(at(12)), Pong::Unasked);
        assert_eq!(watchdog.wake_at(), at(18));
        assert!(!watchdog.expired(at(17), 0));
        assert!(watchdog.expired(at(18), 0));
        drop(queue);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn a_ping_whose_own_write_stalls_opens_its_window_when_the_write_completes() {
        let clock = ManualClock::new(at(10));
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let gate = Arc::new(Notify::new());
        let opened = Arc::clone(&gate);
        let socket = Box::pin(sink::unfold((), move |(), _: WsMessage| {
            let gate = Arc::clone(&opened);
            async move {
                gate.notified().await;
                Ok::<(), ()>(())
            }
        }));
        let (queue, queued) = mpsc::unbounded_channel();
        let (pings, mut pinged) = mpsc::unbounded_channel();
        let writer = tokio::spawn(write(socket, queued, Arc::clone(&shared), pings));
        queue.send(Outgoing::Ping).unwrap();
        // The PING's own write takes 3 s, within its send timeout.
        clock.wait_for_sleepers(1).await;
        clock.advance(Duration::from_secs(3));
        gate.notify_one();
        assert_eq!(pinged.recv().await, Some(at(13)));
        drop(queue);
        writer.await.unwrap();
    }

    #[test]
    fn a_pong_read_before_its_write_was_reported_answers_the_ping() {
        let mut watchdog = Watchdog::new(at(0));
        assert!(watchdog.ping(at(10)));
        // The PONG reaches the shard ahead of the report that the PING was written at 10 s.
        assert_eq!(watchdog.pong(at(11)), Pong::Unasked);
        assert_eq!(watchdog.sent(at(10)), Some(Pong::Timely));
        assert!(!watchdog.expired(at(15), 0));
        assert_eq!(watchdog.wake_at(), at(20));
    }

    #[test]
    fn a_pong_received_before_the_write_does_not_answer_it() {
        let mut watchdog = Watchdog::new(at(0));
        assert!(watchdog.ping(at(10)));
        assert_eq!(watchdog.pong(at(9)), Pong::Unasked);
        assert_eq!(watchdog.sent(at(10)), None);
        assert!(watchdog.expired(at(15), 0));
    }

    #[test]
    fn a_kept_pong_received_after_the_window_does_not_answer_it() {
        let mut watchdog = Watchdog::new(at(0));
        assert!(watchdog.ping(at(10)));
        // The write is reported at 10 s; the PONG read before it was received at 16 s.
        assert_eq!(watchdog.pong(at(16)), Pong::Unasked);
        assert_eq!(watchdog.sent(at(10)), None);
        assert_eq!(watchdog.unmatched, None);
        assert!(watchdog.expired(at(15), 0));
    }

    #[test]
    fn a_kept_pong_is_forgotten_once_a_window_closes() {
        let mut watchdog = pinged();
        assert_eq!(watchdog.pong(at(9)), Pong::Unasked);
        assert_eq!(watchdog.unmatched, Some(at(9)));
        assert!(watchdog.expired(at(15), 0));
        assert_eq!(watchdog.unmatched, None);
    }

    #[test]
    fn a_pong_nobody_asked_for_changes_nothing() {
        let mut watchdog = Watchdog::new(at(0));
        assert_eq!(watchdog.pong(at(3)), Pong::Unasked);
        assert!(!watchdog.expired(at(9), 0));
        assert_eq!(watchdog.wake_at(), at(10));
    }

    fn snapshot(seconds: u64) -> Snapshot {
        Snapshot {
            timestamp: at(seconds),
            bids: vec![Level {
                price: parse_strict("0.5").unwrap(),
                size: parse_strict("10").unwrap(),
            }],
            asks: Vec::new(),
            tick: Tick::new(parse_strict("0.01").unwrap()),
        }
    }

    /// A change at `seconds` reporting a best bid of 0.55, which the book never saw.
    fn missed(seconds: u64) -> PriceChange {
        PriceChange {
            timestamp: at(seconds),
            changes: vec![LevelChange {
                side: BookSide::Bid,
                price: parse_strict("0.4").unwrap(),
                size: parse_strict("5").unwrap(),
            }],
            reported: Some(Best {
                bid: Some(parse_strict("0.55").unwrap()),
                ask: None,
            }),
        }
    }

    /// The seconds after `from`, up to an hour, at which `state` first wants a REST snapshot.
    fn first_rest(state: &TokenState, from: u64) -> Option<u64> {
        (from..from + 3_600).find(|second| state.wants_rest(at(*second)))
    }

    #[test]
    fn a_token_whose_first_book_never_came_waits_five_minutes_for_rest() {
        let state = TokenState::new(at(0));
        assert!(state.needs_snapshot());
        assert_eq!(first_rest(&state, 0), Some(300));
    }

    #[test]
    fn an_empty_book_after_a_reconnect_waits_five_minutes_for_rest() {
        let mut state = TokenState::new(at(0));
        state.apply(&snapshot(1), super::Origin::Socket);
        state.last_book = Some(at(1));
        // The socket reconnects at 100 s; the server's book has not come yet.
        if let Some(book) = &mut state.book {
            book.reconnect();
        }
        state.since = at(100);
        state.last_book = None;
        assert!(state.needs_snapshot());
        assert_eq!(first_rest(&state, 100), Some(400));
    }

    #[test]
    fn a_mismatch_repair_is_retried_every_30_seconds_until_a_snapshot_applies() {
        let mut state = TokenState::new(at(0));
        state.apply(&snapshot(1), super::Origin::Socket);
        state.last_book = Some(at(1));
        assert_eq!(state.change(&missed(2)), Some(ChangeOutcome::Mismatch));
        state.last_rest = Some(at(2));
        assert_eq!(first_rest(&state, 2), Some(32));
        state.apply(&snapshot(40), super::Origin::Rest);
        assert!(!state.repair);
        assert_eq!(first_rest(&state, 32), Some(302));
    }

    #[test]
    fn a_reconnect_drops_an_unrepaired_mismatch_and_waits_five_minutes_for_the_new_book() {
        let mut state = TokenState::new(at(0));
        state.apply(&snapshot(1), super::Origin::Socket);
        state.last_book = Some(at(1));
        assert_eq!(state.change(&missed(2)), Some(ChangeOutcome::Mismatch));
        // The REST repair at 2 s failed; the socket reconnects at 10 s.
        state.last_rest = Some(at(2));
        state.reconnect(at(10));
        assert!(state.needs_snapshot());
        assert_eq!(first_rest(&state, 10), Some(310));
    }
}
