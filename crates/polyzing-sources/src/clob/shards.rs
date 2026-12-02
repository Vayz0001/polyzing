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
//! when the watchdog fires while received frames still wait in the reader's buffer, the shard
//! reads on and gives up only once the buffer is drained without a `PONG`. A burst of frames
//! therefore never trips it, and a silent socket does. A close (1006, 1013 or any other), a read
//! error, a failed send and a lost frame ([`ReaderEvent::Overflow`]) all end the socket; the shard
//! reconnects after a full-jitter backoff, and every book starts a new epoch, which clears its
//! windows (A §3.6, §3.11).
//!
//! Edges go to the edges lane with [`EdgeSink::try_send`]. While it is full the shard keeps the
//! latest edge per `(rule, rule_version, group)` in first-refused order, counts the ones it replaced,
//! and offers the kept ones when [`EdgeSink::ready`] completes. Each edge carries its incident number,
//! so an open, clear, open coalesced to its last open still clears the first alert (A §3.6).
//!
//! Each applied frame is observed at its server time, or local time when that is more than 5 s
//! off ([`observation_time`]). Every [`SWEEP_EVERY`] the shard observes again, at local time, the synced
//! books no frame touched since, so a quiet token's windows move on and an open incident can
//! clear; and it queues REST snapshots for quiet tokens and for books a mismatch left desynced.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, Stream, StreamExt as _};
use polyzing_core::book::{Book, ChangeOutcome, Origin, Snapshot, SnapshotOutcome};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::detect::registry::{RegisterError, Registration, Registry};
use polyzing_core::detect::window::observation_time;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::kinds::{GroupKey, SignalEdge};
use polyzing_core::ids::{ConditionId, RuleId, RuleVersion, TokenId};
use polyzing_core::seams::{EdgeRefused, EdgeSink};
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
    /// Sockets given up because no `PONG` came.
    pub silent: u64,
    /// `PONG`s read.
    pub pongs: u64,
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
            silent: self.silent.saturating_add(other.silent),
            pongs: self.pongs.saturating_add(other.pongs),
            frames: self.frames.saturating_add(other.frames),
            rejected: self.rejected.saturating_add(other.rejected),
            lost: self.lost.saturating_add(other.lost),
            mismatches: self.mismatches.saturating_add(other.mismatches),
            rest_requests: self.rest_requests.saturating_add(other.rest_requests),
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
    silent: AtomicU64,
    pongs: AtomicU64,
    frames: AtomicU64,
    rejected: AtomicU64,
    lost: AtomicU64,
    mismatches: AtomicU64,
    rest_requests: AtomicU64,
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
            silent: read(&self.silent),
            pongs: read(&self.pongs),
            frames: read(&self.frames),
            rejected: read(&self.rejected),
            lost: read(&self.lost),
            mismatches: read(&self.mismatches),
            rest_requests: read(&self.rest_requests),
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
            observed: now,
        }
    }

    /// Applies `snapshot`, creating the book with its tick if there is none yet.
    fn apply(&mut self, snapshot: &Snapshot, origin: Origin) -> Option<SnapshotOutcome> {
        match &mut self.book {
            Some(book) => Some(book.apply_snapshot(snapshot, origin)),
            None => {
                let mut book = Book::new(snapshot.tick?);
                let outcome = book.apply_snapshot(snapshot, origin);
                self.book = Some(book);
                Some(outcome)
            }
        }
    }

    fn needs_snapshot(&self) -> bool {
        self.book.as_ref().is_none_or(Book::needs_snapshot)
    }
}

/// When the next `PING` goes and by when its `PONG` must come.
struct Liveness {
    next_ping: UtcMillis,
    pong_due: Option<UtcMillis>,
    /// The `PONG` is overdue, but frames received before the deadline wait to be read.
    overdue: bool,
}

impl Liveness {
    fn new(now: UtcMillis) -> Self {
        Self {
            next_ping: now.saturating_add(PING_EVERY),
            pong_due: None,
            overdue: false,
        }
    }

    fn deadline(&self) -> UtcMillis {
        self.pong_due
            .map_or(self.next_ping, |due| due.min(self.next_ping))
    }

    fn pinged(&mut self, now: UtcMillis) {
        self.next_ping = now.saturating_add(PING_EVERY);
        if self.pong_due.is_none() {
            self.pong_due = Some(now.saturating_add(PONG_WITHIN));
        }
    }

    fn ponged(&mut self) {
        self.pong_due = None;
        self.overdue = false;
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

type RestDone = (Vec<TokenId>, Result<Vec<RestBook>, ResnapshotError>);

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
                    let delay = breaks.next_delay();
                    if !self.idle(delay).await {
                        return;
                    }
                }
            }
        }
    }

    /// Takes commands for `duration`; false once the handle is dropped.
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
                () = &mut wait => return true,
            }
        }
    }

    /// Serves one connected socket until it ends.
    async fn serve(&mut self, stream: WsStream, breaks: &mut Backoff) -> Ended {
        let clock = Arc::clone(&self.deps.clock);
        let (sink, stream) = stream.split();
        let mut reader =
            Reader::spawn(stream, Arc::clone(&clock), ReaderLimits::new(READER_FRAMES));
        let (outgoing, queued) = mpsc::unbounded_channel();
        let mut writer = JoinSet::new();
        writer.spawn(write(sink, queued, Arc::clone(&clock)));
        let now = clock.now();
        for state in self.tokens.values_mut() {
            if let Some(book) = &mut state.book {
                book.reconnect();
            }
            state.since = now;
            state.last_book = None;
        }
        self.to_subscribe.clear();
        self.to_unsubscribe.clear();
        let mut tokens: Vec<TokenId> = self.tokens.keys().copied().collect();
        tokens.sort_unstable();
        // A failed send shows as the writer ending.
        let _ = outgoing.send(WsMessage::text(initial(
            &tokens,
            self.role.custom_features(),
        )));
        let mut live = Liveness::new(now);
        let mut next_sweep = now.saturating_add(SWEEP_EVERY);
        // Frames taken from the reader, lost ones included, to tell whether any still wait.
        let mut taken: u64 = 0;
        loop {
            self.flush_subscriptions(&outgoing);
            self.start_rest();
            let waiting = reader.stats().received.saturating_sub(taken);
            if live.overdue && waiting == 0 {
                bump(&self.counters.silent, 1);
                return Ended::Broken;
            }
            let deadline = live.deadline().min(next_sweep);
            tokio::select! {
                biased;
                () = clock.sleep_until(deadline), if !live.overdue => {
                    let now = clock.now();
                    if live.pong_due.is_some_and(|due| now >= due) {
                        if waiting == 0 {
                            bump(&self.counters.silent, 1);
                            return Ended::Broken;
                        }
                        live.overdue = true;
                    }
                    if now >= live.next_ping {
                        let _ = outgoing.send(WsMessage::text(PING));
                        live.pinged(now);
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
                ready = self.deps.edges.ready(), if self.edges.has_kept() => match ready {
                    Ok(()) => self.edges.flush(self.deps.edges.as_ref(), &self.counters),
                    Err(_) => self.edges.drop_all(&self.counters),
                },
                Some(done) = self.rest.join_next(), if !self.rest.is_empty() => self.on_rest(done),
                event = reader.recv() => match event {
                    Some(ReaderEvent::Frame(frame)) => {
                        taken = taken.saturating_add(1);
                        if self.on_frame(&frame) {
                            bump(&self.counters.pongs, 1);
                            live.ponged();
                            breaks.reset();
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
        }
    }

    fn flush_subscriptions(&mut self, outgoing: &mpsc::UnboundedSender<WsMessage>) {
        if !self.to_subscribe.is_empty() {
            let message = ws::subscribe(&self.to_subscribe);
            self.to_subscribe.clear();
            let _ = outgoing.send(WsMessage::text(message));
        }
        if !self.to_unsubscribe.is_empty() {
            let message = ws::unsubscribe(&self.to_unsubscribe);
            self.to_unsubscribe.clear();
            let _ = outgoing.send(WsMessage::text(message));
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
                let Some(book) = self
                    .tokens
                    .get_mut(&token)
                    .and_then(|state| state.book.as_mut())
                else {
                    return;
                };
                match book.apply_price_change(&change) {
                    ChangeOutcome::Applied => {}
                    ChangeOutcome::Mismatch => {
                        bump(&self.counters.mismatches, 1);
                        self.queue.push(token);
                    }
                    ChangeOutcome::Stale | ChangeOutcome::NoSnapshot => return,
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
            let since = |at: UtcMillis| now.saturating_duration_since(at);
            if !state.needs_snapshot() && since(state.observed) >= SWEEP_EVERY {
                quiet.push(*token);
            }
            let fresh = state
                .last_book
                .unwrap_or(state.since)
                .max(state.last_rest.unwrap_or(state.since));
            let tried = state.last_rest.unwrap_or(state.since).max(state.since);
            if since(fresh) >= QUIET_AFTER
                || (state.needs_snapshot() && since(tried) >= RETRY_AFTER)
            {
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
        self.rest.spawn(async move {
            let fetched = resnapshots.fetch(&batch).await;
            (batch, fetched)
        });
    }

    fn on_rest(&mut self, done: Result<RestDone, JoinError>) {
        let books = match done {
            Ok((_, Ok(books))) => books,
            Ok((batch, Err(err))) => {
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

/// Sends what the shard queues, each within [`SEND_TIMEOUT`]; ends at the first failure or once
/// the shard drops its end.
async fn write(
    mut sink: SplitSink<WsStream, WsMessage>,
    mut queued: mpsc::UnboundedReceiver<WsMessage>,
    clock: Arc<dyn Clock>,
) {
    while let Some(message) = queued.recv().await {
        let sent = tokio::select! {
            biased;
            sent = sink.send(message) => sent.is_ok(),
            () = clock.sleep(SEND_TIMEOUT) => false,
        };
        if !sent {
            return;
        }
    }
}
