//! The writer thread: the one connection that writes (A §10.1).
//!
//! [`Writer::spawn`] starts the writer thread, which opens the write connection; callers send jobs
//! through a [`WriterHandle`] on one of two bounded lanes. Each loop iteration takes every job
//! queued at that moment, the control lane's before the facts lane's, and runs them in one
//! `BEGIN IMMEDIATE` transaction with one savepoint per job: a failing job rolls back alone, and
//! one COMMIT, which under `synchronous=FULL` is one WAL fsync, covers the whole group. A facts job
//! therefore waits at most one group however much control work keeps arriving, and a group is
//! never larger than the two lanes' capacities. The high-water `seq` is published after COMMIT,
//! then the jobs get their results.
//!
//! Only the writer controls the transaction: while a job's SQL runs, an authorizer refuses every
//! transaction and savepoint statement, so a job cannot commit, roll back or release anything but
//! through its result.
//!
//! The writer retries its own statements (BEGIN, SAVEPOINT, RELEASE, ROLLBACK TO, COMMIT) on
//! `SQLITE_BUSY`, each attempt having waited `busy_timeout` inside SQLite, until it has been shut
//! down: then it rolls back and answers the work left with [`StoreError::Closed`]. Any other
//! failure of them fails the whole group; when [`classify`] calls it fatal, the writer also stops,
//! and the process is expected to exit with code 75 (A §6.7).
//!
//! The writer never checkpoints while it runs (`wal_autocheckpoint=0`). Once a shutdown has let it
//! commit every queued job, it runs one `PRAGMA wal_checkpoint(TRUNCATE)` before it closes the
//! connection, so a clean stop does not leave the WAL behind at its full size: with the read
//! connections still open, closing the write connection does not checkpoint on its own. A reader
//! that keeps part of the WAL in use makes that checkpoint report busy, and a
//! [`CheckpointCut`] cuts it short when the shutdown deadline comes; either way the stop goes on,
//! and the next start recovers whatever the WAL still holds.
//!
//! Frozen by U00b2: `WriteLane`'s variants, `SeqAlloc` and the job signature of
//! `WriterHandle::run`.

use std::collections::VecDeque;
use std::fmt;
use std::num::NonZeroUsize;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;
use std::vec;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_store::error::{BackendError, StoreError, StoreResult};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, ErrorCode, InterruptHandle, Transaction, TransactionBehavior, ffi};
use tokio::sync::{oneshot, watch};

use crate::pragmas::{self, PragmaError};

/// The savepoint statements around each job. The name is distinctive so it cannot clash with a
/// savepoint a job opens itself.
const SAVEPOINT: &str = "SAVEPOINT polyzing_writer_job";
const RELEASE: &str = "RELEASE polyzing_writer_job";
const ROLLBACK_TO: &str = "ROLLBACK TO polyzing_writer_job";

/// Prepared statements the write connection keeps. Batches, claims, outcomes and rule writes share
/// it, and rusqlite's default of 16 is smaller than that set.
const WRITER_STATEMENTS: usize = 128;

/// The shortest `busy_timeout` the writer uses, so that a retry after `SQLITE_BUSY` always waits
/// inside SQLite instead of spinning.
const MIN_BUSY_TIMEOUT: Duration = Duration::from_millis(1);

/// The default [`WriterOptions::stop_checkpoint_busy_timeout`]. Short, because an interrupt cannot
/// end SQLite's busy wait, so this bounds how late a [`CheckpointCut`] can take effect.
pub const STOP_CHECKPOINT_BUSY_TIMEOUT: Duration = Duration::from_millis(500);

/// Default room in each lane. Callers keep few jobs in flight (the engine has one batch
/// outstanding), so a lane this full means the writer has fallen far behind. The two capacities
/// together also bound a group.
const LANE_CAPACITY: NonZeroUsize = nonzero(1_024);

/// `n` as a `NonZeroUsize`, for the constant defaults above, none of which is zero.
const fn nonzero(n: usize) -> NonZeroUsize {
    match NonZeroUsize::new(n) {
        Some(n) => n,
        None => NonZeroUsize::MIN,
    }
}

/// Which bounded queue a job waits in. Every group transaction runs the control jobs queued
/// so far before the facts jobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriteLane {
    /// Work someone is waiting on: web saves, delivery bookkeeping, batches that carry ingest
    /// replies.
    Control,
    /// Bulk work: batches of source facts, maintenance writes.
    Facts,
}

/// Hands out `seq` values inside one writer transaction, strictly increasing and in commit
/// order (A §10.1). Only the writer makes one.
///
/// The values a job took are handed out again when its savepoint or its group rolls back, so a
/// failed job leaves no gap.
#[derive(Debug)]
pub struct SeqAlloc {
    /// The last value handed out; the next is one above it.
    last: Seq,
}

impl SeqAlloc {
    /// The next `seq`.
    ///
    /// # Errors
    ///
    /// `SQLITE_FULL` once `i64::MAX` has been handed out, the answer SQLite gives when a rowid
    /// runs out.
    pub fn next_seq(&mut self) -> rusqlite::Result<Seq> {
        let next = self.last.checked_next().ok_or_else(|| {
            rusqlite::Error::SqliteFailure(
                ffi::Error::new(ffi::SQLITE_FULL),
                Some("seq is exhausted".to_owned()),
            )
        })?;
        self.last = next;
        Ok(next)
    }
}

/// How the writer treats a SQLite error (A §6.7, §10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    /// Another connection holds the lock: the statement is tried again.
    Busy,
    /// An I/O, full-disk or corruption error: the writer stops, and the process exits with code
    /// 75 for its supervisor to restart it.
    Fatal,
    /// Anything else: the work fails and the writer goes on.
    Other,
}

/// Classifies `error`: only `SQLITE_IOERR`, `SQLITE_FULL` and `SQLITE_CORRUPT` (with their
/// extended codes) are fatal, and only `SQLITE_BUSY` is retried.
///
/// The writer applies this to its own statements only. An error from a job's statement comes back
/// to the job's caller as the job's own error, and the writer keeps running: a full disk or I/O
/// error there rolls back the job, or the whole group when SQLite has already ended the
/// transaction. So the engine must pass its own job errors through `classify` to decide on exit
/// code 75.
#[must_use]
pub fn classify(error: &rusqlite::Error) -> ErrorClass {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy) => ErrorClass::Busy,
        Some(ErrorCode::SystemIoFailure | ErrorCode::DiskFull | ErrorCode::DatabaseCorrupt) => {
            ErrorClass::Fatal
        }
        _ => ErrorClass::Other,
    }
}

/// How a writer is sized. The default is what production runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterOptions {
    /// Jobs the control lane holds before `run` answers [`StoreError::Saturated`].
    pub control_capacity: NonZeroUsize,
    /// Jobs the facts lane holds before `run` answers [`StoreError::Saturated`].
    pub facts_capacity: NonZeroUsize,
    /// How long one attempt waits on another connection's lock before the writer tries again;
    /// raised to 1 ms when shorter.
    pub busy_timeout: Duration,
    /// How long the WAL checkpoint on a clean stop waits for a reader or another lock holder
    /// before it copies what it can and reports busy; raised to 1 ms when shorter and capped at
    /// SQLite's largest, `i32::MAX` ms. A cut cannot end this wait.
    pub stop_checkpoint_busy_timeout: Duration,
}

impl Default for WriterOptions {
    fn default() -> Self {
        Self {
            control_capacity: LANE_CAPACITY,
            facts_capacity: LANE_CAPACITY,
            busy_timeout: pragmas::BUSY_TIMEOUT,
            stop_checkpoint_busy_timeout: STOP_CHECKPOINT_BUSY_TIMEOUT,
        }
    }
}

/// Counts since the writer started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriterStats {
    /// Transactions committed on the write connection, counted by its commit hook. Under
    /// `synchronous=FULL` each is one WAL fsync.
    pub commits: u64,
    /// Writer statements tried again after `SQLITE_BUSY`.
    pub busy_retries: u64,
}

#[derive(Debug, Default)]
struct Counters {
    commits: AtomicU64,
    busy_retries: AtomicU64,
}

/// The writer thread, from its spawning side: hands out [`WriterHandle`]s and shuts it down.
///
/// Dropping it and every handle also stops the thread, once the jobs already queued are done.
#[derive(Debug)]
pub struct Writer {
    handle: WriterHandle,
    /// The thread's outcome, sent once it has closed the connection.
    stopped: oneshot::Receiver<StoreResult<()>>,
    /// Cuts the checkpoint on stop short.
    cut: CheckpointCut,
}

impl Writer {
    /// Starts the writer thread with the default [`WriterOptions`]; the thread opens and
    /// configures the write connection at `path`, creating the database if needed.
    ///
    /// `start` is the highest `seq` already committed in the database; the first value handed
    /// out is one above it. Blocks the calling thread until the writer thread reports that the
    /// connection is ready, which touches the database only from the writer thread.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when the database cannot be opened or configured, or the thread
    /// cannot start.
    pub fn spawn(path: &Path, start: Seq) -> StoreResult<Self> {
        Self::spawn_with(path, start, WriterOptions::default())
    }

    /// [`Writer::spawn`] with explicit `options`.
    ///
    /// # Errors
    ///
    /// As [`Writer::spawn`].
    pub fn spawn_with(path: &Path, start: Seq, options: WriterOptions) -> StoreResult<Self> {
        let counters = Arc::new(Counters::default());
        let queue = Arc::new(Queue::new(options));
        let (publish, high_water) = watch::channel(start);
        let (report, stopped) = oneshot::channel();
        let (opened, open_outcome) = mpsc::sync_channel::<Result<CheckpointCut, PragmaError>>(1);
        let path = path.to_owned();
        let thread_queue = Arc::clone(&queue);
        let thread_counters = Arc::clone(&counters);
        // Detached: shutdown learns the outcome from `report`, sent after the connection closed.
        thread::Builder::new()
            .name("polyzing-writer".to_owned())
            .spawn(move || {
                let in_job = Arc::new(AtomicBool::new(false));
                let conn = match open(&path, options.busy_timeout, &thread_counters, &in_job) {
                    Ok(conn) => conn,
                    Err(error) => {
                        // spawn waits for this answer, so the send cannot fail.
                        let _ = opened.send(Err(error));
                        return;
                    }
                };
                let cut = CheckpointCut::new(conn.get_interrupt_handle());
                let _ = opened.send(Ok(cut.clone()));
                let writer = WriterThread {
                    checkpoint_busy_timeout: options
                        .stop_checkpoint_busy_timeout
                        .max(MIN_BUSY_TIMEOUT),
                    cut,
                    conn,
                    queue: thread_queue,
                    seqs: SeqAlloc { last: start },
                    high_water: publish,
                    counters: thread_counters,
                    in_job,
                };
                // Nobody may be waiting for the outcome; the thread is done either way.
                let _ = report.send(writer.run());
            })
            .map_err(|error| StoreError::Backend(error.into()))?;
        let cut = match open_outcome.recv() {
            Ok(Ok(cut)) => cut,
            Ok(Err(error)) => return Err(StoreError::Backend(error.into())),
            Err(_) => {
                return Err(StoreError::Backend(
                    "the writer thread ended before opening the database".into(),
                ));
            }
        };
        Ok(Self {
            handle: WriterHandle {
                sender: Arc::new(Sender { queue }),
                high_water,
                counters,
            },
            stopped,
            cut,
        })
    }

    /// A handle for sending jobs.
    #[must_use]
    pub fn handle(&self) -> WriterHandle {
        self.handle.clone()
    }

    /// A handle that cuts short the WAL checkpoint the writer runs on a clean stop, for a
    /// shutdown whose deadline is near.
    #[must_use]
    pub fn checkpoint_cut(&self) -> CheckpointCut {
        self.cut.clone()
    }

    /// Stops taking jobs, lets the writer finish every job already queued, runs one
    /// `wal_checkpoint(TRUNCATE)`, and waits until its thread has closed the connection. Every
    /// handle answers [`StoreError::Closed`] from then on.
    ///
    /// The checkpoint's outcome is logged, never returned: a checkpoint that a reader blocks or
    /// that fails leaves the WAL for the next start to recover, and the stop still succeeds.
    ///
    /// If another connection keeps the database locked, the writer gives up after its next busy
    /// timeout instead of finishing: it rolls back, skips the checkpoint, and the jobs it could
    /// not commit get [`StoreError::Closed`].
    ///
    /// # Errors
    ///
    /// [`StoreError::Fatal`] when the writer had stopped on a fatal error, and
    /// [`StoreError::Closed`] if its thread ended without saying how.
    pub async fn shutdown(self) -> StoreResult<()> {
        self.handle.sender.queue.close();
        self.stopped.await.unwrap_or(Err(StoreError::Closed))
    }
}

/// Sends jobs to the writer thread. Cheap to clone.
#[derive(Clone, Debug)]
pub struct WriterHandle {
    sender: Arc<Sender>,
    high_water: watch::Receiver<Seq>,
    counters: Arc<Counters>,
}

impl WriterHandle {
    /// Runs `job` on the writer thread and returns its result once the transaction it ran in
    /// has committed.
    ///
    /// The job runs inside its own savepoint of a group transaction. If it returns `Err`, only
    /// its savepoint rolls back and the error comes back unchanged; if it returns `Ok`, the value
    /// comes back after COMMIT, never before. Writer failures arrive converted into `E`:
    /// `StoreError::Saturated` at once when `lane` is full, `StoreError::Closed` when the writer
    /// has stopped, and `StoreError::Fatal` when the group's COMMIT failed with an I/O,
    /// full-disk or corruption error, after which the process exits with code 75 (A §6.7).
    ///
    /// A job holds the only write connection: it must not wait on anything but SQLite.
    pub async fn run<T, E, F>(&self, lane: WriteLane, job: F) -> Result<T, E>
    where
        F: FnOnce(&Transaction<'_>, &mut SeqAlloc) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
    {
        let (reply, answer) = oneshot::channel();
        self.sender.queue.push(lane, Box::new(Job { job, reply }))?;
        // The writer answers every job it takes, so a dropped reply means its thread is gone.
        answer
            .await
            .unwrap_or_else(|_| Err(E::from(StoreError::Closed)))
    }

    /// The highest `seq` committed so far, starting at the writer's `start`. It changes after a
    /// COMMIT and before that group's jobs get their results, and closes once the writer has
    /// committed its last group, before its checkpoint on stop, so whoever waits for it need not
    /// wait for the checkpoint too. The receiver starts with the current value marked as seen.
    #[must_use]
    pub fn high_water(&self) -> watch::Receiver<Seq> {
        let mut high_water = self.high_water.clone();
        high_water.mark_unchanged();
        high_water
    }

    /// Commit and busy-retry counts since the writer started.
    #[must_use]
    pub fn stats(&self) -> WriterStats {
        WriterStats {
            commits: self.counters.commits.load(Ordering::Relaxed),
            busy_retries: self.counters.busy_retries.load(Ordering::Relaxed),
        }
    }
}

/// Cuts short the WAL checkpoint the writer runs on a clean stop. Cheap to clone.
///
/// A cut before the checkpoint starts makes the writer skip it; a cut while it runs interrupts it,
/// which SQLite notices between pages. A cut while the writer still commits queued jobs touches
/// only the checkpoint, and cutting again is harmless. A cutoff set with
/// [`CheckpointCut::cut_from`] is checked by the writer itself as it starts the checkpoint.
#[derive(Clone)]
pub struct CheckpointCut(Arc<CutState>);

struct CutState {
    gate: Mutex<Gate>,
    interrupt: InterruptHandle,
}

struct Gate {
    phase: CheckpointPhase,
    /// From this time on its clock, the checkpoint no longer starts.
    cutoff: Option<(Arc<dyn Clock>, UtcMillis)>,
}

/// Where the writer is with its checkpoint on stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckpointPhase {
    /// Not reached yet.
    Pending,
    /// Running.
    Running,
    /// Cut before it started: the writer skips it.
    Cut,
    /// Ended or skipped.
    Done,
}

impl CheckpointCut {
    fn new(interrupt: InterruptHandle) -> Self {
        Self(Arc::new(CutState {
            gate: Mutex::new(Gate {
                phase: CheckpointPhase::Pending,
                cutoff: None,
            }),
            interrupt,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Gate> {
        // Every update under the lock is a single assignment, so the gate stays valid even after
        // a panic elsewhere poisoned it.
        self.0.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The checkpoint does not start once `clock` has reached `at`, however late the caller gets
    /// to [`CheckpointCut::cut`]. A checkpoint already running then needs that cut to stop.
    pub fn cut_from(&self, clock: Arc<dyn Clock>, at: UtcMillis) {
        self.lock().cutoff = Some((clock, at));
    }

    /// Cuts the checkpoint short: the writer skips it if it has not started, and SQLite stops it
    /// if it runs.
    ///
    /// SQLite drops an interrupt that arrives in the instant before its statement starts, so a
    /// caller that must bound the checkpoint calls this again until the writer has stopped.
    pub fn cut(&self) {
        let mut gate = self.lock();
        match gate.phase {
            CheckpointPhase::Pending => gate.phase = CheckpointPhase::Cut,
            // Under the lock: the writer marks the checkpoint done before any later statement, so
            // the interrupt reaches nothing but the checkpoint.
            CheckpointPhase::Running => self.0.interrupt.interrupt(),
            CheckpointPhase::Cut | CheckpointPhase::Done => {}
        }
    }

    /// The writer is about to checkpoint: false when a cut came first or the cutoff has passed.
    fn start(&self) -> bool {
        let mut gate = self.lock();
        let past_cutoff = gate
            .cutoff
            .as_ref()
            .is_some_and(|(clock, at)| clock.now() >= *at);
        let starts = gate.phase == CheckpointPhase::Pending && !past_cutoff;
        gate.phase = if starts {
            CheckpointPhase::Running
        } else {
            CheckpointPhase::Done
        };
        starts
    }

    fn finish(&self) {
        self.lock().phase = CheckpointPhase::Done;
    }
}

impl fmt::Debug for CheckpointCut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let gate = self.lock();
        f.debug_struct("CheckpointCut")
            .field("phase", &gate.phase)
            .field("cutoff", &gate.cutoff.as_ref().map(|(_, at)| at))
            .finish_non_exhaustive()
    }
}

/// The sending side shared by every handle. When the last handle goes, the queue closes and the
/// writer thread stops after the jobs already queued.
#[derive(Debug)]
struct Sender {
    queue: Arc<Queue>,
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.queue.close();
    }
}

/// The two bounded lanes between the handles and the writer thread.
struct Queue {
    lanes: Mutex<Lanes>,
    /// Signalled when a job arrives or the queue closes.
    arrived: Condvar,
    control_capacity: usize,
    facts_capacity: usize,
}

#[derive(Default)]
struct Lanes {
    control: VecDeque<Box<dyn Queued>>,
    facts: VecDeque<Box<dyn Queued>>,
    closed: bool,
}

impl Lanes {
    fn is_empty(&self) -> bool {
        self.control.is_empty() && self.facts.is_empty()
    }
}

impl Queue {
    fn new(options: WriterOptions) -> Self {
        Self {
            lanes: Mutex::new(Lanes::default()),
            arrived: Condvar::new(),
            control_capacity: options.control_capacity.get(),
            facts_capacity: options.facts_capacity.get(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Lanes> {
        // Every update under the lock is a single push, drain or flag, so the lanes stay valid
        // even after a panic elsewhere poisoned it.
        self.lanes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `job` on `lane`, or refuses it at once.
    fn push(&self, lane: WriteLane, job: Box<dyn Queued>) -> StoreResult<()> {
        let mut lanes = self.lock();
        if lanes.closed {
            return Err(StoreError::Closed);
        }
        let (queue, capacity) = match lane {
            WriteLane::Control => (&mut lanes.control, self.control_capacity),
            WriteLane::Facts => (&mut lanes.facts, self.facts_capacity),
        };
        if queue.len() >= capacity {
            return Err(StoreError::Saturated);
        }
        queue.push_back(job);
        drop(lanes);
        self.arrived.notify_one();
        Ok(())
    }

    /// Waits for a job, then takes every queued job, the control lane's first. `None` once the
    /// queue is closed and empty.
    fn take(&self) -> Option<Vec<Box<dyn Queued>>> {
        let mut guard = self
            .arrived
            .wait_while(self.lock(), |lanes| lanes.is_empty() && !lanes.closed)
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() {
            return None;
        }
        let lanes = &mut *guard;
        let control = lanes.control.drain(..);
        Some(control.chain(lanes.facts.drain(..)).collect())
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Takes no more jobs; the writer finishes the queued ones.
    fn close(&self) {
        self.lock().closed = true;
        self.arrived.notify_all();
    }

    /// Takes no more jobs and answers every queued one with [`StoreError::Closed`].
    fn close_and_refuse(&self) {
        let queued: Vec<Box<dyn Queued>> = {
            let mut guard = self.lock();
            let lanes = &mut *guard;
            lanes.closed = true;
            let control = lanes.control.drain(..);
            control.chain(lanes.facts.drain(..)).collect()
        };
        for job in queued {
            job.refuse(StoreError::Closed);
        }
    }
}

impl fmt::Debug for Queue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Queue")
            .field("control_capacity", &self.control_capacity)
            .field("facts_capacity", &self.facts_capacity)
            .finish_non_exhaustive()
    }
}

/// A queued job with its reply channel, erased so one queue holds jobs of every type.
trait Queued: Send {
    /// Runs the job. `Some` when it succeeded and its value waits for COMMIT; `None` when it
    /// failed or panicked, and its caller already has the error.
    fn run(
        self: Box<Self>,
        tx: &Transaction<'_>,
        seqs: &mut SeqAlloc,
    ) -> Option<Box<dyn Succeeded>>;

    /// Answers `error` without running the job.
    fn refuse(self: Box<Self>, error: StoreError);
}

/// A job that succeeded, waiting for its group to commit.
trait Succeeded: Send {
    /// The group committed: sends the value.
    fn deliver(self: Box<Self>);

    /// The group rolled back: sends `error` instead.
    fn refuse(self: Box<Self>, error: StoreError);
}

struct Job<F, T, E> {
    job: F,
    reply: oneshot::Sender<Result<T, E>>,
}

struct Ready<T, E> {
    value: T,
    reply: oneshot::Sender<Result<T, E>>,
}

impl<F, T, E> Queued for Job<F, T, E>
where
    F: FnOnce(&Transaction<'_>, &mut SeqAlloc) -> Result<T, E> + Send + 'static,
    T: Send + 'static,
    E: From<StoreError> + Send + 'static,
{
    fn run(
        self: Box<Self>,
        tx: &Transaction<'_>,
        seqs: &mut SeqAlloc,
    ) -> Option<Box<dyn Succeeded>> {
        let Self { job, reply } = *self;
        // A panicking job must not take the writer down with it: its savepoint rolls back like any
        // other failure, and its caller gets an error.
        let error = match panic::catch_unwind(AssertUnwindSafe(|| job(tx, seqs))) {
            Ok(Ok(value)) => {
                let ready: Box<dyn Succeeded> = Box::new(Ready { value, reply });
                return Some(ready);
            }
            Ok(Err(error)) => error,
            Err(_) => {
                tracing::error!("a writer job panicked; its savepoint rolls back");
                E::from(StoreError::Backend("the writer job panicked".into()))
            }
        };
        // The caller may have stopped waiting; the savepoint rolls back either way.
        let _ = reply.send(Err(error));
        None
    }

    fn refuse(self: Box<Self>, error: StoreError) {
        let _ = self.reply.send(Err(E::from(error)));
    }
}

impl<T, E> Succeeded for Ready<T, E>
where
    T: Send + 'static,
    E: From<StoreError> + Send + 'static,
{
    fn deliver(self: Box<Self>) {
        let Self { value, reply } = *self;
        let _ = reply.send(Ok(value));
    }

    fn refuse(self: Box<Self>, error: StoreError) {
        let _ = self.reply.send(Err(E::from(error)));
    }
}

/// Everything the writer thread owns.
struct WriterThread {
    /// The `busy_timeout` of the checkpoint on stop.
    checkpoint_busy_timeout: Duration,
    cut: CheckpointCut,
    conn: Connection,
    queue: Arc<Queue>,
    seqs: SeqAlloc,
    high_water: watch::Sender<Seq>,
    counters: Arc<Counters>,
    /// Set while a job's own code runs, for the authorizer installed by [`open`].
    in_job: Arc<AtomicBool>,
}

impl WriterThread {
    /// Commits groups until the queue is closed and empty or something stops the writer, then
    /// closes the connection: after the last group of a clean stop, it checkpoints first.
    fn run(self) -> StoreResult<()> {
        let Self {
            checkpoint_busy_timeout,
            cut,
            conn,
            queue,
            mut seqs,
            high_water,
            counters,
            in_job,
        } = self;
        let db = Db {
            conn: &conn,
            counters: &counters,
            queue: &queue,
            in_job: &in_job,
        };
        let mut outcome = Ok(());
        let mut drained = true;
        while let Some(group) = queue.take() {
            if let Err(stop) = commit_group(db, &mut seqs, &high_water, group) {
                drained = false;
                queue.close_and_refuse();
                if stop.severity == Severity::Fatal {
                    tracing::error!(%stop, "the writer stopped on a fatal storage error");
                    outcome = Err(stop.to_store_error());
                } else {
                    tracing::warn!(%stop, "the writer shut down with the database still locked");
                }
                break;
            }
        }
        // Every commit is published: a live stream or the web's close grace waiting for this
        // close must not also wait for the checkpoint.
        drop(high_water);
        if drained {
            checkpoint_on_stop(&conn, &cut, checkpoint_busy_timeout);
        }
        if let Err((_, error)) = conn.close() {
            tracing::error!(%error, "closing the write connection failed");
        }
        outcome
    }
}

/// What the checkpoint on a clean stop did.
#[derive(Debug)]
enum StopCheckpoint {
    /// Every frame is in the database file and the WAL is truncated to zero bytes; SQLite then
    /// reports the pages of the emptied WAL, normally both zero.
    Truncated { wal_pages: i64, checkpointed: i64 },
    /// A reader or another lock holder kept the WAL in use: `checkpointed` of its `wal_pages`
    /// were copied, and the WAL keeps its size.
    Busy { wal_pages: i64, checkpointed: i64 },
    /// A cut or the cutoff came before it started.
    Skipped,
    /// SQLite refused it, or a cut interrupted it.
    Failed(rusqlite::Error),
}

/// Runs the checkpoint on stop ([`stop_checkpoint`]), waiting at most `busy_timeout` for a
/// reader or another lock holder, and logs the outcome once. Every job has been answered by now,
/// so the checkpoint delays no commit; whatever it leaves in the WAL, the next start recovers.
fn checkpoint_on_stop(
    conn: &Connection,
    cut: &CheckpointCut,
    busy_timeout: Duration,
) -> StopCheckpoint {
    // Saturating: rusqlite's own busy_timeout panics past i32::MAX ms.
    let outcome = match pragmas::set_busy_timeout(conn, busy_timeout) {
        Ok(()) => stop_checkpoint(conn, cut),
        Err(error) => StopCheckpoint::Failed(error),
    };
    match &outcome {
        StopCheckpoint::Truncated {
            wal_pages,
            checkpointed,
        } => tracing::info!(
            busy = false,
            wal_pages,
            checkpointed_pages = checkpointed,
            "checkpointed and truncated the WAL on stop"
        ),
        StopCheckpoint::Busy {
            wal_pages,
            checkpointed,
        } => tracing::warn!(
            busy = true,
            wal_pages,
            checkpointed_pages = checkpointed,
            "the checkpoint on stop was busy (a reader or another lock holder), so the WAL stays in place; the next start recovers from it"
        ),
        StopCheckpoint::Skipped => tracing::warn!(
            "the shutdown deadline came before the WAL checkpoint on stop; the next start recovers from the WAL"
        ),
        StopCheckpoint::Failed(error) => tracing::warn!(
            %error,
            "the WAL checkpoint on stop did not finish; the next start recovers from the WAL"
        ),
    }
    outcome
}

/// `PRAGMA wal_checkpoint(TRUNCATE)` on the write connection with its current busy handler,
/// unless `cut` stops it from starting.
fn stop_checkpoint(conn: &Connection, cut: &CheckpointCut) -> StopCheckpoint {
    if !cut.start() {
        return StopCheckpoint::Skipped;
    }
    let ran = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok((row.get::<_, i64>(0)?, row.get(1)?, row.get(2)?))
    });
    cut.finish();
    match ran {
        Ok((0, wal_pages, checkpointed)) => StopCheckpoint::Truncated {
            wal_pages,
            checkpointed,
        },
        Ok((_, wal_pages, checkpointed)) => StopCheckpoint::Busy {
            wal_pages,
            checkpointed,
        },
        Err(error) => StopCheckpoint::Failed(error),
    }
}

/// Runs `group` in one transaction and answers every job in it. `Err` only when the writer must
/// stop: a fatal failure, or a shutdown while the database stayed locked.
fn commit_group(
    db: Db<'_>,
    seqs: &mut SeqAlloc,
    high_water: &watch::Sender<Seq>,
    group: Vec<Box<dyn Queued>>,
) -> Result<(), StatementError> {
    let begin = db.retrying("BEGIN IMMEDIATE", |conn| {
        Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
    });
    let tx = match begin {
        Ok(tx) => tx,
        Err(error) => {
            refuse_all(group, &error);
            return stop_if_needed(error);
        }
    };
    let before = seqs.last;
    let mut done = Vec::with_capacity(group.len());
    let mut pending = group.into_iter();
    let outcome = run_jobs(db, &tx, seqs, &mut pending, &mut done).and_then(|()| db.exec("COMMIT"));
    if let Err(error) = outcome {
        seqs.last = before;
        // Rolls back unless SQLite already did, as it does after some errors.
        let rollback = tx.finish();
        for job in done {
            job.refuse(error.to_store_error());
        }
        refuse_all(pending, &error);
        if let Err(rollback) = rollback {
            let rollback = StatementError::new("ROLLBACK", &rollback);
            if rollback.severity == Severity::Fatal && error.severity != Severity::Fatal {
                return Err(rollback);
            }
            tracing::warn!(%rollback, "rolling back a failed group");
        }
        return stop_if_needed(error);
    }
    let last = seqs.last;
    high_water.send_if_modified(|high| {
        let rises = *high < last;
        if rises {
            *high = last;
        }
        rises
    });
    for job in done {
        job.deliver();
    }
    Ok(())
}

/// Runs each job in its own savepoint, until the jobs run out or one of the writer's own
/// statements fails.
fn run_jobs(
    db: Db<'_>,
    tx: &Transaction<'_>,
    seqs: &mut SeqAlloc,
    pending: &mut vec::IntoIter<Box<dyn Queued>>,
    done: &mut Vec<Box<dyn Succeeded>>,
) -> Result<(), StatementError> {
    for job in pending.by_ref() {
        if let Err(error) = db.exec(SAVEPOINT) {
            job.refuse(error.to_store_error());
            return Err(error);
        }
        let before = seqs.last;
        db.in_job.store(true, Ordering::Relaxed);
        let ran = job.run(tx, seqs);
        db.in_job.store(false, Ordering::Relaxed);
        match ran {
            Some(succeeded) => {
                if let Err(error) = db.exec(RELEASE) {
                    succeeded.refuse(error.to_store_error());
                    return Err(error);
                }
                done.push(succeeded);
            }
            None => {
                seqs.last = before;
                db.exec(ROLLBACK_TO)?;
                db.exec(RELEASE)?;
            }
        }
    }
    Ok(())
}

fn refuse_all(jobs: impl IntoIterator<Item = Box<dyn Queued>>, error: &StatementError) {
    for job in jobs {
        job.refuse(error.to_store_error());
    }
}

/// `Err` when `error` must stop the writer; any other failure ends only its group.
fn stop_if_needed(error: StatementError) -> Result<(), StatementError> {
    if error.severity == Severity::Group {
        tracing::warn!(%error, "a writer group failed; each of its jobs gets the error");
        return Ok(());
    }
    Err(error)
}

/// What a failed writer statement ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Severity {
    /// Only its group: every job in it gets [`StoreError::Backend`].
    Group,
    /// The writer: an I/O, full-disk or corruption error ([`StoreError::Fatal`]).
    Fatal,
    /// The writer: it was shut down while another connection kept the database locked
    /// ([`StoreError::Closed`]).
    ShutDown,
}

/// One of the writer's own statements failed. Every job of the group gets a copy.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{statement} failed: {message}")]
struct StatementError {
    statement: &'static str,
    severity: Severity,
    message: String,
}

impl StatementError {
    fn new(statement: &'static str, error: &rusqlite::Error) -> Self {
        let severity = match classify(error) {
            ErrorClass::Fatal => Severity::Fatal,
            ErrorClass::Busy | ErrorClass::Other => Severity::Group,
        };
        Self {
            statement,
            severity,
            message: error.to_string(),
        }
    }

    fn to_store_error(&self) -> StoreError {
        let source: BackendError = Box::new(self.clone());
        match self.severity {
            Severity::Group => StoreError::Backend(source),
            Severity::Fatal => StoreError::Fatal(source),
            Severity::ShutDown => StoreError::Closed,
        }
    }
}

/// The write connection, for the writer's own statements.
#[derive(Clone, Copy)]
struct Db<'c> {
    conn: &'c Connection,
    counters: &'c Counters,
    queue: &'c Queue,
    in_job: &'c AtomicBool,
}

impl<'c> Db<'c> {
    /// Calls `attempt` until it stops failing with `SQLITE_BUSY`, or until the writer has been shut
    /// down. Each failed attempt has already waited `busy_timeout` inside SQLite.
    fn retrying<T>(
        self,
        statement: &'static str,
        mut attempt: impl FnMut(&'c Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StatementError> {
        loop {
            let error = match attempt(self.conn) {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            if classify(&error) != ErrorClass::Busy {
                return Err(StatementError::new(statement, &error));
            }
            self.counters.busy_retries.fetch_add(1, Ordering::Relaxed);
            if self.queue.is_closed() {
                return Err(StatementError {
                    statement,
                    severity: Severity::ShutDown,
                    message: error.to_string(),
                });
            }
            tracing::warn!(statement, %error, "another connection holds the lock; retrying");
        }
    }

    fn exec(self, sql: &'static str) -> Result<(), StatementError> {
        self.retrying(sql, |conn| conn.execute_batch(sql))
    }
}

/// Opens and configures the write connection, with a commit hook that counts its commits and an
/// authorizer that refuses transaction control while `in_job` is set.
fn open(
    path: &Path,
    busy_timeout: Duration,
    counters: &Arc<Counters>,
    in_job: &Arc<AtomicBool>,
) -> Result<Connection, PragmaError> {
    let mut conn = Connection::open(path)?;
    pragmas::configure_writer(&conn, busy_timeout.max(MIN_BUSY_TIMEOUT))?;
    conn.set_prepared_statement_cache_capacity(WRITER_STATEMENTS);
    let counters = Arc::clone(counters);
    conn.commit_hook(Some(move || {
        counters.commits.fetch_add(1, Ordering::Relaxed);
        // false lets the commit go ahead.
        false
    }))?;
    let in_job = Arc::clone(in_job);
    conn.authorizer(Some(move |context: AuthContext<'_>| {
        let controls_transaction = matches!(
            context.action,
            AuthAction::Transaction { .. } | AuthAction::Savepoint { .. }
        );
        if controls_transaction && in_job.load(Ordering::Relaxed) {
            Authorization::Deny
        } else {
            Authorization::Allow
        }
    }))?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::path::{Path, PathBuf};

    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    /// Every event logged on the thread it is the default for, as its level and fields.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<String>>>);

    impl Logs {
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    struct Fields(String);

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            write!(self.0, " {}={value:?}", field.name()).unwrap();
        }
    }

    impl Subscriber for Logs {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields(event.metadata().level().to_string());
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    /// A database in WAL holding 100 rows of 4 KiB, all of them still in the WAL, and its write
    /// connection, configured as the writer's.
    fn written(dir: &TempDir) -> (Connection, PathBuf) {
        let path = dir.path().join("polyzing.db");
        let conn = Connection::open(&path).unwrap();
        pragmas::configure_writer(&conn, MIN_BUSY_TIMEOUT).unwrap();
        conn.execute_batch(
            "CREATE TABLE t (body BLOB NOT NULL) STRICT;
             WITH RECURSIVE i(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM i WHERE k < 100)
             INSERT INTO t SELECT randomblob(4096) FROM i;",
        )
        .unwrap();
        (conn, path)
    }

    fn wal_bytes(path: &Path) -> u64 {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        fs::metadata(wal).map_or(0, |meta| meta.len())
    }

    fn rows(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0))
            .unwrap()
    }

    fn checkpoint_logged(conn: &Connection, cut: &CheckpointCut) -> (StopCheckpoint, Vec<String>) {
        let logs = Logs::default();
        let outcome = tracing::subscriber::with_default(logs.clone(), || {
            checkpoint_on_stop(conn, cut, MIN_BUSY_TIMEOUT)
        });
        (outcome, logs.take())
    }

    #[test]
    fn a_checkpoint_on_stop_truncates_the_wal_and_logs_it_once() {
        let dir = TempDir::new().unwrap();
        let (conn, path) = written(&dir);
        assert!(wal_bytes(&path) > 0);
        let cut = CheckpointCut::new(conn.get_interrupt_handle());

        let (outcome, logged) = checkpoint_logged(&conn, &cut);
        assert!(
            matches!(outcome, StopCheckpoint::Truncated { .. }),
            "{outcome:?}"
        );
        assert_eq!(wal_bytes(&path), 0);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].starts_with("INFO"), "{logged:?}");
        for field in ["busy=false", "wal_pages=0", "checkpointed_pages=0"] {
            assert!(logged[0].contains(field), "{field} missing: {logged:?}");
        }
        assert_eq!(rows(&conn), 100);
    }

    #[test]
    fn a_checkpoint_a_reader_blocks_is_logged_once_as_busy_with_its_pages() {
        let dir = TempDir::new().unwrap();
        let (conn, path) = written(&dir);
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(rows(&reader), 100);
        let before = wal_bytes(&path);
        let cut = CheckpointCut::new(conn.get_interrupt_handle());

        let (outcome, logged) = checkpoint_logged(&conn, &cut);
        let busy = match outcome {
            StopCheckpoint::Busy {
                wal_pages,
                checkpointed,
            } => Some((wal_pages, checkpointed)),
            _ => None,
        };
        let (wal_pages, checkpointed) = busy.expect("the checkpoint reports busy");
        // The reader's snapshot is the whole WAL, so every page is copied; only the truncation
        // waits for it.
        assert!(wal_pages > 0);
        assert_eq!(checkpointed, wal_pages);
        assert_eq!(wal_bytes(&path), before);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].starts_with("WARN"), "{logged:?}");
        for field in [
            "busy=true".to_owned(),
            format!("wal_pages={wal_pages}"),
            format!("checkpointed_pages={checkpointed}"),
        ] {
            assert!(logged[0].contains(&field), "{field} missing: {logged:?}");
        }
        reader.execute_batch("COMMIT").unwrap();
    }

    #[test]
    fn a_cut_before_the_checkpoint_skips_it_and_later_cuts_change_nothing() {
        let dir = TempDir::new().unwrap();
        let (conn, path) = written(&dir);
        let before = wal_bytes(&path);
        let cut = CheckpointCut::new(conn.get_interrupt_handle());
        cut.cut();
        cut.cut();

        let (outcome, logged) = checkpoint_logged(&conn, &cut);
        assert!(matches!(outcome, StopCheckpoint::Skipped), "{outcome:?}");
        assert_eq!(wal_bytes(&path), before);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].starts_with("WARN"), "{logged:?}");
        // A cut once the checkpoint is over interrupts nothing that follows.
        cut.cut();
        assert_eq!(rows(&conn), 100);
    }

    #[test]
    fn a_cut_after_a_finished_checkpoint_interrupts_nothing() {
        let dir = TempDir::new().unwrap();
        let (conn, _path) = written(&dir);
        let cut = CheckpointCut::new(conn.get_interrupt_handle());
        let (outcome, _) = checkpoint_logged(&conn, &cut);
        assert!(
            matches!(outcome, StopCheckpoint::Truncated { .. }),
            "{outcome:?}"
        );
        cut.cut();
        assert_eq!(rows(&conn), 100);
    }
    /// Set by [`blocked`] once the checkpoint is inside SQLite's busy wait.
    static IN_BUSY_WAIT: AtomicBool = AtomicBool::new(false);
    /// Makes [`blocked`] give up waiting.
    static GIVE_UP: AtomicBool = AtomicBool::new(false);

    /// A busy handler that waits, spinning, until [`GIVE_UP`].
    fn blocked(_attempts: i32) -> bool {
        IN_BUSY_WAIT.store(true, Ordering::SeqCst);
        !GIVE_UP.load(Ordering::SeqCst)
    }

    #[test]
    fn a_cut_interrupts_a_checkpoint_that_is_running() {
        let dir = TempDir::new().unwrap();
        let (mut conn, path) = written(&dir);
        // A reader whose snapshot ends before the next writes: the checkpoint must wait for it
        // before it may copy those frames, and copies the earlier ones once it gives up.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(rows(&reader), 100);
        conn.execute_batch(
            "WITH RECURSIVE i(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM i WHERE k < 100)
             INSERT INTO t SELECT randomblob(4096) FROM i;",
        )
        .unwrap();
        conn.busy_handler(Some(blocked)).unwrap();
        let cut = CheckpointCut::new(conn.get_interrupt_handle());

        let running = {
            let cut = cut.clone();
            std::thread::spawn(move || stop_checkpoint(&conn, &cut))
        };
        while !IN_BUSY_WAIT.load(Ordering::SeqCst) && !running.is_finished() {
            std::thread::yield_now();
        }
        assert!(
            IN_BUSY_WAIT.load(Ordering::SeqCst),
            "the checkpoint never waited"
        );
        // The statement is running, so the interrupt stays set until SQLite checks it.
        cut.cut();
        GIVE_UP.store(true, Ordering::SeqCst);
        let outcome = running.join().unwrap();
        assert!(
            matches!(
                &outcome,
                StopCheckpoint::Failed(error)
                    if error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted)
            ),
            "{outcome:?}"
        );
        reader.execute_batch("COMMIT").unwrap();
        assert_eq!(rows(&reader), 200);
    }

    #[test]
    fn a_cutoff_already_passed_stops_the_checkpoint_from_starting() {
        let dir = TempDir::new().unwrap();
        let (conn, path) = written(&dir);
        let before = wal_bytes(&path);
        let manual = ManualClock::new(UtcMillis::UNIX_EPOCH);
        let cut = CheckpointCut::new(conn.get_interrupt_handle());
        cut.cut_from(Arc::new(manual.clone()), UtcMillis::UNIX_EPOCH);

        let outcome = stop_checkpoint(&conn, &cut);
        assert!(matches!(outcome, StopCheckpoint::Skipped), "{outcome:?}");
        assert_eq!(wal_bytes(&path), before);
        assert_eq!(rows(&conn), 100);
    }

    #[test]
    fn a_cutoff_still_ahead_lets_the_checkpoint_run() {
        let dir = TempDir::new().unwrap();
        let (conn, path) = written(&dir);
        let manual = ManualClock::new(UtcMillis::UNIX_EPOCH);
        let cut = CheckpointCut::new(conn.get_interrupt_handle());
        let at = UtcMillis::UNIX_EPOCH.saturating_add(Duration::from_millis(1));
        cut.cut_from(Arc::new(manual.clone()), at);

        let outcome = stop_checkpoint(&conn, &cut);
        assert!(
            matches!(outcome, StopCheckpoint::Truncated { .. }),
            "{outcome:?}"
        );
        assert_eq!(wal_bytes(&path), 0);
    }
}
