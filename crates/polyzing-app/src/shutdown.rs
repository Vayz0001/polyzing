//! Graceful shutdown: stop intake, drain the engine, flush the writer, stop actors, within 10 s,
//! by triggering each component's `StopTrigger` in turn (A §2).
//!
//! [`Supervisor`] holds every started component's stop trigger and watches its tasks. While the
//! app runs, the first task to end is a failure, as every task runs until its stop signal.
//! [`Supervisor::stop`] then stops the components in this order:
//! 1. the web stops accepting connections (intake), while requests in flight finish;
//! 2. the engine drains its lanes and commits what it holds;
//! 3. delivery actors and every other component stop taking work and record the outcome of each
//!    request in flight, which needs the writer, so they finish before it closes;
//! 4. the writer commits its queued jobs (flush), checkpoints the WAL unless the deadline is
//!    near, and closes, and the maintenance thread stops;
//! 5. the web's last connections end: live streams close once the writer has.
//!
//! The whole sequence has [`SHUTDOWN_LIMIT`] on the app's clock. Past it every task still running
//! is aborted and the result is `RunError::ShutdownTimedOut`. The store is closed even then,
//! within [`CLOSE_GRACE`] more: while its writer may run, the instance lock must stay held, and
//! [`Stopped::writer_stopped`] tells the caller whether it may release it. A fatal storage error
//! seen at any point wins, so the process still exits with code 75.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, Sleep, UtcMillis};
use polyzing_core::seams::{StopSignal, StopTrigger};
use polyzing_store::error::StoreError;
use polyzing_store_sqlite::store::SqliteStore;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinError};

use crate::run::{Contributions, RunError};
use crate::start::{Component, ComponentName, TaskError};

/// The longest a shutdown may take (A §2).
pub const SHUTDOWN_LIMIT: Duration = Duration::from_secs(10);

/// How long the store gets to close once [`SHUTDOWN_LIMIT`] has passed before it closed.
pub const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// How a shutdown ended.
#[derive(Debug)]
#[must_use]
pub struct Stopped {
    /// The failure that ended the run, the first error seen while stopping (a fatal one
    /// first), or `RunError::ShutdownTimedOut`.
    pub outcome: Result<(), RunError>,
    /// Whether the writer thread has stopped. Until it has, another process must not open the
    /// database, so the caller keeps the instance lock for the rest of the process's life.
    pub writer_stopped: bool,
}

/// One task's end, as its watcher saw it.
struct TaskEnd {
    component: ComponentName,
    task: &'static str,
    outcome: Result<Result<(), TaskError>, JoinError>,
}

/// A started component's stop trigger and its tasks still running.
struct Started {
    stop: StopTrigger,
    /// Whether its stop was triggered, after which a task ending without an error is expected.
    asked: bool,
    running: usize,
    aborts: Vec<AbortHandle>,
}

/// Every started component, its tasks watched.
pub struct Supervisor {
    started: HashMap<ComponentName, Started>,
    ends_tx: mpsc::UnboundedSender<TaskEnd>,
    ends: mpsc::UnboundedReceiver<TaskEnd>,
    /// The error to report: the first, or the first fatal one.
    error: Option<RunError>,
}

impl fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let running: Vec<_> = self
            .started
            .iter()
            .map(|(name, started)| (name.as_str(), started.running))
            .collect();
        f.debug_struct("Supervisor")
            .field("running", &running)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    /// A supervisor of no component yet.
    #[must_use]
    pub fn new() -> Self {
        let (ends_tx, ends) = mpsc::unbounded_channel();
        Self {
            started: HashMap::new(),
            ends_tx,
            ends,
            error: None,
        }
    }

    /// Takes over `component`'s stop trigger and tasks and returns its contributions.
    pub fn watch(&mut self, component: Component) -> Contributions {
        let Component {
            name,
            stop,
            tasks,
            senders,
            kind_ops,
            web,
        } = component;
        let mut aborts = Vec::with_capacity(tasks.len());
        for task in &tasks {
            aborts.push(task.handle.abort_handle());
        }
        let running = tasks.len();
        for task in tasks {
            let ends = self.ends_tx.clone();
            let task_name = task.name;
            // The watcher ends with its task, which ends by its stop signal or by abort.
            drop(tokio::spawn(async move {
                let outcome = task.handle.await;
                // The receiver lives as long as the supervisor; once it is gone nobody waits.
                let _ = ends.send(TaskEnd {
                    component: name,
                    task: task_name,
                    outcome,
                });
            }));
        }
        let previous = self.started.insert(
            name,
            Started {
                stop,
                asked: false,
                running,
                aborts,
            },
        );
        if let Some(previous) = previous {
            // Each component starts once; a second start would orphan the first one's tasks.
            previous.stop.stop();
        }
        Contributions {
            senders,
            kind_ops,
            web,
        }
    }

    /// Waits until `shutdown` fires or a task ends, which while running is a failure. Returns
    /// that failure, or `None` for a requested shutdown.
    pub async fn until_stop(&mut self, shutdown: &StopSignal) -> Option<RunError> {
        let requested = shutdown.stopped();
        tokio::pin!(requested);
        loop {
            tokio::select! {
                biased;
                () = &mut requested => return None,
                end = self.ends.recv() => match end {
                    Some(end) => {
                        if let Some(error) = self.ended(end) {
                            return Some(error);
                        }
                    }
                    // The supervisor holds a sender, so the channel never closes.
                    None => return None,
                },
            }
        }
    }

    /// Records `end` and returns the error it is, if any; a task that ended without an error
    /// before its component was asked to stop is one.
    fn ended(&mut self, end: TaskEnd) -> Option<RunError> {
        if let Some(started) = self.started.get_mut(&end.component) {
            started.running = started.running.saturating_sub(1);
        }
        let TaskEnd {
            component,
            task,
            outcome,
        } = end;
        let error = match outcome {
            Ok(Ok(())) => {
                let asked = self
                    .started
                    .get(&component)
                    .is_some_and(|started| started.asked);
                if asked {
                    return None;
                }
                RunError::Task {
                    component,
                    task,
                    source: "ended before shutdown".into(),
                }
            }
            Ok(Err(TaskError::Fatal(error))) => RunError::Fatal(error),
            Ok(Err(TaskError::Failed(source))) => RunError::Task {
                component,
                task,
                source,
            },
            Err(error) if error.is_cancelled() => return None,
            Err(_) => RunError::Panicked { component, task },
        };
        tracing::error!(error = %error, "a component's task stopped");
        Some(error)
    }

    /// Keeps `error` as the one to report when there is none yet or it is the first fatal one.
    fn record(&mut self, error: RunError) {
        let replace = match &self.error {
            None => true,
            Some(kept) => !is_fatal(kept) && is_fatal(&error),
        };
        if replace {
            self.error = Some(error);
        }
    }

    /// Stops every component in the shutdown order, closing `store` after the components that
    /// write and before the web's last connections, within [`SHUTDOWN_LIMIT`] on `clock`, and
    /// the store within [`CLOSE_GRACE`] more when the limit passed first. `failure` is what
    /// ended the run, if anything did.
    pub async fn stop(
        mut self,
        failure: Option<RunError>,
        store: Option<&SqliteStore>,
        clock: &Arc<dyn Clock>,
    ) -> Stopped {
        if let Some(failure) = failure {
            self.record(failure);
        }
        let deadline_at = clock.now().saturating_add(SHUTDOWN_LIMIT);
        let mut deadline = clock.sleep_until(deadline_at);
        let others: Vec<ComponentName> = ComponentName::ALL
            .into_iter()
            .filter(|name| !matches!(name, ComponentName::Web | ComponentName::Engine))
            .collect();
        self.trigger(&[ComponentName::Web]);
        let mut in_time = self.finish(&[ComponentName::Engine], &mut deadline).await
            && self.finish(&others, &mut deadline).await;
        // One close, never dropped half-way: a second call would find the writer taken and
        // answer `Closed` while it may still run.
        let closing = close(store, deadline_at);
        tokio::pin!(closing);
        let mut closed = None;
        if in_time {
            tokio::select! {
                result = &mut closing => closed = Some(result),
                () = deadline.as_mut() => in_time = false,
            }
        }
        if closed.is_none() {
            self.abort_all();
            let mut grace = clock.sleep_until(clock.now().saturating_add(CLOSE_GRACE));
            tokio::select! {
                result = &mut closing => closed = Some(result),
                () = grace.as_mut() => {
                    tracing::error!("the writer did not close in time; the instance lock stays held until the process exits");
                }
            }
        }
        let writer_stopped = match closed {
            None => false,
            Some(Ok(()) | Err(StoreError::Closed)) => true,
            // Closing fails only after a fatal error stopped the writer.
            Some(Err(error)) => {
                self.record(RunError::Fatal(error));
                true
            }
        };
        if in_time {
            in_time = self.finish(&[ComponentName::Web], &mut deadline).await;
        }
        if !in_time {
            self.abort_all();
            tracing::error!(
                limit_s = SHUTDOWN_LIMIT.as_secs(),
                "shutdown took too long; tasks still running were aborted"
            );
            self.record(RunError::ShutdownTimedOut);
        }
        Stopped {
            outcome: self.error.map_or(Ok(()), Err),
            writer_stopped,
        }
    }

    /// Aborts every task still running.
    fn abort_all(&self) {
        for started in self.started.values() {
            for abort in &started.aborts {
                abort.abort();
            }
        }
    }

    /// Triggers the stop of `names`.
    fn trigger(&mut self, names: &[ComponentName]) {
        for name in names {
            if let Some(started) = self.started.get_mut(name) {
                started.asked = true;
                started.stop.stop();
            }
        }
    }

    /// Triggers the stop of `names` and waits for their tasks; false when `deadline` came first.
    async fn finish(&mut self, names: &[ComponentName], deadline: &mut Sleep) -> bool {
        self.trigger(names);
        loop {
            let running = names
                .iter()
                .filter_map(|name| self.started.get(name))
                .any(|started| started.running > 0);
            if !running {
                return true;
            }
            tokio::select! {
                biased;
                end = self.ends.recv() => match end {
                    Some(end) => {
                        if let Some(error) = self.ended(end) {
                            self.record(error);
                        }
                    }
                    // The supervisor holds a sender, so the channel never closes.
                    None => return true,
                },
                () = deadline.as_mut() => return false,
            }
        }
    }
}

/// Closes `store`, if any: the writer commits its queued jobs and stops.
/// Closes `store`, cutting its WAL checkpoint short before `deadline`.
async fn close(store: Option<&SqliteStore>, deadline: UtcMillis) -> Result<(), StoreError> {
    match store {
        Some(store) => store.close_by(deadline).await,
        None => Ok(()),
    }
}

const fn is_fatal(error: &RunError) -> bool {
    matches!(error, RunError::Fatal(_))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::seams::stop_signal;
    use polyzing_store_sqlite::store::CHECKPOINT_CUT_MARGIN;
    use polyzing_testkit::clock::ManualClock;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::*;
    use crate::start::Task;

    /// A bound on waits that must not hang; virtual time never moves on its own.
    const HANG: Duration = Duration::from_secs(10);

    type Log = Arc<Mutex<Vec<&'static str>>>;

    fn note(log: &Log, entry: &'static str) {
        log.lock().unwrap().push(entry);
    }

    /// A component of one task that notes its stop, then waits for `before_end` if given.
    fn component(
        name: ComponentName,
        log: &Log,
        before_end: Option<oneshot::Receiver<()>>,
    ) -> Component {
        let (mut component, stop) = Component::new(name);
        let log = Arc::clone(log);
        component.tasks.push(Task {
            name: "task",
            handle: tokio::spawn(async move {
                stop.stopped().await;
                note(&log, name.as_str());
                if let Some(gate) = before_end {
                    // A dropped sender opens the gate too.
                    let _opened = gate.await;
                }
                Ok(())
            }),
        });
        component
    }

    fn clock() -> (ManualClock, Arc<dyn Clock>) {
        let manual = ManualClock::new(UtcMillis::UNIX_EPOCH);
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        (manual, clock)
    }

    #[tokio::test]
    async fn components_stop_web_first_then_engine_then_the_rest_and_the_web_ends_last() {
        let log: Log = Arc::default();
        let (_, clock) = clock();
        let (delivery_done, web_gate) = oneshot::channel();
        let mut supervisor = Supervisor::new();
        drop(supervisor.watch(component(ComponentName::Web, &log, Some(web_gate))));
        drop(supervisor.watch(component(ComponentName::Engine, &log, None)));
        let (mut delivery, stop) = Component::new(ComponentName::Delivery);
        let delivery_log = Arc::clone(&log);
        delivery.tasks.push(Task {
            name: "actors",
            handle: tokio::spawn(async move {
                stop.stopped().await;
                note(&delivery_log, "delivery");
                // The web's last connections end only after delivery has finished.
                let _sent = delivery_done.send(());
                Ok(())
            }),
        });
        drop(supervisor.watch(delivery));
        let stopped = timeout(HANG, supervisor.stop(None, None, &clock))
            .await
            .unwrap();
        stopped.outcome.unwrap();
        assert!(stopped.writer_stopped);
        let log = log.lock().unwrap().clone();
        assert_eq!(log, ["web", "engine", "delivery"]);
    }

    #[tokio::test]
    async fn a_task_that_outlives_the_limit_is_aborted_and_reported() {
        let (manual, clock) = clock();
        let mut supervisor = Supervisor::new();
        let (mut stuck, _ignored) = Component::new(ComponentName::Engine);
        let (_keep, never) = stop_signal();
        stuck.tasks.push(Task {
            name: "stuck",
            handle: tokio::spawn(async move {
                never.stopped().await;
                Ok(())
            }),
        });
        drop(supervisor.watch(stuck));
        let stopping = tokio::spawn(async move { supervisor.stop(None, None, &clock).await });
        for _ in 0..1_000 {
            if stopping.is_finished() {
                break;
            }
            manual.advance(Duration::from_millis(100));
            tokio::task::yield_now().await;
        }
        let stopped = timeout(HANG, stopping).await.unwrap().unwrap();
        assert!(
            matches!(stopped.outcome, Err(RunError::ShutdownTimedOut)),
            "{stopped:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_store_is_closed_even_when_the_deadline_comes_first() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let (manual, clock) = clock();
        let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&clock))
            .await
            .unwrap();
        let mut supervisor = Supervisor::new();
        let (mut stuck, stop) = Component::new(ComponentName::Engine);
        let (asked_tx, asked) = oneshot::channel();
        stuck.tasks.push(Task {
            name: "stuck",
            handle: tokio::spawn(async move {
                stop.stopped().await;
                let _told = asked_tx.send(());
                std::future::pending::<()>().await;
                Ok(())
            }),
        });
        drop(supervisor.watch(stuck));
        let closing = store.clone();
        let stopping =
            tokio::spawn(async move { supervisor.stop(None, Some(&closing), &clock).await });
        timeout(HANG, asked).await.unwrap().unwrap();
        // The deadline was set before the engine was asked; this passes it.
        manual.advance(SHUTDOWN_LIMIT);
        let stopped = timeout(HANG, stopping).await.unwrap().unwrap();
        assert!(
            matches!(stopped.outcome, Err(RunError::ShutdownTimedOut)),
            "{stopped:?}"
        );
        assert!(stopped.writer_stopped);
        assert!(
            matches!(store.close().await, Err(StoreError::Closed)),
            "the writer was left running"
        );
    }

    fn wal_bytes(path: &std::path::Path) -> u64 {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        std::fs::metadata(wal).map_or(0, |meta| meta.len())
    }

    /// A store at `path` on `clock` with about 4 MB committed, all of it still in the WAL.
    async fn filled_store(path: &std::path::Path, clock: &Arc<dyn Clock>) -> SqliteStore {
        let store = SqliteStore::open(path, Arc::clone(clock)).await.unwrap();
        store
            .writer()
            .run(
                polyzing_store_sqlite::writer::WriteLane::Facts,
                |tx, _| -> Result<(), StoreError> {
                    tx.execute_batch(
                        "CREATE TABLE filler (body BLOB NOT NULL) STRICT;
                         WITH RECURSIVE i(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM i WHERE k < 1000)
                         INSERT INTO filler SELECT randomblob(4096) FROM i;",
                    )
                    .map_err(|error| StoreError::Backend(error.into()))
                },
            )
            .await
            .unwrap();
        assert!(
            wal_bytes(path) > 4_096_000,
            "the WAL holds {} bytes",
            wal_bytes(path)
        );
        store
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_clean_stop_leaves_the_wal_truncated() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let (_, clock) = clock();
        let store = filled_store(&path, &clock).await;

        let stopped = timeout(HANG, Supervisor::new().stop(None, Some(&store), &clock))
            .await
            .unwrap();
        stopped.outcome.unwrap();
        assert!(stopped.writer_stopped);
        assert_eq!(wal_bytes(&path), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_writer_still_busy_at_the_cutoff_commits_but_skips_the_checkpoint() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let (manual, clock) = clock();
        let store = filled_store(&path, &clock).await;
        let before = wal_bytes(&path);
        // A job that holds the writer until the cutoff has passed.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (started_tx, started) = oneshot::channel();
        let writer = store.writer().clone();
        let job = tokio::spawn(async move {
            writer
                .run(
                    polyzing_store_sqlite::writer::WriteLane::Control,
                    move |tx, _| -> Result<(), StoreError> {
                        let _told = started_tx.send(());
                        let _released = held.recv();
                        tx.execute("INSERT INTO filler (body) VALUES (x'00')", [])
                            .map_err(|error| StoreError::Backend(error.into()))?;
                        Ok(())
                    },
                )
                .await
        });
        timeout(HANG, started).await.unwrap().unwrap();
        let closing = store.clone();
        let stop_clock = Arc::clone(&clock);
        let stopping = tokio::spawn(async move {
            Supervisor::new()
                .stop(None, Some(&closing), &stop_clock)
                .await
        });
        // The shutdown deadline and the store's cut both wait.
        timeout(HANG, manual.wait_for_sleepers(2)).await.unwrap();
        manual.advance(SHUTDOWN_LIMIT - CHECKPOINT_CUT_MARGIN);
        // The cut fired and waits again.
        timeout(HANG, manual.wait_for_sleepers(2)).await.unwrap();
        release.send(()).unwrap();

        timeout(HANG, job).await.unwrap().unwrap().unwrap();
        let stopped = timeout(HANG, stopping).await.unwrap().unwrap();
        stopped.outcome.unwrap();
        assert!(stopped.writer_stopped);
        assert!(
            wal_bytes(&path) >= before,
            "the checkpoint ran past the cutoff"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_writer_that_cannot_close_in_time_is_reported_still_running() {
        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let (manual, clock) = clock();
        let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&clock))
            .await
            .unwrap();
        // A job that holds the writer until the test lets it go, so closing cannot finish.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (started_tx, started) = oneshot::channel();
        let writer = store.writer().clone();
        let job = tokio::spawn(async move {
            writer
                .run(
                    polyzing_store_sqlite::writer::WriteLane::Control,
                    move |_, _| -> Result<(), StoreError> {
                        let _told = started_tx.send(());
                        let _released = held.recv();
                        Ok(())
                    },
                )
                .await
        });
        timeout(HANG, started).await.unwrap().unwrap();
        let supervisor = Supervisor::new();
        let closing = store.clone();
        let mut stopping =
            tokio::spawn(async move { supervisor.stop(None, Some(&closing), &clock).await });
        // Past the deadline the close gets CLOSE_GRACE more; advance well beyond both.
        let stopped = loop {
            manual.advance(Duration::from_millis(500));
            if let Ok(stopped) = timeout(Duration::from_millis(20), &mut stopping).await {
                break stopped.unwrap();
            }
        };
        assert!(!stopped.writer_stopped, "{stopped:?}");
        assert!(
            matches!(stopped.outcome, Err(RunError::ShutdownTimedOut)),
            "{stopped:?}"
        );
        release.send(()).unwrap();
        timeout(HANG, job).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_task_ending_while_running_is_the_failure_and_a_fatal_error_wins() {
        let (_, clock) = clock();
        let (_trigger, shutdown) = stop_signal();
        let mut supervisor = Supervisor::new();
        let (failing_tx, failing_rx) = oneshot::channel::<()>();
        let (mut failing, _) = Component::new(ComponentName::Webhooks);
        failing.tasks.push(Task {
            name: "first",
            handle: tokio::spawn(async move {
                let _go = failing_rx.await;
                Err(TaskError::Failed("broken".into()))
            }),
        });
        let (mut fatal, stop) = Component::new(ComponentName::Delivery);
        fatal.tasks.push(Task {
            name: "actors",
            handle: tokio::spawn(async move {
                stop.stopped().await;
                Err(TaskError::Fatal(StoreError::Fatal("disk full".into())))
            }),
        });
        drop(supervisor.watch(failing));
        drop(supervisor.watch(fatal));
        let _sent = failing_tx.send(());
        let failure = timeout(HANG, supervisor.until_stop(&shutdown))
            .await
            .unwrap();
        assert!(
            matches!(
                &failure,
                Some(RunError::Task {
                    component: ComponentName::Webhooks,
                    task: "first",
                    ..
                })
            ),
            "{failure:?}"
        );
        let stopped = timeout(HANG, supervisor.stop(failure, None, &clock))
            .await
            .unwrap();
        let error = stopped.outcome.unwrap_err();
        assert!(matches!(error, RunError::Fatal(_)), "{error:?}");
        assert_eq!(error.exit_code(), RunError::RESTART_EXIT_CODE);
    }

    #[tokio::test]
    async fn an_early_clean_end_is_a_failure_but_an_aborted_task_and_a_requested_stop_are_not() {
        let (_, clock) = clock();
        let (trigger, shutdown) = stop_signal();
        let mut supervisor = Supervisor::new();
        let (mut early, _) = Component::new(ComponentName::Engine);
        early.tasks.push(Task {
            name: "engine",
            handle: tokio::spawn(async { Ok(()) }),
        });
        drop(supervisor.watch(early));
        let failure = timeout(HANG, supervisor.until_stop(&shutdown))
            .await
            .unwrap();
        assert!(
            matches!(failure, Some(RunError::Task { .. })),
            "{failure:?}"
        );

        let mut supervisor = Supervisor::new();
        let (mut panicking, _) = Component::new(ComponentName::Web);
        panicking.tasks.push(Task {
            name: "server",
            handle: tokio::spawn(async { std::future::pending::<Result<(), TaskError>>().await }),
        });
        let abort = panicking.tasks[0].handle.abort_handle();
        drop(supervisor.watch(panicking));
        abort.abort();
        trigger.stop();
        let requested = timeout(HANG, supervisor.until_stop(&shutdown))
            .await
            .unwrap();
        assert!(requested.is_none(), "{requested:?}");
        timeout(HANG, supervisor.stop(None, None, &clock))
            .await
            .unwrap()
            .outcome
            .unwrap();
    }
}
