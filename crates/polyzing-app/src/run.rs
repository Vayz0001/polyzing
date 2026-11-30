//! Running the app: [`run_with`] for in-process tests and the e2e harness, [`run`] for the
//! binary (A §11, §16).
//!
//! Stub: U25a fills `run_with`, `Deps::system` and `RunningApp`: the instance lock, the master
//! key, migrations, the first-boot tenant, system rule and setup-token file,
//! `release_all_leases`, the three start phases of `crate::start`, and graceful shutdown with
//! exit 75 propagation. Frozen by U00b3: every signature here and [`RunError`].

use std::net::SocketAddr;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::seams::StopSignal;
use polyzing_store::error::{BackendError, StoreError};

use crate::config::Config;
use crate::start::{ComponentName, StartError};

/// What `run_with` takes from outside the config: time and the shutdown request. Tests pass a
/// `ManualClock` and a signal they trigger.
#[derive(Clone, Debug)]
pub struct Deps {
    /// The clock every component reads.
    pub clock: Arc<dyn Clock>,
    /// Fires when the app should shut down.
    pub shutdown: StopSignal,
}

impl Deps {
    /// The host's clock, and a shutdown signal fired by SIGINT or SIGTERM. Needs a tokio runtime,
    /// where it spawns the task that waits for the signals.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U25a")]
    pub fn system() -> Self {
        todo!()
    }
}

/// A started app. Fields: U25a.
#[derive(Debug)]
pub struct RunningApp {}

impl RunningApp {
    /// The address the web server listens on.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U25a")]
    pub fn local_addr(&self) -> SocketAddr {
        todo!()
    }

    /// Runs until `Deps::shutdown` fires or a component fails, then shuts down in order: stop
    /// intake, drain the engine, flush the writer, stop actors, within 10 s (A §2).
    ///
    /// # Errors
    ///
    /// [`RunError`] when a component failed or shutdown overran.
    #[expect(clippy::todo, reason = "stub: U25a")]
    pub async fn wait(self) -> Result<(), RunError> {
        todo!()
    }
}

/// Starts the app and returns once the web server listens.
///
/// # Errors
///
/// [`StartError`] when anything fails to start; whatever had started is stopped first.
#[expect(clippy::todo, reason = "stub: U25a")]
pub async fn run_with(_cfg: Config, _deps: Deps) -> Result<RunningApp, StartError> {
    todo!()
}

/// `run_with(cfg, Deps::system())` until shutdown (A §11).
///
/// # Errors
///
/// [`RunError`]; its [`RunError::exit_code`] is the process's.
pub async fn run(cfg: Config) -> Result<(), RunError> {
    run_with(cfg, Deps::system())
        .await
        .map_err(RunError::Start)?
        .wait()
        .await
}

/// Why the app stopped other than by a requested shutdown.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// It did not start.
    #[error("start: {0}")]
    Start(#[source] StartError),
    /// A fatal storage error: an I/O, full-disk or corruption error on commit (A §6.7).
    #[error("fatal storage failure: {0}")]
    Fatal(#[source] StoreError),
    /// A component's task failed.
    #[error("{component}/{task}: {source}")]
    Task {
        /// The component.
        component: ComponentName,
        /// The task.
        task: &'static str,
        /// Why.
        #[source]
        source: BackendError,
    },
    /// A component's task panicked.
    #[error("{component}/{task} panicked")]
    Panicked {
        /// The component.
        component: ComponentName,
        /// The task.
        task: &'static str,
    },
    /// Shutdown took longer than 10 s; the process exits anyway.
    #[error("shutdown took longer than 10 s")]
    ShutdownTimedOut,
}

impl RunError {
    /// The exit code that asks the supervisor (Docker or systemd) for a restart (A §14).
    pub const RESTART_EXIT_CODE: u8 = 75;

    /// The process exit code: 75 after a fatal storage error, so the supervisor restarts it and
    /// memory is rebuilt from the database; 1 otherwise.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Fatal(_) => Self::RESTART_EXIT_CODE,
            Self::Start(_) | Self::Task { .. } | Self::Panicked { .. } | Self::ShutdownTimedOut => {
                1
            }
        }
    }
}
