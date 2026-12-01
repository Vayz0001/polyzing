//! `polyzing serve`: `run(cfg)` until shutdown; exit 75 after a fatal storage error (A §14).
//!
//! The configuration is parsed and the JSON log subscriber installed before anything starts, so
//! an invalid variable stops the process with its name and nothing touched. Startup failures
//! (another `serve` holding the instance lock, an unusable master key) exit 1 and are reported on
//! stderr as well as in the log.
//!
//! Frozen by U00b3: the signatures below.

use std::fmt::Display;
use std::io::{self, Write as _};

use polyzing_app::config::{Config, Env};
use polyzing_app::run::{self, RunError};
use polyzing_app::telemetry;

use crate::cli::Exit;

/// Runs the app until SIGINT or SIGTERM.
pub async fn run(env: Env) -> Exit {
    let cfg = match Config::from_env(&env) {
        Ok(cfg) => cfg,
        Err(error) => {
            report(&error);
            return Exit::Failure;
        }
    };
    if let Err(error) = telemetry::init_logs(&cfg.core.log) {
        report(&error);
        return Exit::Failure;
    }
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "polyzing: starting");
    match run::run(cfg).await {
        Ok(()) => {
            tracing::info!("polyzing: stopped");
            Exit::Success
        }
        Err(error) => {
            tracing::error!(%error, exit_code = error.exit_code(), "polyzing: stopped on an error");
            report(&error);
            exit(&error)
        }
    }
}

/// The exit for `error`: 75, which asks the supervisor for a restart, after a fatal storage
/// error; 1 otherwise.
fn exit(error: &RunError) -> Exit {
    if error.exit_code() == RunError::RESTART_EXIT_CODE {
        Exit::Restart
    } else {
        Exit::Failure
    }
}

/// Writes `message` to stderr. A failed write has nowhere better to go, so it is dropped.
fn report(message: &dyn Display) {
    let _ = writeln!(io::stderr(), "polyzing: {message}");
}

#[cfg(test)]
mod tests {
    use polyzing_store::error::StoreError;

    use super::*;

    #[test]
    fn only_a_fatal_storage_error_asks_for_a_restart() {
        let fatal = RunError::Fatal(StoreError::Fatal("disk full".into()));
        assert_eq!(exit(&fatal), Exit::Restart);
        assert_eq!(exit(&fatal).code(), 75);
        assert_eq!(exit(&RunError::ShutdownTimedOut), Exit::Failure);
        let failed = RunError::Task {
            component: polyzing_app::start::ComponentName::Engine,
            task: "engine",
            source: "read failed".into(),
        };
        assert_eq!(exit(&failed), Exit::Failure);
    }
}
