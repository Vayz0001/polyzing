//! `polyzing config check`: prints `Config::redacted` (A §14).
//!
//! Also the steps every command starts with: [`load`] parses the configuration, reporting the
//! first invalid variable by name, and [`report`] writes a failure to stderr.
//!
//! Frozen by U00b3: the signatures below.

use std::fmt::Display;
use std::io::{self, Write as _};

use polyzing_app::config::{Config, Env};

use crate::cli::Exit;

/// Prints the configuration, secrets redacted; exits 1 naming the first invalid variable.
pub async fn check(env: Env) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    let mut shown = String::new();
    for line in cfg.redacted() {
        shown.push_str(line.variable);
        shown.push('=');
        shown.push_str(&line.value);
        shown.push('\n');
    }
    match io::stdout().write_all(shown.as_bytes()) {
        Ok(()) => Exit::Success,
        Err(_) => Exit::Failure,
    }
}

/// The configuration of `env`, or `None` once the first invalid variable is reported.
pub(crate) fn load(env: &Env) -> Option<Config> {
    Config::from_env(env)
        .inspect_err(|error| report(error))
        .ok()
}

/// Writes `message` to stderr. A failed write has nowhere better to go, so it is dropped.
pub(crate) fn report(message: &dyn Display) {
    let _ = writeln!(io::stderr(), "polyzing: {message}");
}

/// Writes `text` and a newline to stdout; `Exit::Failure` when that fails.
pub(crate) fn say(text: &str) -> Exit {
    match writeln!(io::stdout(), "{text}") {
        Ok(()) => Exit::Success,
        Err(_) => Exit::Failure,
    }
}
