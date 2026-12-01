//! The real `polyzing` binary as a child process on a temp dir and an ephemeral port: start,
//! kill -9, restart, and captured output.
//!
//! A [`Binary`] holds the program, the environment every run gets and the directory its output
//! goes to; [`Binary::serve`] starts `polyzing serve` with only that environment (and `PATH`), its
//! stdout and stderr captured to files. [`Serve::listening`] reads the JSON log for the address
//! the web bound, so runs use `POLYZING_BIND=127.0.0.1:0` and never race for a port. A run still
//! going when its [`Serve`] is dropped is killed.
//!
//! Waits poll on the host clock with a limit, as the child runs on real time.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use polyzing_core::clock::{Clock as _, SystemClock};
use serde_json::Value;

/// How often waits look again.
const POLL: Duration = Duration::from_millis(50);

/// The log message the web logs once it listens, with its `address` field.
const LISTENING: &str = "web: listening";

/// Why a run could not be driven.
#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    /// Starting, killing or reading the process or its output failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// It exited where it should still run.
    #[error("the process exited with {status}; its output:\n{output}")]
    Exited {
        /// How it ended.
        status: ExitStatus,
        /// Its stdout and stderr.
        output: String,
    },
    /// What was waited for did not happen in time.
    #[error("timed out after {limit:?} waiting for {what}; its output:\n{output}")]
    TimedOut {
        /// What was waited for.
        what: &'static str,
        /// The limit.
        limit: Duration,
        /// Its stdout and stderr so far.
        output: String,
    },
}

/// The `polyzing` program with the environment and output directory of a test.
#[derive(Clone, Debug)]
pub struct Binary {
    program: PathBuf,
    env: Vec<(String, String)>,
    output_dir: PathBuf,
}

impl Binary {
    /// `program` with no `POLYZING_*` variable yet, writing each run's output under
    /// `output_dir`.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>, output_dir: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            env: Vec::new(),
            output_dir: output_dir.into(),
        }
    }

    /// Sets `name` to `value` for every later run.
    #[must_use]
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        self.env.retain(|(known, _)| *known != name);
        self.env.push((name, value.into()));
        self
    }

    /// Starts `polyzing serve`, its output in `<output_dir>/<run>.out` and `.err`.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Io`] when the files cannot be created or the program cannot start.
    pub fn serve(&self, run: &str) -> Result<Serve, ProcessError> {
        let stdout = self.output_dir.join(format!("{run}.out"));
        let stderr = self.output_dir.join(format!("{run}.err"));
        let mut command = Command::new(&self.program);
        command
            .arg("serve")
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(File::create(&stdout)?)
            .stderr(File::create(&stderr)?);
        // `df` is found on PATH; the maintenance thread runs it before backups.
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        let child = command.spawn()?;
        Ok(Serve {
            child,
            stdout,
            stderr,
        })
    }
}

/// A running `polyzing serve`; killed if still running when dropped.
#[derive(Debug)]
pub struct Serve {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl Serve {
    /// Its stdout and stderr so far, stdout first.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Io`] when a file cannot be read.
    pub fn output(&self) -> Result<String, ProcessError> {
        Ok(format!(
            "{}{}",
            read_lossy(&self.stdout)?,
            read_lossy(&self.stderr)?
        ))
    }

    /// Its stdout so far: the JSON log.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Io`] when the file cannot be read.
    pub fn stdout(&self) -> Result<String, ProcessError> {
        read_lossy(&self.stdout)
    }

    /// Its stderr so far.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Io`] when the file cannot be read.
    pub fn stderr(&self) -> Result<String, ProcessError> {
        read_lossy(&self.stderr)
    }

    /// Waits until the web logs the address it listens on, at most `limit`.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Exited`] when the process ends first, [`ProcessError::TimedOut`] after
    /// `limit`.
    pub async fn listening(&mut self, limit: Duration) -> Result<SocketAddr, ProcessError> {
        let deadline = SystemClock.now().saturating_add(limit);
        loop {
            if let Some(addr) = listening_address(&read_lossy(&self.stdout)?) {
                return Ok(addr);
            }
            if let Some(status) = self.child.try_wait()? {
                return Err(ProcessError::Exited {
                    status,
                    output: self.output()?,
                });
            }
            if SystemClock.now() >= deadline {
                return Err(ProcessError::TimedOut {
                    what: "the web to listen",
                    limit,
                    output: self.output()?,
                });
            }
            SystemClock
                .sleep_until(SystemClock.now().saturating_add(POLL))
                .await;
        }
    }

    /// Waits for the process to exit, at most `limit`.
    ///
    /// # Errors
    ///
    /// [`ProcessError::TimedOut`] after `limit`.
    pub async fn exited(&mut self, limit: Duration) -> Result<ExitStatus, ProcessError> {
        let deadline = SystemClock.now().saturating_add(limit);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if SystemClock.now() >= deadline {
                return Err(ProcessError::TimedOut {
                    what: "the process to exit",
                    limit,
                    output: self.output()?,
                });
            }
            SystemClock
                .sleep_until(SystemClock.now().saturating_add(POLL))
                .await;
        }
    }

    /// Sends SIGTERM, the supervisor's stop, through `kill`.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Io`] when `kill` cannot run or fails.
    pub fn terminate(&self) -> Result<(), ProcessError> {
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(OsString::from(self.child.id().to_string()))
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("kill -TERM exited with {status}")).into())
        }
    }

    /// Kills the process with SIGKILL and reaps it: no shutdown runs.
    ///
    /// # Errors
    ///
    /// [`ProcessError::Io`] when it cannot be killed or reaped.
    pub fn kill(&mut self) -> Result<ExitStatus, ProcessError> {
        self.child.kill()?;
        Ok(self.child.wait()?)
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // Nothing to report from a drop; a failed kill leaves the test's own error.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn read_lossy(path: &Path) -> Result<String, ProcessError> {
    Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned())
}

/// The address of the first `web: listening` line of a JSON log.
fn listening_address(log: &str) -> Option<SocketAddr> {
    log.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["fields"]["message"] == LISTENING)
        .and_then(|line| line["fields"]["address"].as_str()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_comes_from_the_listening_line() {
        let log = concat!(
            "not json\n",
            r#"{"level":"INFO","fields":{"message":"polyzing: starting"}}"#,
            "\n",
            r#"{"level":"INFO","fields":{"message":"web: listening","address":"127.0.0.1:41234"}}"#,
            "\n",
        );
        assert_eq!(
            listening_address(log),
            Some("127.0.0.1:41234".parse().unwrap())
        );
        assert_eq!(listening_address(""), None);
        let partial = r#"{"level":"INFO","fields":{"message":"web: listening","address":"127.0"#;
        assert_eq!(listening_address(partial), None);
    }
}
