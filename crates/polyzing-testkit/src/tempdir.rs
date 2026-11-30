//! `TempDir`, removed on drop.

use std::fs::DirBuilder;
use std::io;
use std::mem;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Names already tried by this process; with the process id it makes names unique per run.
static NEXT: AtomicU64 = AtomicU64::new(0);

/// How many taken names `TempDir::new` skips before it gives up.
const MAX_ATTEMPTS: u32 = 1_000;

/// A fresh, empty directory under the system temp directory, removed with everything in it
/// when dropped.
///
/// Drop cannot report a failed removal; call [`TempDir::close`] to see it.
#[derive(Debug)]
pub struct TempDir {
    /// Empty once removed, so drop does not remove it twice.
    path: PathBuf,
}

impl TempDir {
    /// Creates the directory, readable only by the current user on Unix.
    ///
    /// # Errors
    ///
    /// Any error creating it, or `AlreadyExists` if every name tried was taken.
    pub fn new() -> io::Result<Self> {
        let parent = std::env::temp_dir();
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for _ in 0..MAX_ATTEMPTS {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("polyzing-test-{}-{n}", std::process::id()));
            // create_dir fails on an existing name, so a directory or symlink left there by
            // an earlier run or another user is never reused.
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("no free temp dir name after {MAX_ATTEMPTS} attempts"),
        ))
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the directory and everything in it, reporting any failure.
    ///
    /// # Errors
    ///
    /// Any error from removing it, including `NotFound` when something else removed it.
    pub fn close(mut self) -> io::Result<()> {
        self.remove()
    }

    fn remove(&mut self) -> io::Result<()> {
        let path = mem::take(&mut self.path);
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        std::fs::remove_dir_all(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Drop has nowhere to report a failure; close() is the checked form.
        let _ = self.remove();
    }
}
