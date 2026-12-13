//! The instance lock: an exclusive `File::try_lock` on `data_dir/polyzing.lock`, taken before
//! migrations and lease release and held for the process's lifetime (A §10.1).
//!
//! The lock is the operating system's (`flock` on Linux), so it goes with the process however
//! that ends, kill -9 included, and a stale lock file never blocks a restart. `serve` holds it
//! for its whole run; a second `serve` on the same data directory, and the CLI's write commands,
//! refuse while it is held.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// The lock file in the data directory.
pub const LOCK_FILE: &str = "polyzing.lock";

/// The held instance lock; dropping it releases the lock.
#[derive(Debug)]
pub struct InstanceLock {
    /// Holds the lock until unlocked on drop.
    file: File,
    path: PathBuf,
}

/// Why the lock was not taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another process holds it: a PolyZing already serves this data directory.
    #[error("another polyzing process holds {}", path.display())]
    Held {
        /// The lock file.
        path: PathBuf,
    },
    /// The data directory or the lock file could not be created or locked.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
}

impl LockError {
    /// The error as an `io::Error`, `WouldBlock` when the lock is held, for `StartError::Io`.
    #[must_use]
    pub fn into_io(self) -> io::Error {
        let kind = match &self {
            Self::Held { .. } => io::ErrorKind::WouldBlock,
            Self::Io { source, .. } => source.kind(),
        };
        io::Error::new(kind, self)
    }
}

impl InstanceLock {
    /// Creates the data directory (mode 0700) if it is missing and takes the lock without
    /// waiting. Blocking file I/O: async callers run it on a blocking thread.
    ///
    /// # Errors
    ///
    /// [`LockError::Held`] when another process holds it, [`LockError::Io`] otherwise.
    pub fn acquire(data_dir: &Path) -> Result<Self, LockError> {
        let io_error = |path: &Path| {
            let path = path.to_owned();
            move |source| LockError::Io { path, source }
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)
            .map_err(io_error(data_dir))?;
        let path = data_dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(io_error(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file, path }),
            Err(TryLockError::WouldBlock) => Err(LockError::Held { path }),
            Err(TryLockError::Error(source)) => Err(LockError::Io { path, source }),
        }
    }

    /// The lock file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceLock {
    /// Unlocks before the file closes. The lock belongs to the open file, which a child process
    /// shares from fork until its exec closes the descriptor, so closing alone would leave the
    /// lock held past this drop while any thread of the process is starting a child.
    fn drop(&mut self) {
        if let Err(error) = self.file.unlock() {
            tracing::warn!(path = %self.path.display(), %error, "could not unlock the instance lock; it is released only once the last descriptor of the lock file closes");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    #[test]
    fn one_holder_at_a_time_and_released_on_drop() {
        let dir = TempDir::new().unwrap();
        let data = dir.path().join("nested").join("data");
        let first = InstanceLock::acquire(&data).unwrap();
        assert_eq!(first.path(), data.join(LOCK_FILE));
        let mode = std::fs::metadata(&data).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let second = InstanceLock::acquire(&data).unwrap_err();
        assert!(matches!(second, LockError::Held { .. }), "{second:?}");
        assert_eq!(second.into_io().kind(), io::ErrorKind::WouldBlock);
        drop(first);
        let again = InstanceLock::acquire(&data).unwrap();
        assert!(matches!(
            InstanceLock::acquire(&data),
            Err(LockError::Held { .. })
        ));
        drop(again);
    }

    #[test]
    fn a_duplicate_of_the_descriptor_does_not_keep_the_lock_after_drop() {
        // What a child process holds from fork until exec closes the close-on-exec descriptor.
        let dir = TempDir::new().unwrap();
        let data = dir.path().join("data");
        let first = InstanceLock::acquire(&data).unwrap();
        let duplicate = first.file.try_clone().unwrap();
        drop(first);
        let again = InstanceLock::acquire(&data).unwrap();
        drop(duplicate);
        drop(again);
    }

    #[test]
    fn a_data_dir_that_is_a_file_is_an_io_error() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("data");
        std::fs::write(&file, b"").unwrap();
        let error = InstanceLock::acquire(&file).unwrap_err();
        assert!(matches!(error, LockError::Io { .. }), "{error:?}");
    }
}
