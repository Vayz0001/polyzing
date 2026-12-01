//! The master key: `data_dir/keys/master.key` loaded or created with mode 0600, and its HKDF
//! subkeys for AEAD and the API-key pepper (`crate::start::SubKeys`, A §13).
//!
//! The file holds the key's 32 raw bytes. A new key is written to a temporary file of mode 0600
//! in `keys/` (mode 0700), synced and renamed into place, so a crash leaves either no key or a
//! whole one. A key file that other users may read, that is not a regular file or that does not
//! hold exactly 32 bytes is refused, never replaced: replacing it would make every sealed
//! destination secret and API key unusable. For the same reason a key is created only on a fresh
//! data directory; a missing key next to an existing database is refused. Callers hold the
//! instance lock, so no other process creates a key meanwhile. Neither the key nor a subkey is
//! ever logged.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use polyzing_core::crypto::{CryptoError, MasterKey};
use zeroize::Zeroizing;

use crate::config::core::DATABASE_FILE;
use crate::start::SubKeys;

/// The keys directory in the data directory.
pub const KEYS_DIR: &str = "keys";

/// The master key's file in the keys directory.
pub const MASTER_KEY_FILE: &str = "master.key";

/// Where a new key is written before it is renamed into place.
const NEW_KEY_FILE: &str = "master.key.new";

/// The master key's file: `data_dir/keys/master.key`.
#[must_use]
pub fn master_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(KEYS_DIR).join(MASTER_KEY_FILE)
}

/// Whether the key was read or made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyOrigin {
    /// Read from its file.
    Loaded,
    /// Made now, on first boot, and written to its file.
    Created,
}

/// Why the master key is unusable. Carries nothing of the key.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The file or its directory could not be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// The key file is missing but the data directory already holds a database, whose sealed
    /// secrets and API keys only that key opens.
    #[error("{} is missing but the data directory holds a database; restore the key from its backup (a new key would make every stored secret and API key unusable)", path.display())]
    Missing {
        /// The missing file.
        path: PathBuf,
    },
    /// Not a regular file, such as a symlink or a directory.
    #[error("{} is not a regular file", path.display())]
    NotRegular {
        /// The file.
        path: PathBuf,
    },
    /// Group or other users have some access to it.
    #[error("other users may read or change {}; it must be mode 0600", path.display())]
    Exposed {
        /// The file.
        path: PathBuf,
    },
    /// It does not hold exactly one key.
    #[error("{} does not hold a master key: it has {len} bytes, not {}", path.display(), MasterKey::LEN)]
    Malformed {
        /// The file.
        path: PathBuf,
        /// Its length.
        len: u64,
    },
    /// The operating system's random source or the key derivation failed.
    #[error("the master key could not be made or derived: {0}")]
    Crypto(#[from] CryptoError),
}

/// Loads `data_dir/keys/master.key`, or creates it when it does not exist, and derives its
/// subkeys. Blocking file I/O: async callers run it on a blocking thread, holding the instance
/// lock.
///
/// # Errors
///
/// [`KeyError`] when the key can be neither read nor created.
pub fn load_or_create(data_dir: &Path) -> Result<(SubKeys, KeyOrigin), KeyError> {
    let path = master_key_path(data_dir);
    let (master, origin) = match std::fs::symlink_metadata(&path) {
        Ok(_) => (load(&path)?, KeyOrigin::Loaded),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            (create(data_dir)?, KeyOrigin::Created)
        }
        Err(source) => return Err(KeyError::Io { path, source }),
    };
    let keys = SubKeys {
        aead: master.secret_cipher_subkey()?,
        api_key_pepper: master.api_key_pepper_subkey()?,
    };
    Ok((keys, origin))
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> KeyError {
    let path = path.to_owned();
    move |source| KeyError::Io { path, source }
}

/// Reads the key at `path`. The file is checked without following a symlink, opened, and checked
/// again through the open handle, which must be the very file checked: a symlink or another file
/// swapped in between is refused, so mode and length are judged on the bytes actually read.
fn load(path: &Path) -> Result<MasterKey, KeyError> {
    let checked = std::fs::symlink_metadata(path).map_err(io_error(path))?;
    if !checked.file_type().is_file() {
        return Err(KeyError::NotRegular {
            path: path.to_owned(),
        });
    }
    let file = File::open(path).map_err(io_error(path))?;
    let opened = file.metadata().map_err(io_error(path))?;
    if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) || !opened.is_file() {
        return Err(KeyError::NotRegular {
            path: path.to_owned(),
        });
    }
    if opened.mode() & 0o077 != 0 {
        return Err(KeyError::Exposed {
            path: path.to_owned(),
        });
    }
    let len = u64::try_from(MasterKey::LEN).unwrap_or(u64::MAX);
    if opened.len() != len {
        return Err(KeyError::Malformed {
            path: path.to_owned(),
            len: opened.len(),
        });
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MasterKey::LEN + 1));
    // One byte more than a key, so a file that grew since the check is caught.
    file.take(len + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error(path))?;
    MasterKey::from_bytes(&bytes).map_err(|_| KeyError::Malformed {
        path: path.to_owned(),
        len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    })
}

/// Makes a new key and writes it to `data_dir/keys/master.key`, mode 0600, on a fresh data
/// directory only: next to an existing database a new key could open none of its secrets.
fn create(data_dir: &Path) -> Result<MasterKey, KeyError> {
    // A database file, or the WAL or shared-memory file one leaves, means data a new key
    // could not open.
    for suffix in ["", "-wal", "-shm"] {
        let database = data_dir.join(format!("{DATABASE_FILE}{suffix}"));
        match std::fs::symlink_metadata(&database) {
            Ok(_) => {
                return Err(KeyError::Missing {
                    path: master_key_path(data_dir),
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(KeyError::Io {
                    path: database,
                    source,
                });
            }
        }
    }
    let dir = data_dir.join(KEYS_DIR);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(io_error(&dir))?;
    let master = MasterKey::generate()?;
    let new = dir.join(NEW_KEY_FILE);
    // A file left by a crash mid-write is incomplete and was never in use.
    match std::fs::remove_file(&new) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(KeyError::Io { path: new, source }),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)
        .map_err(io_error(&new))?;
    file.write_all(master.expose_secret())
        .and_then(|()| file.sync_all())
        .map_err(io_error(&new))?;
    drop(file);
    let path = dir.join(MASTER_KEY_FILE);
    std::fs::rename(&new, &path).map_err(io_error(&path))?;
    File::open(&dir)
        .and_then(|dir| dir.sync_all())
        .map_err(io_error(&dir))?;
    Ok(master)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use polyzing_testkit::tempdir::TempDir;
    use secrecy::ExposeSecret as _;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_first_call_creates_a_0600_key_and_later_calls_load_it() {
        let dir = TempDir::new().unwrap();
        let (created, origin) = load_or_create(dir.path()).unwrap();
        assert_eq!(origin, KeyOrigin::Created);
        let path = master_key_path(dir.path());
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path().join(KEYS_DIR)), 0o700);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
        assert!(!dir.path().join(KEYS_DIR).join(NEW_KEY_FILE).exists());
        let (loaded, origin) = load_or_create(dir.path()).unwrap();
        assert_eq!(origin, KeyOrigin::Loaded);
        assert_eq!(created.aead.expose_secret(), loaded.aead.expose_secret());
        assert_eq!(
            created.api_key_pepper.expose_secret(),
            loaded.api_key_pepper.expose_secret()
        );
        assert_ne!(
            created.aead.expose_secret(),
            created.api_key_pepper.expose_secret()
        );
        let key = std::fs::read(&path).unwrap();
        assert_ne!(key.as_slice(), created.aead.expose_secret());
    }

    #[test]
    fn two_instances_get_different_keys() {
        let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let (a, _) = load_or_create(a.path()).unwrap();
        let (b, _) = load_or_create(b.path()).unwrap();
        assert_ne!(a.aead.expose_secret(), b.aead.expose_secret());
    }

    #[test]
    fn an_exposed_key_file_is_refused_and_left_alone() {
        let dir = TempDir::new().unwrap();
        load_or_create(dir.path()).unwrap();
        let path = master_key_path(dir.path());
        let before = std::fs::read(&path).unwrap();
        for exposed in [0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(exposed)).unwrap();
            let error = load_or_create(dir.path()).unwrap_err();
            assert!(
                matches!(error, KeyError::Exposed { .. }),
                "{exposed:o}: {error:?}"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(load_or_create(dir.path()).unwrap().1, KeyOrigin::Loaded);
    }

    #[test]
    fn a_key_file_of_the_wrong_length_is_refused_never_replaced() {
        for len in [0, 1, 31, 33, 64] {
            let dir = TempDir::new().unwrap();
            let keys = dir.path().join(KEYS_DIR);
            std::fs::create_dir(&keys).unwrap();
            let path = keys.join(MASTER_KEY_FILE);
            std::fs::write(&path, vec![7; len]).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let error = load_or_create(dir.path()).unwrap_err();
            assert!(
                matches!(error, KeyError::Malformed { .. }),
                "{len}: {error:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), vec![7; len]);
        }
    }

    #[test]
    fn a_symlink_or_directory_is_not_a_key_file() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join(KEYS_DIR);
        std::fs::create_dir(&keys).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, [7; 32]).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, keys.join(MASTER_KEY_FILE)).unwrap();
        let error = load_or_create(dir.path()).unwrap_err();
        assert!(matches!(error, KeyError::NotRegular { .. }), "{error:?}");
        std::fs::remove_file(keys.join(MASTER_KEY_FILE)).unwrap();
        std::fs::create_dir(keys.join(MASTER_KEY_FILE)).unwrap();
        let error = load_or_create(dir.path()).unwrap_err();
        assert!(matches!(error, KeyError::NotRegular { .. }), "{error:?}");
    }

    #[test]
    fn a_half_written_new_key_from_a_crash_is_discarded() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join(KEYS_DIR);
        std::fs::create_dir(&keys).unwrap();
        std::fs::write(keys.join(NEW_KEY_FILE), [1; 5]).unwrap();
        assert_eq!(load_or_create(dir.path()).unwrap().1, KeyOrigin::Created);
        assert!(!keys.join(NEW_KEY_FILE).exists());
        assert_eq!(
            std::fs::metadata(master_key_path(dir.path()))
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn a_missing_key_next_to_an_existing_database_is_refused_never_created() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(crate::config::core::DATABASE_FILE), b"").unwrap();
        let error = load_or_create(dir.path()).unwrap_err();
        assert!(matches!(error, KeyError::Missing { .. }), "{error:?}");
        assert!(error.to_string().contains("restore"), "{error}");
        assert!(!master_key_path(dir.path()).exists());
        // An empty keys directory left by an interrupted restore changes nothing.
        std::fs::create_dir(dir.path().join(KEYS_DIR)).unwrap();
        assert!(matches!(
            load_or_create(dir.path()),
            Err(KeyError::Missing { .. })
        ));
        assert!(!master_key_path(dir.path()).exists());
    }

    #[test]
    fn a_leftover_wal_or_shm_file_also_counts_as_a_database() {
        for leftover in ["polyzing.db-wal", "polyzing.db-shm"] {
            let dir = TempDir::new().unwrap();
            std::fs::write(dir.path().join(leftover), b"").unwrap();
            let error = load_or_create(dir.path()).unwrap_err();
            assert!(
                matches!(error, KeyError::Missing { .. }),
                "{leftover}: {error:?}"
            );
            assert!(!master_key_path(dir.path()).exists());
        }
        let fresh = TempDir::new().unwrap();
        std::fs::write(fresh.path().join("polyzing.db-journal-ish"), b"").unwrap();
        assert_eq!(load_or_create(fresh.path()).unwrap().1, KeyOrigin::Created);
    }

    #[test]
    fn errors_never_show_key_bytes() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join(KEYS_DIR);
        std::fs::create_dir(&keys).unwrap();
        let path = keys.join(MASTER_KEY_FILE);
        std::fs::write(&path, b"sekrit-bytes").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = load_or_create(dir.path()).unwrap_err();
        assert!(!format!("{error} {error:?}").contains("sekrit"));
    }
}
