//! The instance lock: an exclusive `File::try_lock` on `data_dir/polyzing.lock`, taken before
//! migrations and lease release and held for the process's lifetime (A §10.1).
//!
//! Stub: U25a.
