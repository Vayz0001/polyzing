//! PolyZing SQLite storage: the single writer thread, read connections, migrations, and the
//! SQLite implementation of every polyzing-store trait (A §10).
//!
//! One writer thread owns the only write connection ([`writer`]). Every write is a job it runs
//! inside a savepoint of a group transaction, so each store unit owns its SQL. `commit_batch`
//! ([`batch`]) calls the per-module transaction functions in item order, and every store trait
//! is implemented on [`store::SqliteStore`].
//!
//! Migrations are `migrations/NNNN_name.sql`, numbered in merge order with one owner each. A
//! zero-byte file is "not written yet": skipped and never recorded (A §10.3).
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1); a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b2: the writer job signature
//! (`WriterHandle::run` with `SeqAlloc` and `WriteLane`), `TxError`, and the signatures of the
//! transaction functions `commit_batch` calls.

pub mod alerts;
pub mod auth;
pub mod batch;
pub mod chain;
pub mod discord;
pub mod events;
pub mod export;
pub mod maintenance;
pub mod markets;
pub mod migrate;
pub mod outbox;
pub mod positions;
pub mod pragmas;
pub mod public_replay;
pub mod read_pool;
pub mod retention;
pub mod rules;
pub mod seen;
pub mod store;
pub mod tenancy;
pub mod usage;
pub mod writer;
