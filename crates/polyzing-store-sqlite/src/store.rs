//! The SQLite store: one value that implements every polyzing-store trait.
//!
//! Stub: U06b fills `SqliteStore` (the writer handle, the read pool and the engine's own reader)
//! and opening it (migrations, then the writer). Each store unit implements its traits on
//! `SqliteStore` in its own module, so wiring passes one value everywhere and the contract
//! suites run against it.

/// The SQLite implementation of the polyzing-store traits. Fields: U06b.
#[derive(Clone, Debug)]
pub struct SqliteStore {}
