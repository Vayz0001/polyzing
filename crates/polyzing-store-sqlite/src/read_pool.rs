//! Read connections: four for the web and API, each call under a progress-handler time limit, and
//! the engine's own reader with a fresh read transaction per query (A §10.1).
//!
//! Stub: U06a.
