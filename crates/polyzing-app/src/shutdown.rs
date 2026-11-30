//! Graceful shutdown: stop intake, drain the engine, flush the writer, stop actors, within 10 s,
//! by triggering each component's `StopTrigger` in turn (A §2).
//!
//! Stub: U25a.
