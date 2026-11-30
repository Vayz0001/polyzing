//! WebSocket connects with retry and staggering, and the reader task that stamps frames on receipt
//! into a bounded buffer and never awaits its consumer (A §3.9, §3.11).
//!
//! Stub: U04.
