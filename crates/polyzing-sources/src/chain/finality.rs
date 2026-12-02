//! The finality sweep every 10 s over `(cursor, finalized]`: late logs enter `delayed`, retraction
//! only on positive evidence, a log missing under a matching hash is a provider fault; the finality
//! step after each swept range (A §3.3).
//!
//! Stub: U31 (milestone 2).
