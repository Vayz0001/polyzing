//! The migrator: embedded `migrations/*.sql` applied in order, one transaction each, recorded with
//! a sha256; a changed applied file is a startup error and a zero-byte file is skipped and never
//! recorded (A §10.3).
//!
//! Stub: U06b.
