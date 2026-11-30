//! Book detectors: one-second bucket windows, price moves and depth changes, with observations
//! shared by key and edge state per rule version and group (A §5, §6.4).
//!
//! Stub: U32 (milestone 2) fills every module here.

pub mod depth;
pub mod price_move;
pub mod registry;
pub mod window;
