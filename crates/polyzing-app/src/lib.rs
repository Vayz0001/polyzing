//! PolyZing application wiring: configuration, `run_with` and the per-component start functions.
//!
//! [`run::run_with`] opens the store, makes the engine and its handle, starts every built
//! component through its [`start`] module, assembles the senders, destination-kind operations
//! and web parts they contribute, starts delivery actors, and starts the web last. [`run::run`]
//! is `run_with(cfg, Deps::system())` (A §11).
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b3, changed only with owner approval:
//! the items of [`run`], [`start`] and [`config`] and the signature of every `start` and section
//! parser.

pub mod config;
pub mod interest;
pub mod keys;
pub mod lock;
pub mod public_replay;
pub mod run;
pub mod shutdown;
pub mod start;
pub mod telemetry;
