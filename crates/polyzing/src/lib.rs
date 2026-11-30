//! The `polyzing` command line: the [`cli::Command`] tree, its parser and the subcommands in
//! [`cmd`] (A §14). The binary in `main.rs` only reads the process's arguments and environment
//! and runs the command.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b3, changed only with owner approval:
//! [`cli::Command`] and its argument types, [`cli::parse`], [`cli::run`], [`cli::Exit`] and every
//! subcommand's signature.

pub mod cli;
pub mod cmd;
