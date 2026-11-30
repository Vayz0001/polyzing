//! The subcommands, one module each. Each runs with the process's `POLYZING_*` environment and
//! returns how the process exits; write commands refuse while `serve` holds the instance lock
//! (A §10.1).

pub mod admin;
pub mod backup;
pub mod config;
pub mod healthcheck;
pub mod migrate;
pub mod record;
pub mod serve;
pub mod tenant;
