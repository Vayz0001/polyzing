//! Integration tests for polyzing-sources, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U2C declared the tree, so units fill their files and never add modules here; `common` holds
//! the helpers they share.

mod common;
mod u27_providers;
mod u28_decode;
mod u28_sequencer;
mod u29_clients;
mod u30_catalogue;
mod u31_pipeline;
mod u31_restart;
mod u33_positions;
mod u34_reconcile;
mod u35_market_state;
mod u36_lifecycle;
mod u37_health;
mod u38a_progress;
mod u39_bench_sources;
