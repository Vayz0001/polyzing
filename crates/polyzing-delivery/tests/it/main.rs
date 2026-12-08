//! Integration tests for polyzing-delivery, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b3 declared the tree, so units fill their files and never add modules here.

mod u00b3_registry;
mod u15b_actor;
mod u16_webhook;
mod u23_digest;
mod u39_bench_commit_actors;
mod u49_bodies;
