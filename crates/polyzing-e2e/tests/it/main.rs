//! End-to-end tests, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b3 declared the tree, so units fill their files and never add modules here.

mod u23_quiet;
mod u26_m1;
mod u39_bench_delivery;
mod u39_bench_ingest;
mod u48_public_replay;
