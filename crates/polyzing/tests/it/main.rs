//! Integration tests for the polyzing binary and its command line, in one binary to keep link
//! time down. Real-process tests start `CARGO_BIN_EXE_polyzing`.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b3 declared the tree, so units fill their files and never add modules here.

mod u00b3_cli;
mod u20_slice;
mod u24b_tenant;
mod u25a_openapi;
mod u25a_skeleton;
mod u25b_cli;
mod u26_m1;
mod u38_m2;
mod u39_bench_latency;
mod u39_bench_memory;
mod u45_m2;
mod u45g_record;
