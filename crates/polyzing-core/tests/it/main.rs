//! Integration tests for polyzing-core, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b2 declared the tree, so units fill their files and never add modules here.

mod isolation_probe;
mod jiff_bundled_tz;
mod serde_json_features;
mod u00b2_clock;
mod u00b2_destination;
mod u00b2_frozen;
mod u01_entitlements;
mod u01_ids;
mod u01_ratelimit;
mod u01_time;
mod u02_money;
mod u03_crypto;
mod u05_event;
mod u07_rules;
mod u10_eval;
mod u10_policy;
mod u15a_render;
mod u23_schedule;
mod u32_book;
mod u32_detect;
mod u39_bench_book;
mod u39_bench_eval;
mod u48_trace;
mod u49_presets;
