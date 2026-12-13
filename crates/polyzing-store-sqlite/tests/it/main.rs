//! Integration tests for polyzing-store-sqlite, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b2 declared the tree, so units fill their files and never add modules here.

mod f5_destination_audit;
mod u06a_read_pool;
mod u06a_writer;
mod u06b_maintenance;
mod u06b_migrate;
mod u06b_tenancy;
mod u08_alerts;
mod u08_batch;
mod u08_events;
mod u08_outbox;
mod u08_seen;
mod u08_usage;
mod u09_auth;
mod u12_destinations;
mod u12_lists;
mod u12_mutes;
mod u12_rules;
mod u12_schedules;
mod u24_retention;
mod u24b_export;
mod u30_markets;
mod u31_chain;
mod u33_positions;
mod u39_bench_backup;
mod u39_bench_commit;
mod u61_wal_checkpoint;
