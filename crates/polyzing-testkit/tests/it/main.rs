//! Integration tests for polyzing-testkit, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b2 declared the tree, so units fill their files and never add modules here.

mod u0t_clock;
mod u0t_loopback;
mod u0t_prng;
mod u0t_schema_check;
mod u0t_tempdir;
