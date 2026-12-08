//! Integration tests for polyzing-app, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b3 declared the tree, so units fill their files and never add modules here.

mod u00b3_config;
mod u00b3_start;
mod u38a_progress;
