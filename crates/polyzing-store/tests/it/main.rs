//! Integration tests for polyzing-store, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b2 declared the tree, so units fill their files and never add modules here.

mod u00b2_frozen;
mod u08_cursor;
