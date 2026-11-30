//! Integration tests for polyzing-net, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b3 declared the tree, so units fill their files and never add modules here.

mod clients;
mod tls_provider;
mod u04_egress;
mod u04_http;
mod u04_ws;
