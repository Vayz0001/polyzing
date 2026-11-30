//! Integration tests for polyzing-discord, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1).
//! U00b3 declared the tree, so units fill their files and never add modules here.

mod clients;
mod u17_webhook;
mod u17b_bot;
mod u19_commands;
mod u19a_gateway;
