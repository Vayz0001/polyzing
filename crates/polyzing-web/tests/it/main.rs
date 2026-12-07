//! Integration tests for polyzing-web, in one binary to keep link time down.
//!
//! A `u<unit>_<topic>` module belongs to the unit its name starts with (BUILD-PLAN 0.1);
//! `support` is shared by all of them. U00b3 declared the tree, so units fill their files and
//! never add modules here.

mod f5_destination_audit;
mod support;
mod u00b3_payloads;
mod u00b3_routes;
mod u11a_auth;
mod u11b_base;
mod u14_ingest;
mod u16_rotate;
mod u17b_discord_setup;
mod u18_pull;
mod u18_stream;
mod u19b_button_allowlist;
mod u20_inbox;
mod u21a_rules_api;
mod u21b_rules;
mod u21c_destinations;
mod u21d_editor;
mod u22_pages;
mod u23_schedules;
mod u37_health;
mod u48_tuning;
