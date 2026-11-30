//! The connector API under `/v1`: JSON, RFC 9457 problems, actions as sub-paths (A §8).
//!
//! U00b3 declared every module of milestones 1 to 3; each `routes` registers the module's
//! documented paths, answering 501 until its unit fills it.

pub mod alerts;
pub mod destinations;
pub mod destinations_webhook;
pub mod discord_setup;
pub mod events_in;
pub mod events_out;
pub mod keys;
pub mod lists;
pub mod markets;
pub mod mutes;
pub mod reader;
pub mod rules;
pub mod rules_dry_run;
pub mod schedules;
pub mod sources;
pub mod stream;
pub mod tenant;
