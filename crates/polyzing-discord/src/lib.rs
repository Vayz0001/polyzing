//! PolyZing Discord: webhook and bot-channel senders, setup helpers and the gateway.
//!
//! Every Discord request goes to the fixed Discord origin, redirected only by the admin setting
//! `POLYZING_DISCORD_PROXY` for tests (A §7.4). The senders and destination-kind operations
//! implement polyzing-delivery's seams, and the bot's setup helpers implement
//! `polyzing_core::seams::DiscordSetup`, so polyzing-web never depends on this crate.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. U00b3 declared it, and units fill their modules
//! without adding any here.

pub mod authz;
pub mod buttons;
pub mod commands;
pub mod errors;
pub mod gateway;
pub mod installations;
pub mod sender;
pub mod setup;
pub mod webhook;
