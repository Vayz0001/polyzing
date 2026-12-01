//! The server-rendered web UI: askama templates, htmx and SSE (A §9).
//!
//! U00b3 declared every module of milestones 1 to 3; each `routes` registers the module's pages,
//! answering 501 until its unit fills it.

pub mod alert;
mod api_call;
pub mod connector;
pub mod destinations;
pub mod discord_bot;
pub mod health;
pub mod inbox;
pub mod inbox_stream;
pub mod lists;
pub mod login;
pub mod mutes;
pub mod presets;
pub mod rule_edit;
pub mod rules;
pub mod wallets;
