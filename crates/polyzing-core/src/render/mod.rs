//! Renderers: the canonical `polyzing.alert/v1` JSON, plain text, Discord embeds, escaping,
//! route formats, and the Human webhook body presets (A §7.4, §7.5, §7.9).
//!
//! Stubs: U15a fills `json`, `text`, `discord`, `escape` and `format` (U19a adds Discord buttons in
//! milestone 2); U49 fills `slack` and `ntfy` (milestone 3).

pub mod discord;
pub mod escape;
pub mod format;
pub mod json;
pub mod ntfy;
pub mod slack;
pub mod text;
