//! Rules: the `polyzing.rule/v1` language, its compiler, the per-tenant index, evaluation, the
//! firing gate, mutes, route policy, source interest and dry-run traces (A §6, §7.1).
//!
//! Stubs: U07 fills `ast`, `catalog`, `compile` and `summary`; U10 fills `index`, `eval`,
//! `firing`, `mute`, `policy` and `interest`; U48 fills `trace` (milestone 2).

pub mod ast;
pub mod catalog;
pub mod compile;
pub mod eval;
pub mod firing;
pub mod index;
pub mod interest;
pub mod mute;
pub mod policy;
pub mod summary;
pub mod trace;
