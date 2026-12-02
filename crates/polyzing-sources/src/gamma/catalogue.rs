//! The market catalogue: lazy sync when first needed, incremental pollers on a server-time
//! watermark sent as `FactsItem::Cursor` after the facts it covers, market search (A §3.5,
//! §3.12).
//!
//! Stub: U30 fills [`Catalogue`] (fields and methods) (milestone 2). Frozen by U2C: the name.

/// The process's one market catalogue; clones share it. Fields and methods: U30.
#[derive(Clone, Debug)]
pub struct Catalogue {}
