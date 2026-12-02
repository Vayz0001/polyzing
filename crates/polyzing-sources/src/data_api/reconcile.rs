//! The 15 s reconciler: both feeds matched by `(tx, wallet, token, side)` against chain legs in
//! `seen_facts`, gated by block time; `reconciled_through` advanced over fully read pages, sent
//! as `FactsItem::Cursor` after the facts it covers; receipts for API-only rows (A §3.8).
//!
//! Stub: U34 (milestone 2).
