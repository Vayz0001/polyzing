//! PolyZing Polymarket sources: Polygon chain logs, the Data API, Gamma and the CLOB market feed
//! (A §3).
//!
//! Every source part runs only while compiled rules need it (A §3.12), and every fact leaves its
//! source enriched (markets resolved or `Unknown`) on the engine's facts lane, so the engine
//! never waits on the network (A §2). Detector edges go on the edges lane from the CLOB shards.
//! Each fact's envelope names the source that produced it, so rules, mutes and digests that
//! select by source kind see the truth: chain facts `SourceRef::Chain { provider }`, failover
//! and API-only legs and `/v2/resolutions` stages `SourceRef::DataApi`, catalogue listings
//! `SourceRef::Gamma`, CLOB edges `SourceRef::Clob`.
//!
//! Module owners (BUILD-PLAN milestone 2):
//! - [`chain`]: providers (U27); ABI, decoding, contract registry, sequencer and legs (U28);
//!   pipeline, finality, backfill, subscriptions, block times and coverage (U31).
//! - [`data_api`]: client and types (U29); the token resolver (U30); reconciler, failover and
//!   feeds (U34); the resolutions poller (U36).
//! - [`gamma`]: client and types (U29); the catalogue (U30).
//! - [`clob`]: the market socket, shards, subscriptions, resnapshots and market state (U35).
//! - [`positions`]: seeding, the tracker, classification and the audit (U33).
//! - [`lifecycle`] (U36) and [`health`] (U37).
//!
//! The module tree is declared up front by U2C: a unit fills the modules it owns and never adds
//! one here. A module whose doc comment says "Stub" is waiting for the unit it names. Frozen by
//! U2C: every type name, trait item and function signature declared in these modules, and the
//! fields and variants U2C wrote, which other units share; other fields and variants belong to
//! the unit that owns the file. Source cursors are `polyzing_core::seams::SourceCursor`,
//! re-exported here: `covered_from` is set through the store before a backfill, and every cursor
//! that covers facts goes on the facts lane after them as `FactsItem::Cursor`.

pub mod chain;
pub mod clob;
pub mod data_api;
pub mod gamma;
pub mod health;
pub mod lifecycle;
pub mod positions;

pub use polyzing_core::seams::{ChainFilter, CursorKey, GammaOrder, SourceCursor, TradeFeed};
