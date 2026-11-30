//! PolyZing engine: matches facts against rules and commits alerts in batches.
//!
//! One task owns the compiled rule sets, rule state and the batch overlay. It drains the control,
//! edges and facts lanes in that order with one outstanding batch, and writes only through
//! `BatchCommitter::commit_batch` (A §2, §6.7). Producers reach it through the seams of
//! `polyzing_core::seams`, which [`engine::EngineHandle`] implements.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b3, changed only with owner approval:
//! the names and signatures declared in [`engine`].

pub mod activate;
pub mod batch;
pub mod dedup;
pub mod engine;
pub mod revisions;
pub mod system;
