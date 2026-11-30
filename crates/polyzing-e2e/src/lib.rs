//! PolyZing end-to-end harness: in-process scenarios through `run_with`, replays and real-process tests.
//!
//! Minute-scale behaviour (quiet hours, digests, the flood guard, expiry) runs in-process through
//! `polyzing_app::run::run_with` with `ManualClock`; the real binary is used only for setup,
//! kill -9 and restart, the instance lock, the CLI and wiring (BUILD-PLAN 0.1).
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. U00b3 declared it, and units fill their modules
//! without adding any here.

pub mod app;
pub mod process;
pub mod quiet;
pub mod replay;
pub mod scenario;
