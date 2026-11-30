//! PolyZing test helpers: `ManualClock`, loopback fakes and fixtures. Used only from tests and
//! the store contract suites; depends on no workspace crate but `polyzing-core`.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1); a module whose doc comment says
//! "Stub" is waiting for the unit it names. Helpers follow production lint rules and are shared
//! from here, never copied.

pub mod clock;
pub mod fake_clob;
pub mod fake_data_api;
pub mod fake_discord;
pub mod fake_gamma;
pub mod fake_gateway;
pub mod fake_rpc;
pub mod fake_webhook;
pub mod loopback;
pub mod prng;
pub mod schema_check;
pub mod sse_client;
pub mod tempdir;
