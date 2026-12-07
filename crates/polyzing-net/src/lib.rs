//! PolyZing networking: HTTP and WebSocket clients with timeouts, TLS, the egress policy, budgets and backoff.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. U00b3 declared it, and units fill their modules
//! without adding any here.

pub mod backoff;
pub mod budget;
pub mod egress;
pub mod http;
pub mod tap;
pub mod tls;
pub mod ws;
