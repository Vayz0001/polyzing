//! HTTP clients per kind (Polymarket, RPC, egress) with per-kind timeouts, every constructor
//! calling `tls::ensure_provider` first (A §3.10, §13).
//!
//! Stub: U04.
