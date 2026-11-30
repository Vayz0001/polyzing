//! The egress policy for webhooks: https only except inside the admin CIDR allowlist, denied ranges
//! checked at admission and at send through our own resolver, no redirects, 64 KiB responses
//! (A §13).
//!
//! Stub: U04.
