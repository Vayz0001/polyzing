//! Delivery actors: one per active destination, claiming its rows while its limiter has room,
//! with lease fencing, `max_delivery_delay` expiry, `skipped(destination_changed)` and wakes on
//! commits, due times and lease expiry (A §7.2, §7.3).
//!
//! Stub: U15b.
