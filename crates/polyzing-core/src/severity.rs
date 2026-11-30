//! Severity and scope (A §4).
//!
//! Stub: U01 fills parsing, display and serde. The variants follow A §4.

use crate::ids::TenantId;

/// How urgent an alert or event is.
///
/// Ordered `Info < Warn < Error < Critical`: `min_severity`, `spare_at`, `bypass_at` and
/// `silent_below` compare against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Needs attention.
    Warn,
    /// Something failed.
    Error,
    /// Bypasses quiet hours and mutes by default.
    Critical,
}

/// Who an event belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Public market data, shared by every tenant; it reaches a tenant only through that
    /// tenant's rules (A §6.3).
    Public,
    /// One tenant's own data: its connector and system events.
    Tenant(TenantId),
}
