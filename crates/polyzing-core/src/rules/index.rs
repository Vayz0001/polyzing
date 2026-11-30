//! A tenant's compiled rule set and its subject indexes (A §6.3 step 2).
//!
//! Stub: U10 fills `CompiledSet` (`build`, `candidates`, the indexes and the `any`-floor scan).

/// A tenant's compiled rules at one config revision: indexes by wallet, market, token, tag,
/// source, kind and glob prefix, the `any`-floor scan, detector registrations, source interest
/// and the route-policy snapshot. The engine installs it as `(ConfigRevision, Arc<CompiledSet>)`.
/// Fields: U10.
#[derive(Debug)]
pub struct CompiledSet {}
