//! Seams between polyzing-web and the components it must not depend on.
//!
//! Stub, reserved for U00b3: `AppCtx`'s `HealthView` and `MarketSearch` are implemented by
//! polyzing-sources and consumed by polyzing-web, so they must live in a crate both depend on,
//! which is core or store (BUILD-PLAN U00b3). U00b2 declares no items here.
