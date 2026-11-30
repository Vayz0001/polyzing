//! PolyZing web: the connector API, SSE stream and the server-rendered web UI.
//!
//! Every handler takes [`ctx::AppCtx`], whose fields are small traits, so this crate never
//! depends on polyzing-sources or polyzing-discord. Each module under [`api`] and [`pages`]
//! (and [`ops`], [`assets`], [`auth`], [`setup`]) registers its paths in its own `routes`,
//! and [`router::routes`] merges them. An endpoint whose unit has not filled its module answers
//! 501 through [`not_implemented`], naming the unit.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b3, changed only with owner approval:
//! [`ctx`], the signature of every `routes`, the paths each registers, [`server`]'s signatures,
//! and the names in `api::reader`.

pub mod api;
pub mod assets;
pub mod auth;
pub mod csrf;
pub mod ctx;
pub mod headers;
pub mod not_implemented;
pub mod openapi;
pub mod ops;
pub mod pages;
pub mod principal;
pub mod problem;
pub mod router;
pub mod server;
pub mod session;
pub mod setup;
