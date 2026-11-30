//! The router: every module's routes, merged (BUILD-PLAN U00b3).
//!
//! Each API and page module registers its own paths, so units never edit this file. axum refuses
//! two handlers for one method and path when the routes merge, so building this router proves no
//! two modules claim one route. Filled by U00b3.

use axum::Router;

use crate::ctx::{AppCtx, WebStore};

/// Every route of the web server, without layers or state; `crate::server::app` adds both.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .merge(crate::ops::routes())
        .merge(crate::assets::routes())
        .merge(crate::auth::routes())
        .merge(crate::setup::routes())
        .merge(crate::api::events_in::routes())
        .merge(crate::api::sources::routes())
        .merge(crate::api::keys::routes())
        .merge(crate::api::events_out::routes())
        .merge(crate::api::alerts::routes())
        .merge(crate::api::stream::routes())
        .merge(crate::api::rules::routes())
        .merge(crate::api::lists::routes())
        .merge(crate::api::mutes::routes())
        .merge(crate::api::destinations::routes())
        .merge(crate::api::destinations_webhook::routes())
        .merge(crate::api::tenant::routes())
        .merge(crate::api::schedules::routes())
        .merge(crate::api::rules_dry_run::routes())
        .merge(crate::api::discord_setup::routes())
        .merge(crate::api::markets::routes())
        .merge(crate::pages::login::routes())
        .merge(crate::pages::inbox::routes())
        .merge(crate::pages::alert::routes())
        .merge(crate::pages::inbox_stream::routes())
        .merge(crate::pages::rules::routes())
        .merge(crate::pages::lists::routes())
        .merge(crate::pages::rule_edit::routes())
        .merge(crate::pages::destinations::routes())
        .merge(crate::pages::mutes::routes())
        .merge(crate::pages::connector::routes())
        .merge(crate::pages::health::routes())
        .merge(crate::pages::wallets::routes())
        .merge(crate::pages::discord_bot::routes())
}
