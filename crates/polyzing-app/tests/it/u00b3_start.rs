//! U00b3: components, roles, web parts and exit codes.

use std::collections::BTreeSet;
use std::sync::Arc;

use futures_util::FutureExt;
use polyzing_app::run::RunError;
use polyzing_app::start::{
    Component, ComponentName, Role, StartError, UnknownRole, WebPart, WebParts,
};
use polyzing_core::seams::{BotStatus, MarketQuery, NotConfigured, SourceHealth};
use polyzing_store::error::StoreError;

#[test]
fn every_component_has_a_distinct_name_and_a_role() {
    let names: BTreeSet<_> = ComponentName::ALL
        .into_iter()
        .map(ComponentName::as_str)
        .collect();
    assert_eq!(names.len(), ComponentName::ALL.len());
    assert_eq!(ComponentName::Engine.role(), Role::Ingest);
    assert_eq!(ComponentName::Sources.role(), Role::Ingest);
    assert_eq!(ComponentName::Retention.role(), Role::Ingest);
    assert_eq!(ComponentName::Web.role(), Role::Web);
    assert_eq!(ComponentName::Delivery.role(), Role::Delivery);
    assert_eq!(ComponentName::Digests.role(), Role::Delivery);
    assert_eq!(ComponentName::Gateway.role(), Role::Delivery);
    assert_eq!(ComponentName::ALL.first(), Some(&ComponentName::Engine));
    assert_eq!(ComponentName::ALL.last(), Some(&ComponentName::Web));
    assert_eq!(ComponentName::DiscordBot.to_string(), "discord_bot");
}

#[test]
fn roles_parse_by_name_only() {
    for role in Role::ALL {
        assert_eq!(role.as_str().parse::<Role>(), Ok(role));
    }
    for bad in ["", "all", "Ingest", "web ", "deliveries"] {
        assert_eq!(bad.parse::<Role>(), Err(UnknownRole(bad.to_owned())));
    }
}

#[test]
fn missing_web_parts_are_filled_with_not_configured() {
    let parts = WebParts::default().complete();
    assert_eq!(parts.health.source_health(), SourceHealth::NotConfigured);
    assert_eq!(parts.discord_setup.status(), BotStatus::NotConfigured);
    assert!(
        parts
            .wallet_status
            .wallet_status(
                polyzing_core::ids::TenantId::new(polyzing_core::clock::UtcMillis::UNIX_EPOCH),
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
            )
            .now_or_never()
            .unwrap()
            .is_err()
    );
    let query = MarketQuery::new("btc").unwrap();
    assert!(
        parts
            .market_search
            .search(&query, std::num::NonZeroU32::MIN)
            .now_or_never()
            .unwrap()
            .is_err()
    );
}

#[test]
fn web_parts_merge_and_refuse_a_part_provided_twice() {
    let health = WebParts {
        health: Some(Arc::new(NotConfigured)),
        ..WebParts::default()
    };
    let setup = WebParts {
        discord_setup: Some(Arc::new(NotConfigured)),
        ..WebParts::default()
    };
    let merged = health.clone().merge(setup).unwrap();
    assert!(merged.health.is_some());
    assert!(merged.discord_setup.is_some());
    assert!(merged.market_search.is_none());
    assert!(merged.enrich.is_none());
    assert!(merged.wallet_status.is_none());
    assert!(WebParts::default().merge(WebParts::default()).is_ok());
    let wallets = WebParts {
        wallet_status: Some(Arc::new(NotConfigured)),
        ..WebParts::default()
    };
    let merged = merged.merge(wallets.clone()).unwrap();
    assert!(merged.wallet_status.is_some());
    assert!(matches!(
        merged.clone().merge(wallets),
        Err(StartError::DuplicateWebPart(WebPart::WalletStatus))
    ));
    assert!(matches!(
        merged.merge(health),
        Err(StartError::DuplicateWebPart(WebPart::Health))
    ));
}

#[test]
fn a_new_component_stops_through_its_trigger() {
    let (component, signal) = Component::new(ComponentName::Digests);
    assert_eq!(component.name, ComponentName::Digests);
    assert!(component.tasks.is_empty());
    assert!(component.senders.is_empty());
    assert!(component.kind_ops.is_empty());
    assert!(!signal.is_stopped());
    component.stop.stop();
    assert!(signal.is_stopped());
    assert_eq!(signal.stopped().now_or_never(), Some(()));
}

#[test]
fn only_a_fatal_storage_error_asks_for_a_restart() {
    assert_eq!(RunError::RESTART_EXIT_CODE, 75);
    assert_eq!(RunError::Fatal(StoreError::Closed).exit_code(), 75);
    assert_eq!(RunError::ShutdownTimedOut.exit_code(), 1);
    assert_eq!(
        RunError::Panicked {
            component: ComponentName::Engine,
            task: "engine",
        }
        .exit_code(),
        1
    );
    assert_eq!(
        RunError::Start(StartError::DuplicateWebPart(WebPart::Enrich)).exit_code(),
        1
    );
}
