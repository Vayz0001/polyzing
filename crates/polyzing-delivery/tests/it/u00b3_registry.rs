//! U00b3: the kind registries keep one provider per destination kind.

use std::sync::Arc;

use polyzing_core::destination::DestinationKind;
use polyzing_delivery::kinds::{DuplicateKind, KindRegistry};

#[test]
fn each_kind_has_at_most_one_provider() {
    let registry = KindRegistry::<str>::from_contributions([
        (DestinationKind::DiscordWebhook, Arc::from("discord")),
        (DestinationKind::Webhook, Arc::from("webhook")),
    ])
    .unwrap();
    assert_eq!(
        registry.get(DestinationKind::Webhook).map(|p| &**p),
        Some("webhook")
    );
    assert_eq!(
        registry.get(DestinationKind::DiscordWebhook).map(|p| &**p),
        Some("discord")
    );
    assert!(registry.get(DestinationKind::DiscordBotChannel).is_none());
    assert_eq!(
        registry.kinds().collect::<Vec<_>>(),
        [DestinationKind::DiscordWebhook, DestinationKind::Webhook]
    );
    assert_eq!(format!("{registry:?}"), "{DiscordWebhook, Webhook}");
}

#[test]
fn an_empty_registry_provides_nothing() {
    let registry = KindRegistry::<str>::from_contributions([]).unwrap();
    assert_eq!(registry.kinds().count(), 0);
    assert!(registry.get(DestinationKind::Webhook).is_none());
}

#[test]
fn a_second_provider_for_one_kind_is_refused() {
    let result = KindRegistry::<str>::from_contributions([
        (DestinationKind::Webhook, Arc::from("first")),
        (DestinationKind::DiscordWebhook, Arc::from("discord")),
        (DestinationKind::Webhook, Arc::from("second")),
    ]);
    assert_eq!(
        result.map(|_| ()),
        Err(DuplicateKind(DestinationKind::Webhook))
    );
}
