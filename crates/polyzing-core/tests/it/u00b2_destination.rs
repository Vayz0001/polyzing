//! U00b2: destination kinds, classes and states, and their API and storage names.

use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn assert_wire_names<T>(cases: &[(T, &str)])
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    for (value, name) in cases {
        assert_eq!(
            serde_json::to_value(value).ok(),
            Some(serde_json::Value::from(*name))
        );
        assert_eq!(
            serde_json::from_value::<T>((*name).into()).ok().as_ref(),
            Some(value)
        );
        let shouted = name.to_uppercase();
        assert!(
            serde_json::from_value::<T>(shouted.into()).is_err(),
            "{name}"
        );
    }
    assert!(serde_json::from_value::<T>("".into()).is_err());
}

#[test]
fn kinds_have_snake_case_names() {
    assert_wire_names(&[
        (DestinationKind::Webhook, "webhook"),
        (DestinationKind::DiscordWebhook, "discord_webhook"),
        (DestinationKind::DiscordBotChannel, "discord_bot_channel"),
    ]);
}

#[test]
fn classes_have_snake_case_names() {
    assert_wire_names(&[
        (DestinationClass::Human, "human"),
        (DestinationClass::Machine, "machine"),
    ]);
}

#[test]
fn statuses_have_snake_case_names() {
    assert_wire_names(&[
        (DestinationStatus::Active, "active"),
        (DestinationStatus::Disabled, "disabled"),
        (DestinationStatus::Suspended, "suspended"),
    ]);
}

#[test]
fn webhooks_default_to_machine_and_discord_to_human() {
    for (kind, class) in [
        (DestinationKind::Webhook, DestinationClass::Machine),
        (DestinationKind::DiscordWebhook, DestinationClass::Human),
        (DestinationKind::DiscordBotChannel, DestinationClass::Human),
    ] {
        assert_eq!(kind.default_class(), class, "{kind:?}");
    }
}
