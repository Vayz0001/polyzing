//! Destination kinds, classes and states.
//!
//! Declared and filled by U00b2, because units key on them before any one of them owns
//! destinations: route policy (U10), the destinations store (U12), the sender and kind-ops
//! registries (U00b3), the senders (U16, U17, U17b) and the destinations API (U21c). The serde
//! names are the API and storage names.

use serde::{Deserialize, Serialize};

/// The transport and payload a destination sends with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationKind {
    /// A Standard Webhooks endpoint that receives signed `polyzing.alert/v1` bodies (U16).
    Webhook,
    /// A Discord channel webhook, sent to the fixed Discord origin (U17, milestone 1).
    DiscordWebhook,
    /// A Discord channel the bot posts in (U17b, milestone 2).
    DiscordBotChannel,
}

impl DestinationKind {
    /// The class a new destination of this kind gets unless its owner picks the other one
    /// (A §6.1). Webhooks with a Human body preset (U49, milestone 3) default to Human there.
    #[must_use]
    pub const fn default_class(self) -> DestinationClass {
        match self {
            Self::Webhook => DestinationClass::Machine,
            Self::DiscordWebhook | Self::DiscordBotChannel => DestinationClass::Human,
        }
    }
}

/// Who reads what a destination receives, which decides how routes to it behave (A §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationClass {
    /// People: quiet hours, mutes targeting `human` and the flood guard apply, digest routes
    /// are allowed and messages can be silent.
    Human,
    /// Programs: the canonical payload, `quiet: ignore` by default, exempt from the flood
    /// guard, and digest routes are refused at save (v1 has no machine digest payload).
    Machine,
}

/// Whether a destination receives deliveries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationStatus {
    /// Receives deliveries.
    Active,
    /// Turned off by its owner, or after permanent failures (A §7.3); new rows are `skipped`.
    Disabled,
    /// Over its tenant's plan after a downgrade: kept, never deleted, and skipped like a
    /// disabled one (A §11).
    Suspended,
}
