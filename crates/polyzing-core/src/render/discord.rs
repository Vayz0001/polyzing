//! Discord embeds with length limits, mentions, the silent flag and buttons (A §7.4).
//!
//! One message per alert: one embed coloured by severity, the route's fields, the event's link,
//! and "Open in PolyZing" only when `PUBLIC_URL` is set. A digest is one message too. Every
//! message carries `allowed_mentions` with `parse: []` plus only the ids the route names, and
//! untrusted text is escaped ([`markdown`]).
//!
//! **Buttons.** An immediate alert a bot posts gets one row of buttons ([`DiscordMessage::with_buttons`]):
//! "Mute 1 h (here)", "Snooze rule 1 h" and "Acknowledge". Each button's `custom_id` is a
//! [`ButtonId`]: the action, the alert and the destination the message went to, so the gateway
//! knows what was pressed without storing anything per message. A webhook cannot carry buttons,
//! and a message without them serializes exactly as before.

use std::fmt;
use std::num::NonZeroUsize;
use std::str::FromStr;

use serde::Serialize;
use twilight_model::channel::message::component::{ActionRow, Button, ButtonStyle, Component};
use twilight_model::channel::message::embed::{EmbedField, EmbedFooter};
use twilight_model::channel::message::{AllowedMentions, Embed, MessageFlags};
use twilight_model::id::Id;
use twilight_model::util::Timestamp;
use url::Url;

use crate::ids::{AlertId, DestinationId};
use crate::render::escape::{markdown, truncate};
use crate::render::format::{
    DigestLayout, HumanAlert, HumanFormat, Layout, RenderError, digest_layout, layout, pinged,
};
use crate::rules::ast::{FormatStyle, Mention};
use crate::rules::policy::Notify;
use crate::severity::Severity;

/// The most characters in an embed title.
pub const TITLE_MAX: usize = 256;
/// The most characters in an embed description.
pub const DESCRIPTION_MAX: usize = 4_096;
/// The most characters in a field name.
pub const FIELD_NAME_MAX: usize = 256;
/// The most characters in a field value.
pub const FIELD_VALUE_MAX: usize = 1_024;
/// The most characters in a footer.
pub const FOOTER_MAX: usize = 2_048;
/// The most fields in an embed.
pub const FIELDS_MAX: usize = 25;
/// The most characters in an embed's title, description, field names and values and footer
/// together.
pub const EMBED_TOTAL_MAX: usize = 6_000;

/// The body of one Discord message: what an execute-webhook or create-message request sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DiscordMessage {
    /// The mentions that ping, such as `<@&123> <@456>`; empty when nobody is pinged.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub content: String,
    /// The one embed.
    pub embeds: Vec<Embed>,
    /// `parse: []` plus exactly the role and user ids in `content`.
    pub allowed_mentions: AllowedMentions,
    /// `SUPPRESS_NOTIFICATIONS` (4096) for a silent message, else empty.
    #[serde(skip_serializing_if = "MessageFlags::is_empty")]
    pub flags: MessageFlags,
    /// The row of buttons of an immediate alert a bot posts; empty, and left out, otherwise.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<Component>,
}

impl DiscordMessage {
    /// This message with the row of buttons for `alert`, sent to `destination`.
    #[must_use]
    pub fn with_buttons(mut self, alert: AlertId, destination: DestinationId) -> Self {
        self.components = buttons(alert, destination);
        self
    }
}

/// The most characters in a component's `custom_id`.
pub const CUSTOM_ID_MAX: usize = 100;

/// What a button does when pressed (A §7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ButtonAction {
    /// "Mute 1 h (here)": mutes the alert's wallet, or else its market, on this destination.
    MuteHere,
    /// "Snooze rule 1 h": mutes the alert's rule on every Human destination.
    SnoozeRule,
    /// "Acknowledge": marks the alert acknowledged.
    Acknowledge,
}

impl ButtonAction {
    /// Every action, in the order the buttons appear.
    pub const ALL: [Self; 3] = [Self::MuteHere, Self::SnoozeRule, Self::Acknowledge];

    /// Its name in a `custom_id`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MuteHere => "mute",
            Self::SnoozeRule => "snooze",
            Self::Acknowledge => "ack",
        }
    }

    /// The button's label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MuteHere => "Mute 1 h (here)",
            Self::SnoozeRule => "Snooze rule 1 h",
            Self::Acknowledge => "Acknowledge",
        }
    }
}

/// A button's `custom_id`: `pz1:<action>:<alert id>:<destination id>`, such as
/// `pz1:mute:alr_...:dst_...`, at most [`CUSTOM_ID_MAX`] characters. `pz1` versions the
/// format, so a later one can tell old messages' buttons apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ButtonId {
    /// What the button does.
    pub action: ButtonAction,
    /// The alert of the message.
    pub alert: AlertId,
    /// The destination the message was sent to.
    pub destination: DestinationId,
}

/// The version prefix of every [`ButtonId`].
const BUTTON_ID_VERSION: &str = "pz1";

/// Why a `custom_id` is not a [`ButtonId`]. Never echoes the text, which a client sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the button id is not one PolyZing made")]
pub struct ButtonIdError;

impl fmt::Display for ButtonId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{BUTTON_ID_VERSION}:{}:{}:{}",
            self.action.as_str(),
            self.alert,
            self.destination
        )
    }
}

impl FromStr for ButtonId {
    type Err = ButtonIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() > CUSTOM_ID_MAX {
            return Err(ButtonIdError);
        }
        let mut parts = text.split(':');
        let (Some(BUTTON_ID_VERSION), Some(action), Some(alert), Some(destination), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(ButtonIdError);
        };
        let action = ButtonAction::ALL
            .into_iter()
            .find(|known| known.as_str() == action)
            .ok_or(ButtonIdError)?;
        Ok(Self {
            action,
            alert: alert.parse().map_err(|_| ButtonIdError)?,
            destination: destination.parse().map_err(|_| ButtonIdError)?,
        })
    }
}

/// One action row with a button per [`ButtonAction`] for `alert` sent to `destination`.
#[must_use]
pub fn buttons(alert: AlertId, destination: DestinationId) -> Vec<Component> {
    let buttons = ButtonAction::ALL
        .into_iter()
        .map(|action| {
            Component::Button(Button {
                custom_id: Some(
                    ButtonId {
                        action,
                        alert,
                        destination,
                    }
                    .to_string(),
                ),
                disabled: false,
                emoji: None,
                id: None,
                label: Some(action.label().to_owned()),
                sku_id: None,
                style: match action {
                    ButtonAction::Acknowledge => ButtonStyle::Success,
                    ButtonAction::MuteHere | ButtonAction::SnoozeRule => ButtonStyle::Secondary,
                },
                url: None,
            })
        })
        .collect();
    vec![Component::ActionRow(ActionRow {
        components: buttons,
        id: None,
    })]
}

/// `alert` as a Discord message in `format`.
///
/// It pings `mention` when [`pinged`] says so, and is silent when `notify` is
/// [`Notify::Silent`] and it pings nobody: a message with a mention is never silent.
///
/// # Errors
///
/// As [`layout`], and [`RenderError::BadMention`] for a mention id of 0.
pub fn alert(
    alert: &HumanAlert<'_>,
    format: &HumanFormat,
    mention: Option<&Mention>,
    notify: Notify,
    public_url: Option<&Url>,
) -> Result<DiscordMessage, RenderError> {
    let layout = layout(alert, format, public_url)?;
    let pings = pinged(mention, layout.severity, layout.kind);
    message(alert_embed(&layout)?, pings, notify)
}

/// A digest of `members` as one Discord message showing at most `max_items` of them. Digests
/// ping nobody.
///
/// # Errors
///
/// As [`digest_layout`].
pub fn digest(
    members: &[HumanAlert<'_>],
    max_items: NonZeroUsize,
    notify: Notify,
    public_url: Option<&Url>,
) -> Result<DiscordMessage, RenderError> {
    let layout = digest_layout(members, max_items, public_url)?;
    message(digest_embed(&layout), None, notify)
}

/// The embed colour of `severity`: grey, amber, orange, red.
#[must_use]
pub const fn colour(severity: Severity) -> u32 {
    match severity {
        Severity::Info => 0x95_a5_a6,
        Severity::Warn => 0xf1_c4_0f,
        Severity::Error => 0xe6_7e_22,
        Severity::Critical => 0xe7_4c_3c,
    }
}

fn message(
    embed: Embed,
    pings: Option<&Mention>,
    notify: Notify,
) -> Result<DiscordMessage, RenderError> {
    let mut content = Vec::new();
    let mut allowed_mentions = AllowedMentions::default();
    if let Some(mention) = pings {
        for role in &mention.roles {
            let id = Id::new_checked(role.get()).ok_or(RenderError::BadMention)?;
            content.push(format!("<@&{id}>"));
            allowed_mentions.roles.push(id);
        }
        for user in &mention.users {
            let id = Id::new_checked(user.get()).ok_or(RenderError::BadMention)?;
            content.push(format!("<@{id}>"));
            allowed_mentions.users.push(id);
        }
    }
    let flags = if notify == Notify::Silent && content.is_empty() {
        MessageFlags::SUPPRESS_NOTIFICATIONS
    } else {
        MessageFlags::empty()
    };
    Ok(DiscordMessage {
        content: content.join(" "),
        embeds: vec![embed],
        allowed_mentions,
        flags,
        components: Vec::new(),
    })
}

fn alert_embed(layout: &Layout) -> Result<Embed, RenderError> {
    let mut budget = EMBED_TOTAL_MAX;
    let title = take(&mut budget, &markdown(&layout.title), TITLE_MAX);
    let footer = take(
        &mut budget,
        &format!("{} · {}", layout.severity, layout.kind.type_name()),
        FOOTER_MAX,
    );
    let description = described(
        &mut budget,
        &markdown(&layout.headline),
        layout.open.as_deref(),
    );
    let inline = layout.style == FormatStyle::Compact;
    let mut fields = Vec::new();
    for field in layout.fields.iter().take(FIELDS_MAX) {
        let name = truncate(&markdown(&field.label), FIELD_NAME_MAX);
        // A field that does not fit whole keeps its name and as much of its value as fits; once
        // the budget is spent, the remaining fields are left out.
        let Some(room) = budget
            .checked_sub(name.chars().count())
            .filter(|room| *room > 0)
        else {
            break;
        };
        let value = if field.value.is_empty() {
            "(empty)".to_owned()
        } else {
            markdown(&field.value)
        };
        let value = truncate(&value, FIELD_VALUE_MAX.min(room));
        budget = room - value.chars().count();
        fields.push(EmbedField {
            inline,
            name,
            value,
        });
    }
    let millis = layout.at.as_millis();
    let timestamp = millis
        .checked_mul(1_000)
        .and_then(|micros| Timestamp::from_micros(micros).ok())
        .ok_or(RenderError::TimeOutOfRange)?;
    Ok(Embed {
        color: Some(colour(layout.severity)),
        description: Some(description),
        fields,
        footer: Some(footer_of(footer)),
        timestamp: Some(timestamp),
        title: Some(title),
        url: layout.link.clone(),
        ..empty_embed()
    })
}

fn digest_embed(layout: &DigestLayout) -> Embed {
    let mut budget = EMBED_TOTAL_MAX;
    let title = take(&mut budget, &markdown(&layout.title), TITLE_MAX);
    let footer = take(&mut budget, "digest", FOOTER_MAX);
    let mut body = Vec::with_capacity(layout.sections.len() + 1);
    for section in &layout.sections {
        let mut lines = vec![format!("**{}**", markdown(&section.rule))];
        lines.extend(
            section
                .lines
                .iter()
                .map(|line| format!("- {}", markdown(line))),
        );
        body.push(lines.join("\n"));
    }
    if layout.more > 0 {
        body.push(format!("and {} more", layout.more));
    }
    let description = described(&mut budget, &body.join("\n\n"), layout.open.as_deref());
    Embed {
        color: Some(colour(layout.severity)),
        description: Some(description),
        footer: Some(footer_of(footer)),
        title: Some(title),
        ..empty_embed()
    }
}

/// `text` cut to `max` and to what is left of `budget`, which it then uses up.
fn take(budget: &mut usize, text: &str, max: usize) -> String {
    let taken = truncate(text, max.min(*budget));
    *budget -= taken.chars().count();
    taken
}

/// A description of `body` (escaped markdown) followed by the "Open in PolyZing" link, which
/// is never cut: the body gives way first.
fn described(budget: &mut usize, body: &str, open: Option<&str>) -> String {
    let link = open.map_or_else(String::new, |url| format!("\n\n[Open in PolyZing]({url})"));
    let room = DESCRIPTION_MAX.min(*budget);
    let body = truncate(body, room.saturating_sub(link.chars().count()));
    let description = body + &link;
    *budget = budget.saturating_sub(description.chars().count());
    description
}

fn footer_of(text: String) -> EmbedFooter {
    EmbedFooter {
        icon_url: None,
        proxy_icon_url: None,
        text,
    }
}

fn empty_embed() -> Embed {
    Embed {
        author: None,
        color: None,
        description: None,
        fields: Vec::new(),
        flags: None,
        footer: None,
        image: None,
        kind: "rich".to_owned(),
        provider: None,
        thumbnail: None,
        timestamp: None,
        title: None,
        url: None,
        video: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::UtcMillis;

    fn ids() -> (AlertId, DestinationId) {
        let at = UtcMillis::from_millis(1_764_000_000_000);
        let destination = DestinationId::new(at);
        let alert: AlertId = format!("alr_{}", "ab".repeat(16)).parse().unwrap();
        (alert, destination)
    }

    #[test]
    fn a_button_id_round_trips_within_discords_limit() {
        let (alert, destination) = ids();
        for action in ButtonAction::ALL {
            let id = ButtonId {
                action,
                alert,
                destination,
            };
            let text = id.to_string();
            assert!(text.len() <= CUSTOM_ID_MAX, "{text}");
            assert!(text.starts_with("pz1:"), "{text}");
            assert_eq!(text.parse::<ButtonId>(), Ok(id));
        }
    }

    #[test]
    fn a_malformed_button_id_is_refused() {
        let (alert, destination) = ids();
        let long = format!("pz1:ack:{alert}:{destination}{}", "0".repeat(100));
        for text in [
            String::new(),
            "pz1".to_owned(),
            format!("pz2:ack:{alert}:{destination}"),
            format!("pz1:delete:{alert}:{destination}"),
            format!("pz1:ack:{destination}:{alert}"),
            format!("pz1:ack:{alert}"),
            format!("pz1:ack:{alert}:{destination}:extra"),
            format!("pz1:ack:{alert}:{destination} "),
            long,
        ] {
            assert_eq!(text.parse::<ButtonId>(), Err(ButtonIdError), "{text:?}");
        }
    }

    #[test]
    fn buttons_are_one_row_of_three_and_absent_by_default() {
        let (alert, destination) = ids();
        let message = DiscordMessage {
            content: String::new(),
            embeds: Vec::new(),
            allowed_mentions: AllowedMentions::default(),
            flags: MessageFlags::empty(),
            components: Vec::new(),
        };
        let plain = serde_json::to_value(&message).unwrap();
        assert!(plain.get("components").is_none(), "{plain}");

        let with = serde_json::to_value(message.with_buttons(alert, destination)).unwrap();
        let row = &with["components"][0];
        assert_eq!(row["type"], 1, "{with}");
        let labels: Vec<&str> = row["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|button| button["label"].as_str().unwrap())
            .collect();
        assert_eq!(
            labels,
            ["Mute 1 h (here)", "Snooze rule 1 h", "Acknowledge"]
        );
        assert_eq!(
            row["components"][2]["custom_id"],
            format!("pz1:ack:{alert}:{destination}")
        );
    }
}
