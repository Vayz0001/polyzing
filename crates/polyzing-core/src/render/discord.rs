//! Discord embeds with length limits, mentions and the silent flag (A §7.4); buttons arrive with
//! U19a.
//!
//! One message per alert: one embed coloured by severity, the route's fields, the event's link,
//! and "Open in PolyZing" only when `PUBLIC_URL` is set. A digest is one message too. Every
//! message carries `allowed_mentions` with `parse: []` plus only the ids the route names, and
//! untrusted text is escaped ([`markdown`]).

use std::num::NonZeroUsize;

use serde::Serialize;
use twilight_model::channel::message::embed::{EmbedField, EmbedFooter};
use twilight_model::channel::message::{AllowedMentions, Embed, MessageFlags};
use twilight_model::id::Id;
use twilight_model::util::Timestamp;
use url::Url;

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
