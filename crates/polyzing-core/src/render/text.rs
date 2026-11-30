//! Plain-text alert and digest messages, drawn from the same layout as the Discord embed.
//!
//! Untrusted text is put on one line (a connector event's body keeps its line breaks) but not
//! escaped: plain text has no markup. A body preset that has markup escapes for it (U49).

use std::num::NonZeroUsize;

use url::Url;

use crate::render::escape::single_line;
use crate::render::format::{
    DigestLayout, HumanAlert, HumanFormat, Layout, RenderError, digest_layout, layout,
};
use crate::rules::ast::FormatStyle;

/// `alert` as plain text in `format`, linking to PolyZing when `public_url` is set.
///
/// # Errors
///
/// As [`layout`].
pub fn alert(
    alert: &HumanAlert<'_>,
    format: &HumanFormat,
    public_url: Option<&Url>,
) -> Result<String, RenderError> {
    Ok(write_alert(&layout(alert, format, public_url)?))
}

/// The text of `layout`: `[severity] title`, the headline, the fields (one line joined by
/// ` | ` when compact, one per line when detailed), the event's link and the PolyZing link.
#[must_use]
pub fn write_alert(layout: &Layout) -> String {
    let mut lines = vec![
        format!("[{}] {}", layout.severity, layout.title),
        layout.headline.clone(),
    ];
    let fields = layout
        .fields
        .iter()
        .map(|field| format!("{}: {}", field.label, field.value));
    match layout.style {
        FormatStyle::Compact => {
            let joined: Vec<String> = fields.map(|field| single_line(&field)).collect();
            if !joined.is_empty() {
                lines.push(joined.join(" | "));
            }
        }
        FormatStyle::Detailed => lines.extend(fields),
    }
    if let Some(link) = &layout.link {
        lines.push(format!("Link: {link}"));
    }
    if let Some(open) = &layout.open {
        lines.push(format!("Open in PolyZing: {open}"));
    }
    lines.join("\n")
}

/// A digest of `members` as plain text, showing at most `max_items` of them.
///
/// # Errors
///
/// As [`digest_layout`].
pub fn digest(
    members: &[HumanAlert<'_>],
    max_items: NonZeroUsize,
    public_url: Option<&Url>,
) -> Result<String, RenderError> {
    Ok(write_digest(&digest_layout(
        members, max_items, public_url,
    )?))
}

/// The text of `layout`: the title, then each rule's name and its members as `- ` lines,
/// "and N more", and the PolyZing link.
#[must_use]
pub fn write_digest(layout: &DigestLayout) -> String {
    let mut out = layout.title.clone();
    for section in &layout.sections {
        out.push_str("\n\n");
        out.push_str(&section.rule);
        for line in &section.lines {
            out.push_str("\n- ");
            out.push_str(line);
        }
    }
    if layout.more > 0 {
        out.push_str(&format!("\n\nand {} more", layout.more));
    }
    if let Some(open) = &layout.open {
        out.push_str(&format!("\n\nOpen in PolyZing: {open}"));
    }
    out
}
