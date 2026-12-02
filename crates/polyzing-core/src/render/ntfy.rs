//! The ntfy webhook body preset with its title, priority and tags headers (A §7.9).

use crate::render::escape::single_line;
use crate::severity::Severity;

/// A plain-text notification with the values for its ntfy publish headers.
#[derive(Debug)]
pub struct Message {
    /// UTF-8 body of the notification.
    pub text: String,
    /// `Title`, with controls removed before making an HTTP header.
    pub title: String,
    /// `Priority`, from low to urgent.
    pub priority: &'static str,
    /// `Tags`, using ntfy's severity emoji aliases.
    pub tags: &'static str,
}

/// Pack human text so ntfy receives a notification, not an attachment.
#[must_use]
pub fn message(title: &str, mut text: String, severity: Severity) -> Message {
    let mut title = single_line(title);
    limit(&mut title, 1_024);
    limit(&mut text, 4_096);
    let (priority, tags) = match severity {
        Severity::Info => ("2", "information_source"),
        Severity::Warn => ("3", "warning"),
        Severity::Error => ("4", "x"),
        Severity::Critical => ("5", "rotating_light"),
    };
    Message {
        text,
        title,
        priority,
        tags,
    }
}

fn limit(value: &mut String, max: usize) {
    if value.len() > max {
        const ELLIPSIS: &str = "\u{2026}";
        value.truncate(value.floor_char_boundary(max - ELLIPSIS.len()));
        value.push_str(ELLIPSIS);
    }
}
