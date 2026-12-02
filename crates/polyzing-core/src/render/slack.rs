//! The Slack webhook body preset (A §7.9).

use serde_json::{Value, json};

/// A Slack incoming-webhook message. Disable formatting and link previews so rule and event
/// text cannot notify a channel or cause Slack to fetch an untrusted URL.
#[must_use]
pub fn message(text: String) -> Value {
    let mut body = json!({"mrkdwn": false, "unfurl_links": false, "unfurl_media": false});
    body["text"] = Value::String(escape(text));
    body
}

fn escape(text: String) -> String {
    if !text.contains(['&', '<', '>']) {
        return text;
    }
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            ch => escaped.push(ch),
        }
    }
    escaped
}
