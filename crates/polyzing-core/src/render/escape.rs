//! Escaping of untrusted text for Discord markdown and mentions, and the line clean-up every
//! Human renderer applies first.
//!
//! Discord removes a backslash before any ASCII punctuation and shows the character as typed,
//! so escaping every markdown-significant character is safe wherever the text lands. Pings
//! are stopped by `allowed_mentions` (A §7.4); escaping `@` and `<` also keeps `@everyone`
//! and `<@123>` from rendering as mentions.

/// The characters Discord markdown, links and mentions give a meaning to anywhere in a line.
const ANYWHERE: &[char] = &['\\', '*', '_', '~', '`', '|', '<', '>', '[', ']', '@'];

/// The characters that start a heading, a list item or a quote at the start of a line.
const LINE_START: &[char] = &['-', '#', '+', '>'];

/// Where in a line the escaper is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    /// Only spaces so far.
    LineStart,
    /// Only spaces, then digits: a `.` and a space here would start a numbered item.
    Number,
    /// Anywhere else.
    Inline,
}

/// `text` with a backslash before every character Discord would read as markup, so it shows as
/// written: no formatting, masked links, mentions, headings, lists or quotes.
#[must_use]
pub fn markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    let mut position = Position::LineStart;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let numbered = position == Position::Number
            && c == '.'
            && chars.peek().is_none_or(|next| next.is_whitespace());
        let special = ANYWHERE.contains(&c)
            || (position == Position::LineStart && LINE_START.contains(&c))
            || numbered;
        if special {
            out.push('\\');
        }
        out.push(c);
        position = match (position, c) {
            (_, '\n') => Position::LineStart,
            (Position::LineStart, ' ' | '\t') => Position::LineStart,
            (Position::LineStart | Position::Number, '0'..='9') => Position::Number,
            _ => Position::Inline,
        };
    }
    out
}

/// `text` on one line: every control character, line breaks included, becomes a space.
#[must_use]
pub fn single_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `text` with its line breaks as `\n` and every other control character a space.
#[must_use]
pub fn multi_line(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

/// `text` cut to at most `max` characters, its end replaced by an ellipsis when cut.
#[must_use]
pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    match max.checked_sub(1) {
        Some(kept) => text.chars().take(kept).chain(['\u{2026}']).collect(),
        None => String::new(),
    }
}
