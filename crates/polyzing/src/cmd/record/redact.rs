//! The Data API redaction of the fixtures' `SOURCES.md`: every non-empty `name`, `pseudonym` and
//! `bio` becomes `"redacted"`, and every non-empty `profile_image` and `profile_image_optimized`
//! becomes `"https://example.invalid/redacted.png"`. Empty strings stay empty.
//!
//! It is a text substitution on the body as received, so every other byte, number formatting
//! included, is kept: the body is scanned for JSON strings, and a string value replaced only when
//! the key before it is one of those names. A body that is not JSON is left as it is.

use std::borrow::Cow;

/// What a profile name, pseudonym or bio becomes.
const REDACTED: &str = "redacted";

/// What a profile image becomes.
const REDACTED_IMAGE: &str = "https://example.invalid/redacted.png";

/// The keys whose string values are replaced, and with what.
const KEYS: [(&str, &str); 5] = [
    ("name", REDACTED),
    ("pseudonym", REDACTED),
    ("bio", REDACTED),
    ("profile_image", REDACTED_IMAGE),
    ("profile_image_optimized", REDACTED_IMAGE),
];

/// `body` with its profile fields redacted.
pub(super) fn redact(body: &str) -> Cow<'_, str> {
    let bytes = body.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut at = 0;
    while let Some(offset) = bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|b| *b == b'"'))
    {
        let open = at + offset;
        let Some(close) = string_end(bytes, open) else {
            break;
        };
        at = close + 1;
        let Some(replacement) = body
            .get(open + 1..close)
            .and_then(|key| KEYS.iter().find(|(name, _)| *name == key))
            .map(|(_, replacement)| *replacement)
        else {
            continue;
        };
        let Some(colon) = next_significant(bytes, at).filter(|i| bytes.get(*i) == Some(&b':'))
        else {
            continue;
        };
        let Some(value_open) =
            next_significant(bytes, colon + 1).filter(|i| bytes.get(*i) == Some(&b'"'))
        else {
            continue;
        };
        let Some(value_close) = string_end(bytes, value_open) else {
            break;
        };
        at = value_close + 1;
        if value_close == value_open + 1 {
            continue;
        }
        let text = out.get_or_insert_with(|| String::with_capacity(body.len()));
        text.push_str(body.get(copied..=value_open).unwrap_or_default());
        text.push_str(replacement);
        copied = value_close;
    }
    match out {
        None => Cow::Borrowed(body),
        Some(mut text) => {
            text.push_str(body.get(copied..).unwrap_or_default());
            Cow::Owned(text)
        }
    }
}

/// The index of the quote closing the string that opens at `open`, skipping escapes.
fn string_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut at = open + 1;
    loop {
        match bytes.get(at)? {
            b'\\' => at += 2,
            b'"' => return Some(at),
            _ => at += 1,
        }
    }
}

/// The index of the first byte at or after `at` that is not JSON whitespace.
fn next_significant(bytes: &[u8], at: usize) -> Option<usize> {
    bytes
        .get(at..)?
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .map(|offset| at + offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_fields_are_redacted_and_every_other_byte_kept() {
        let body = r#"[{"name":"Alice \"A\"","pseudonym" : "Ali","bio":"","size":1.50,"price":0.1000000,"profile_image":"https://x/y.png","profile_image_optimized":"","title":"name"}]"#;
        let expected = r#"[{"name":"redacted","pseudonym" : "redacted","bio":"","size":1.50,"price":0.1000000,"profile_image":"https://example.invalid/redacted.png","profile_image_optimized":"","title":"name"}]"#;
        assert_eq!(redact(body), expected);
    }

    #[test]
    fn a_body_without_profile_fields_is_borrowed_unchanged() {
        for body in [
            "",
            "[]",
            "not json",
            r#"{"names":"x","name":5}"#,
            r#"{"name":"#,
            r#"{"title":"\"name\":\"x\""}"#,
        ] {
            assert!(
                matches!(redact(body), Cow::Borrowed(text) if text == body),
                "{body}"
            );
        }
    }

    #[test]
    fn a_name_value_cut_off_at_the_end_is_left_as_it_is() {
        let body = r#"{"name":"unterminated"#;
        assert_eq!(redact(body), body);
    }
}
