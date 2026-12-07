//! The Data API redaction of the fixtures' `SOURCES.md`: every non-empty `name`, `pseudonym` and
//! `bio` becomes `"redacted"`, and every non-empty `profile_image` and `profile_image_optimized`
//! becomes `"https://example.invalid/redacted.png"`. Empty strings stay empty.
//!
//! It is a text substitution on the body as received, so every other byte, number formatting
//! included, is kept: the body is scanned for JSON strings, and a string value replaced only when
//! the key before it, its escapes decoded, is one of those names. [`redact`] leaves a body that
//! is not JSON as it is; [`clear`], which the recorder uses, fails closed: it refuses a body that
//! is not well-formed JSON as received, and checks the redacted body parses with no profile field
//! left unredacted, so a mistake of the scanner cannot reach a recording.

use std::borrow::Cow;

use serde_json::Value;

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

/// A body [`clear`] cannot vouch for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Uncleared;

/// `body` with its profile fields redacted, once it is known to hold no other profile text:
/// the redacted body must be well-formed JSON in which every profile field is empty, redacted or
/// not a string.
pub(super) fn clear(body: &str) -> Result<Cow<'_, str>, Uncleared> {
    // The body as received first, every string decoded as the app's decoder does: a
    // substitution could replace a malformed value, or a lone surrogate, and hide it.
    serde_json::from_str::<Value>(body).map_err(|_| Uncleared)?;
    let redacted = redact(body);
    let value: Value = serde_json::from_str(&redacted).map_err(|_| Uncleared)?;
    if leaks(&value) {
        return Err(Uncleared);
    }
    Ok(redacted)
}

/// Whether `value` holds a profile field with text that is neither empty nor redacted.
fn leaks(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(leaks),
        Value::Object(fields) => fields.iter().any(|(key, field)| {
            let kept = KEYS
                .iter()
                .find(|(name, _)| name == key)
                .is_some_and(|(_, replacement)| {
                    field
                        .as_str()
                        .is_some_and(|text| !text.is_empty() && text != *replacement)
                });
            kept || leaks(field)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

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
            .get(open..=close)
            .and_then(decoded)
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

/// The text of the JSON string literal `literal`, quotes included, its escapes decoded: a key
/// may spell a letter as `\u006d`.
fn decoded(literal: &str) -> Option<Cow<'_, str>> {
    if !literal.contains('\\') {
        return literal
            .get(1..literal.len().saturating_sub(1))
            .map(Cow::Borrowed);
    }
    serde_json::from_str::<String>(literal).ok().map(Cow::Owned)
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

    #[test]
    fn keys_are_matched_with_their_escapes_decoded() {
        let body = r#"[{"na\u006de":"Alice","\u0062io":"x","p\u0073eudonym" :"y","size":1.50}]"#;
        let expected = r#"[{"na\u006de":"redacted","\u0062io":"redacted","p\u0073eudonym" :"redacted","size":1.50}]"#;
        assert_eq!(redact(body), expected);
        assert_eq!(clear(body).as_deref(), Ok(expected));
    }

    #[test]
    fn clear_keeps_number_text_and_refuses_what_it_cannot_vouch_for() {
        let body = r#"{"name":"Alice","price":0.1000000,"size":1.50,"big":123456789012345678901234567890,"nested":{"bio":"hi"}}"#;
        let expected = r#"{"name":"redacted","price":0.1000000,"size":1.50,"big":123456789012345678901234567890,"nested":{"bio":"redacted"}}"#;
        assert_eq!(clear(body).as_deref(), Ok(expected));
        assert!(matches!(clear("[]"), Ok(Cow::Borrowed("[]"))));
        for refused in [
            r#"{"name":"unterminated"#,
            r#"{"name":"Alice""#,
            "not json",
            "",
            r#"{"name":"Alice"} trailing"#,
            r#"[{"name":"Alice",}]"#,
            r#"{"name":"A\q"}"#,
            r#"{"bio":"x\u12"}"#,
            r#"{"name":"A\ud800"}"#,
            r#"{"pseudonym":"\udc00x"}"#,
        ] {
            assert_eq!(clear(refused), Err(Uncleared), "{refused}");
        }
    }

    #[test]
    fn the_check_finds_profile_text_anywhere_in_the_parsed_body() {
        assert!(leaks(
            &serde_json::json!({"a": [{"profile_image": "https://x/y.png"}]})
        ));
        assert!(leaks(&serde_json::json!([[{"pseudonym": "Ali"}]])));
        assert!(!leaks(
            &serde_json::json!({"name": 5, "bio": "", "pseudonym": null})
        ));
        assert!(!leaks(
            &serde_json::json!({"name": REDACTED, "profile_image": REDACTED_IMAGE})
        ));
    }
}
