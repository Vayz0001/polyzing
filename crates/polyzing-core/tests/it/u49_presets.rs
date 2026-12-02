//! U49: ntfy notification metadata and text limits.

use polyzing_core::render::ntfy;
use polyzing_core::severity::Severity;

#[test]
fn ntfy_headers_reflect_severity_and_do_not_allow_line_breaks() {
    for (severity, priority, tags) in [
        (Severity::Info, "2", "information_source"),
        (Severity::Warn, "3", "warning"),
        (Severity::Error, "4", "x"),
        (Severity::Critical, "5", "rotating_light"),
    ] {
        let msg = ntfy::message(
            "Deploy\r\nupdate",
            "Production rollout".to_owned(),
            severity,
        );
        assert_eq!(
            (msg.title.as_str(), msg.priority, msg.tags),
            ("Deploy  update", priority, tags)
        );
    }
}

#[test]
fn oversized_utf8_stays_text_rather_than_becoming_an_attachment() {
    let title = "€".repeat(400);
    let body = "€".repeat(1_400);
    let msg = ntfy::message(&title, body.clone(), Severity::Warn);
    assert_eq!(msg.title, format!("{}\u{2026}", &title[..1_020]));
    assert_eq!(msg.text, format!("{}\u{2026}", &body[..4_092]));
}
