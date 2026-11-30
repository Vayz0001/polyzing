//! U00b3: the `polyzing.event/v1` and `polyzing.alert/v1` schemas of
//! `docs/openapi/payloads.schema.json` hold every event golden U05 wrote and refuse malformed
//! payloads, checked with the testkit's schema checker.

use std::error::Error;
use std::path::PathBuf;

use polyzing_testkit::schema_check::{Keyword, Schema};
use polyzing_web::openapi;
use serde_json::{Value, json};

/// The payload schemas.
const PAYLOADS: &str = include_str!("../../../../docs/openapi/payloads.schema.json");

/// What a helper failed on, outside the assertions.
type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// The schema at `$defs/<name>` of the payload file, with the file's other definitions in reach.
fn definition(name: &str) -> TestResult<Schema> {
    let file: Value = serde_json::from_str(PAYLOADS)?;
    let wrapper = json!({ "$defs": file["$defs"], "$ref": format!("#/$defs/{name}") });
    Ok(Schema::compile(&wrapper)?)
}

/// Every example file whose name starts with `prefix`, by name, in name order.
fn examples(prefix: &str) -> TestResult<Vec<(String, Value)>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi/examples");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        if name.starts_with(prefix) {
            let value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            found.push((name, value));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

/// The keyword and instance pointer of every violation of `value`.
fn violations(schema: &Schema, value: &Value) -> Vec<(Keyword, String)> {
    match schema.validate(value) {
        Ok(()) => Vec::new(),
        Err(found) => found.into_iter().map(|v| (v.keyword, v.instance)).collect(),
    }
}

/// `value` with `edit` applied to its top-level object.
fn edited(value: &Value, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
    let mut copy = value.clone();
    if let Some(object) = copy.as_object_mut() {
        edit(object);
    }
    copy
}

#[test]
fn the_payload_file_compiles_within_the_checker_subset() {
    let file: Value = serde_json::from_str(PAYLOADS).unwrap();
    Schema::compile(&file).unwrap();
    for name in ["event", "source", "alert", "transition"] {
        definition(name).unwrap();
    }
}

#[test]
fn every_event_golden_is_a_valid_event_payload() {
    let schema = definition("event").unwrap();
    let goldens = examples("event_out_").unwrap();
    let documented = openapi::SPEC
        .matches("externalValue: openapi/examples/event_out_")
        .count();
    assert!(!goldens.is_empty());
    assert_eq!(goldens.len(), documented);
    for (name, golden) in &goldens {
        assert!(
            openapi::SPEC.contains(&format!("openapi/examples/{name}.json")),
            "{name} is not documented"
        );
        assert_eq!(violations(&schema, golden), [], "{name}");
    }
}

#[test]
fn malformed_event_payloads_are_refused() {
    let schema = definition("event").unwrap();
    let goldens = examples("event_out_trade_leg").unwrap();
    let (_, golden) = goldens.first().unwrap();
    let cases: [(Value, Keyword, &str); 9] = [
        (
            edited(golden, |o| drop(o.remove("schema"))),
            Keyword::Required,
            "",
        ),
        (
            edited(golden, |o| {
                drop(o.insert("schema".into(), "polyzing.event/v2".into()))
            }),
            Keyword::Enum,
            "/schema",
        ),
        (
            edited(golden, |o| {
                drop(o.insert("finality".into(), "maybe".into()))
            }),
            Keyword::Enum,
            "/finality",
        ),
        (
            edited(golden, |o| drop(o.insert("revision".into(), "0".into()))),
            Keyword::Type,
            "/revision",
        ),
        (
            edited(golden, |o| drop(o.insert("type".into(), "trade".into()))),
            Keyword::Enum,
            "/type",
        ),
        (
            edited(golden, |o| drop(o.insert("payload".into(), json!([])))),
            Keyword::Type,
            "/payload",
        ),
        (
            edited(golden, |o| drop(o.insert("scope".into(), "public".into()))),
            Keyword::AdditionalProperties,
            "/scope",
        ),
        (
            edited(golden, |o| drop(o.insert("source".into(), json!({})))),
            Keyword::Required,
            "/source",
        ),
        (
            edited(golden, |o| {
                drop(o.insert("source".into(), json!({"kind": "chain", "region": "eu"})))
            }),
            Keyword::AdditionalProperties,
            "/source/region",
        ),
    ];
    for (payload, keyword, at) in cases {
        assert_eq!(
            violations(&schema, &payload),
            [(keyword, at.to_owned())],
            "{payload}"
        );
    }
    assert!(schema.validate(&json!("polyzing.event/v1")).is_err());
}

#[test]
fn alert_payloads_carry_their_event_as_an_event_payload() {
    let schema = definition("alert").unwrap();
    let goldens = examples("event_out_connector").unwrap();
    let (_, event) = goldens.first().unwrap();
    let alert = json!({
        "schema": "polyzing.alert/v1",
        "type": "alert.fired",
        "alert_id": "alr_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f",
        "transition": {"id": "trn_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f", "n": 1, "at": "2025-11-30T12:00:00.000Z"},
        "rule": {"id": "rul_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f", "version": 3},
        "severity": "error",
        "facts": {"event_kind": "ci.build-failed"},
        "event": event,
    });
    assert_eq!(violations(&schema, &alert), []);
    let without_event = edited(&alert, |o| drop(o.remove("event")));
    assert_eq!(violations(&schema, &without_event), []);
    let correction = edited(&alert, |o| {
        o.insert("type".into(), "alert.updated".into());
        o.insert(
            "corrects".into(),
            "trn_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f".into(),
        );
    });
    assert_eq!(violations(&schema, &correction), []);

    let cases: [(Value, Keyword, &str); 7] = [
        (
            edited(&alert, |o| drop(o.remove("schema"))),
            Keyword::Required,
            "",
        ),
        (
            edited(&alert, |o| {
                drop(o.insert("schema".into(), "polyzing.alert/v0".into()))
            }),
            Keyword::Enum,
            "/schema",
        ),
        (
            edited(&alert, |o| {
                drop(o.insert("type".into(), "alert.muted".into()))
            }),
            Keyword::Enum,
            "/type",
        ),
        (
            edited(&alert, |o| {
                drop(o.insert(
                    "transition".into(),
                    json!({"id": "trn_1", "at": "2025-11-30T12:00:00.000Z"}),
                ))
            }),
            Keyword::Required,
            "/transition",
        ),
        (
            edited(&alert, |o| {
                drop(o.insert(
                    "transition".into(),
                    json!({"id": "trn_1", "n": "1", "at": "2025-11-30T12:00:00.000Z"}),
                ))
            }),
            Keyword::Type,
            "/transition/n",
        ),
        (
            edited(&alert, |o| {
                drop(o.insert(
                    "event".into(),
                    edited(event, |e| drop(e.insert("finality".into(), "maybe".into()))),
                ))
            }),
            Keyword::Enum,
            "/event/finality",
        ),
        (
            edited(&alert, |o| drop(o.insert("scope".into(), "public".into()))),
            Keyword::AdditionalProperties,
            "/scope",
        ),
    ];
    for (payload, keyword, at) in cases {
        assert_eq!(
            violations(&schema, &payload),
            [(keyword, at.to_owned())],
            "{payload}"
        );
    }
}

#[test]
fn every_alert_golden_written_so_far_is_a_valid_alert_payload() {
    // U15a replaces the {"stub": ...} placeholders with goldens; each one written is checked.
    let schema = definition("alert").unwrap();
    let goldens = examples("alert_").unwrap();
    assert!(!goldens.is_empty());
    for (name, golden) in &goldens {
        let stub = golden
            .as_object()
            .is_some_and(|o| o.len() == 1 && o.contains_key("stub"));
        if !stub {
            assert_eq!(violations(&schema, golden), [], "{name}");
        }
    }
}
