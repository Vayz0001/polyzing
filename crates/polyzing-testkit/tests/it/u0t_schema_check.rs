//! U0T: the schema checker against the JSON Schema test-suite cases for the keywords it supports.

use polyzing_testkit::schema_check::{Keyword, Schema, Violation};
use serde::Deserialize;
use serde_json::{Value, json};

/// Cases from the official JSON Schema test suite; see its `source` and `selection` fields.
const SUITE: &str = include_str!("u0t_schema_suite.json");

#[derive(Deserialize)]
struct Suite {
    supported: Vec<Group>,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
struct Group {
    file: String,
    description: String,
    schema: Value,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    description: String,
    data: Value,
    valid: bool,
}

#[derive(Deserialize)]
struct Refused {
    file: String,
    description: String,
    schema: Value,
}

fn violation(instance: &str, keyword: Keyword) -> (String, Keyword) {
    (instance.to_owned(), keyword)
}

fn found(violations: &[Violation]) -> Vec<(String, Keyword)> {
    violations
        .iter()
        .map(|v| (v.instance.clone(), v.keyword))
        .collect()
}

/// The schema pointer of the compile error, or a description of why there was none.
fn refusal(schema: &Value) -> String {
    match Schema::compile(schema) {
        Ok(_) => "compiled".to_owned(),
        Err(err) => err.pointer,
    }
}

#[test]
fn passes_and_fails_the_suite_cases_it_supports() {
    let suite: Suite = serde_json::from_str(SUITE).unwrap();
    let mut failures = Vec::new();
    let mut cases = 0;
    for group in &suite.supported {
        let schema = match Schema::compile(&group.schema) {
            Ok(schema) => schema,
            Err(err) => {
                failures.push(format!("{}: {}: {err}", group.file, group.description));
                continue;
            }
        };
        for case in &group.tests {
            cases += 1;
            let result = schema.validate(&case.data);
            if result.is_ok() != case.valid {
                failures.push(format!(
                    "{}: {}: {}: expected valid={}, got {result:?}",
                    group.file, group.description, case.description, case.valid
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(suite.supported.len() >= 60 && cases >= 250, "{cases} cases");
}

/// Whether `value` holds a float literal with no fractional part, such as `1.0`.
fn has_whole_float(value: &Value) -> bool {
    match value {
        Value::Number(number) => {
            number.is_f64() && number.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        Value::Array(items) => items.iter().any(has_whole_float),
        Value::Object(fields) => fields.values().any(has_whole_float),
        Value::Null | Value::Bool(_) | Value::String(_) => false,
    }
}

#[test]
fn the_suite_keeps_float_literals_as_floats() {
    // 1.0 and 1 are distinct JSON texts, and several suite cases test exactly that.
    let suite: Suite = serde_json::from_str(SUITE).unwrap();
    let whole_floats: Vec<&str> = suite
        .supported
        .iter()
        .flat_map(|group| &group.tests)
        .filter(|case| has_whole_float(&case.data))
        .map(|case| case.description.as_str())
        .collect();
    for expected in [
        "a float with zero fractional part is an integer",
        "a float with zero fractional part is a number",
        "float zero is invalid",
        "[0.0] is valid",
        "[1.0] is invalid",
    ] {
        assert!(
            whole_floats.contains(&expected),
            "{expected}: {whole_floats:?}"
        );
    }
    assert_eq!(whole_floats.len(), 10, "{whole_floats:?}");
}

#[test]
fn refuses_the_suite_schemas_outside_the_subset() {
    let suite: Suite = serde_json::from_str(SUITE).unwrap();
    let accepted: Vec<_> = suite
        .refused
        .iter()
        .filter(|group| Schema::compile(&group.schema).is_ok())
        .map(|group| format!("{}: {}", group.file, group.description))
        .collect();
    assert!(accepted.is_empty(), "{}", accepted.join("\n"));
    assert!(suite.refused.len() >= 25);
}

#[test]
fn reports_every_violation_with_its_instance_pointer() {
    let schema = Schema::compile(&json!({
        "type": "object",
        "required": ["id", "tags"],
        "properties": {
            "id": {"type": "string"},
            "tags": {"type": "array", "items": {"enum": ["a", "b"]}},
            "a/b~c": {"type": "integer"}
        },
        "additionalProperties": false
    }))
    .unwrap();
    assert_eq!(
        schema.validate(&json!({"id": "x", "tags": ["a", "b", "a"]})),
        Ok(())
    );
    let violations = schema
        .validate(&json!({"tags": ["a", "z"], "a/b~c": 1.5, "extra": true}))
        .unwrap_err();
    assert_eq!(
        found(&violations),
        [
            violation("", Keyword::Required),
            violation("/a~1b~0c", Keyword::Type),
            violation("/extra", Keyword::AdditionalProperties),
            violation("/tags/1", Keyword::Enum),
        ]
    );
    assert_eq!(
        violations[0].to_string(),
        "at \"\": missing required property \"id\""
    );
}

#[test]
fn the_root_type_is_checked_first() {
    let schema = Schema::compile(&json!({"type": "object", "required": ["id"]})).unwrap();
    let violations = schema.validate(&json!([])).unwrap_err();
    assert_eq!(found(&violations), [violation("", Keyword::Type)]);
}

#[test]
fn one_of_needs_exactly_one_match() {
    let schema = Schema::compile(&json!({
        "oneOf": [{"type": "integer"}, {"type": "number"}, {"type": "string"}]
    }))
    .unwrap();
    assert_eq!(schema.validate(&json!(1.5)), Ok(()));
    assert_eq!(schema.validate(&json!("s")), Ok(()));
    let both = schema.validate(&json!(1)).unwrap_err();
    assert_eq!(both[0].keyword, Keyword::OneOf);
    assert_eq!(both[0].message, "matched 2 of 3 oneOf schemas");
    let none = schema.validate(&json!(null)).unwrap_err();
    assert_eq!(none[0].message, "matched 0 of 3 oneOf schemas");
}

#[test]
fn integers_and_numbers_at_the_edges() {
    let integer = Schema::compile(&json!({"type": "integer"})).unwrap();
    for valid in [
        json!(0),
        json!(-1),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(1.0),
        json!(-0.0),
        json!(1e300),
    ] {
        assert_eq!(integer.validate(&valid), Ok(()), "{valid}");
    }
    for invalid in [
        json!(0.5),
        json!(-1.000_001),
        json!("1"),
        json!(true),
        json!(null),
    ] {
        assert!(integer.validate(&invalid).is_err(), "{invalid}");
    }
    let number = Schema::compile(&json!({"type": ["number", "null"]})).unwrap();
    for valid in [json!(0), json!(u64::MAX), json!(-0.5), json!(null)] {
        assert_eq!(number.validate(&valid), Ok(()), "{valid}");
    }
    assert!(number.validate(&json!("0")).is_err());
}

#[test]
fn enum_compares_numbers_by_value() {
    let schema = Schema::compile(&json!({"enum": [1, [2], {"a": 3}, u64::MAX, -5]})).unwrap();
    for valid in [
        json!(1.0),
        json!([2.0]),
        json!({"a": 3.0}),
        json!(u64::MAX),
        json!(-5),
    ] {
        assert_eq!(schema.validate(&valid), Ok(()), "{valid}");
    }
    for invalid in [
        json!(true),
        json!(2),
        json!([2, 2]),
        json!({"a": 3, "b": 1}),
        json!(u64::MAX - 1),
        json!(5),
    ] {
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn empty_and_boolean_schemas() {
    let anything = Schema::compile(&json!({})).unwrap();
    let yes = Schema::compile(&json!(true)).unwrap();
    let no = Schema::compile(&json!(false)).unwrap();
    for value in [json!(null), json!(0), json!(""), json!([]), json!({})] {
        assert_eq!(anything.validate(&value), Ok(()));
        assert_eq!(yes.validate(&value), Ok(()));
        let violations = no.validate(&value).unwrap_err();
        assert_eq!(found(&violations), [violation("", Keyword::False)]);
    }
}

#[test]
fn recursive_refs_descend_into_the_instance() {
    let schema = Schema::compile(&json!({
        "$defs": {"node": {
            "type": "object",
            "properties": {"value": {"type": "integer"}, "next": {"$ref": "#/$defs/node"}},
            "additionalProperties": false
        }},
        "$ref": "#/$defs/node"
    }))
    .unwrap();
    assert_eq!(
        schema.validate(&json!({"value": 1, "next": {"value": 2, "next": {}}})),
        Ok(())
    );
    let violations = schema
        .validate(&json!({"next": {"next": {"value": "x"}}}))
        .unwrap_err();
    assert_eq!(
        found(&violations),
        [violation("/next/next/value", Keyword::Type)]
    );
}

#[test]
fn annotations_are_ignored() {
    let schema = Schema::compile(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$comment": "c", "title": "t", "description": "d", "default": 1, "examples": [1],
        "deprecated": false, "readOnly": false, "writeOnly": false,
        "type": "string", "format": "date-time"
    }))
    .unwrap();
    assert_eq!(schema.validate(&json!("not a date")), Ok(()));
}

#[test]
fn unsupported_and_misspelt_keywords_are_refused_wherever_they_are() {
    assert_eq!(
        refusal(&json!({"properties": {"name": {"type": "string", "maxLength": 3}}})),
        "/properties/name/maxLength"
    );
    assert_eq!(refusal(&json!({"requird": ["a"]})), "/requird");
    assert_eq!(refusal(&json!({"anyOf": [true]})), "/anyOf");
    assert_eq!(refusal(&json!({"$id": "https://example.com/s"})), "/$id");
    // A definition nothing references is still checked.
    assert_eq!(
        refusal(&json!({"$defs": {"unused": {"pattern": "^a"}}})),
        "/$defs/unused/pattern"
    );
    assert_eq!(refusal(&json!({"definitions": {"x": 3}})), "/definitions/x");
}

#[test]
fn malformed_keyword_values_are_refused() {
    let cases = [
        (json!(3), ""),
        (json!(null), ""),
        (json!({"type": "int"}), "/type"),
        (json!({"type": []}), "/type"),
        (json!({"type": ["string", 1]}), "/type"),
        (json!({"required": "id"}), "/required"),
        (json!({"required": ["id", 1]}), "/required"),
        (json!({"enum": "a"}), "/enum"),
        (json!({"properties": []}), "/properties"),
        (json!({"properties": {"a": "string"}}), "/properties/a"),
        (json!({"additionalProperties": 0}), "/additionalProperties"),
        (json!({"items": [{"type": "string"}]}), "/items"),
        (json!({"oneOf": []}), "/oneOf"),
        (json!({"oneOf": {}}), "/oneOf"),
        (json!({"$defs": []}), "/$defs"),
    ];
    for (schema, pointer) in cases {
        assert_eq!(refusal(&schema), pointer, "{schema}");
    }
}

#[test]
fn only_resolvable_local_refs_are_accepted() {
    let cases = [
        (json!({"$ref": "https://example.com/s.json"}), "/$ref"),
        (json!({"$ref": "s.json#/a"}), "/$ref"),
        (json!({"$ref": "#anchor"}), "/$ref"),
        (json!({"$ref": "#/%zz"}), "/$ref"),
        (json!({"$ref": "#/%2"}), "/$ref"),
        (json!({"$ref": "#/%ff"}), "/$ref"),
        (json!({"$ref": 1}), "/$ref"),
        (json!({"$ref": "#/$defs/missing"}), "/$defs/missing"),
    ];
    for (schema, pointer) in cases {
        assert_eq!(refusal(&schema), pointer, "{schema}");
    }
    let escaped = Schema::compile(&json!({
        "$defs": {"a b": {"type": "integer"}, "c/d": {"type": "string"}},
        "properties": {"x": {"$ref": "#/$defs/a%20b"}, "y": {"$ref": "#/$defs/c~1d"}}
    }))
    .unwrap();
    assert_eq!(escaped.validate(&json!({"x": 1, "y": "s"})), Ok(()));
    assert!(escaped.validate(&json!({"x": "s"})).is_err());
}

#[test]
fn ref_and_one_of_loops_that_never_descend_are_refused() {
    let looping = [
        json!({"$ref": "#"}),
        json!({"$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}}}),
        json!({"oneOf": [{"type": "string"}, {"$ref": "#"}]}),
        json!({"properties": {"p": {"$ref": "#/properties/p"}}}),
    ];
    for schema in looping {
        let err = Schema::compile(&schema).unwrap_err();
        assert!(err.reason.contains("loops"), "{schema}: {err}");
    }
    // A ref to an ancestor through a property descends, so it is fine.
    Schema::compile(&json!({"properties": {"child": {"$ref": "#"}}})).unwrap();
}

#[test]
fn duplicate_required_names_report_once_each() {
    let schema = Schema::compile(&json!({"required": ["a", "a"]})).unwrap();
    assert_eq!(schema.validate(&json!({"a": 1})), Ok(()));
    assert_eq!(
        schema.validate(&json!([])),
        Ok(()),
        "required ignores non-objects"
    );
    let violations = schema.validate(&json!({})).unwrap_err();
    assert_eq!(violations.len(), 2);
}
