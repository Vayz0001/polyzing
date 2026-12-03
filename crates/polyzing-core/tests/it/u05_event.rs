//! U05: connector event parsing and caps, content hashes, fact keys and the event and alert JSON
//! goldens.
//!
//! The event goldens are the files in docs/openapi/examples. After a deliberate payload change,
//! run the tests with UPDATE_GOLDENS=1 to rewrite them, then review the diff.

use std::num::NonZeroU32;
use std::path::PathBuf;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::connector::{
    Amount, AmountName, ConnectorEvent, ConnectorEventIn, ConnectorKind, DedupKey, FieldError,
    MarketSubject, Problem, Subject,
};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceKind, SourceRef};
use polyzing_core::event::fact::{BadFactKey, ChainId, ContentHash, FactKey};
use polyzing_core::event::json::{JsonError, alert_v1, canonical, event_v1};
use polyzing_core::event::kinds::{
    Edge, EventKind, GroupKey, MarketLink, MarketRef, MarketStage, MarketStageKind, PositionChange,
    PositionChangeKind, RetractReason, Role, SignalEdge, SystemEvent, SystemKind, Tag, TextError,
    TradeLeg,
};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, DestinationId, EventId, IdError, ProtocolVersion, RuleId,
    RuleVersion, SourceId, TenantId, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{ParseMoneyError, Price, Shares, Side, Usdc};
use polyzing_core::severity::{Scope, Severity};
use serde_json::{Map, Value, json};
use uuid::Uuid;

/// 2025-11-30T12:00:00.000Z.
const RECEIVED: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
const TOKEN: &str = "71321045679252212594626385532706912750332728571942532289631379312455583992563";

fn event_id() -> EventId {
    EventId::from_uuid(Uuid::from_u128(0x0190_f0e4_b9a8_7c3d_8e2f_1a2b_3c4d_5e6f))
}

fn source_id() -> SourceId {
    SourceId::from_uuid(Uuid::from_u128(0x0190_f0e4_0000_7000_8000_0000_0000_0001))
}

fn tenant_id() -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(0x0190_f0e4_0000_7000_8000_0000_0000_0002))
}

fn rule_id() -> RuleId {
    RuleId::from_uuid(Uuid::from_u128(0x0190_f0e4_0000_7000_8000_0000_0000_0003))
}

#[cfg(test)]
fn token() -> TokenId {
    TOKEN.parse().unwrap()
}

#[cfg(test)]
fn deserialize(body: Value) -> ConnectorEventIn {
    serde_json::from_value(body).unwrap()
}

#[cfg(test)]
fn parse(body: Value) -> ConnectorEvent {
    deserialize(body).parse(event_id(), RECEIVED).unwrap()
}

/// The problems of `body` as (pointer, problem) pairs, which must not be empty.
#[cfg(test)]
fn problems(body: Value) -> Vec<(String, Problem)> {
    let errors = deserialize(body).parse(event_id(), RECEIVED).unwrap_err();
    assert!(!errors.is_empty());
    errors
        .into_iter()
        .map(|FieldError { pointer, problem }| (pointer, problem))
        .collect()
}

fn minimal() -> Value {
    json!({"kind": "app.deploy", "title": "Deployed"})
}

/// The minimal body with `field` set to `value`.
#[cfg(test)]
fn with(field: &str, value: Value) -> Value {
    let mut body = minimal();
    body.as_object_mut()
        .unwrap()
        .insert(field.to_owned(), value);
    body
}

fn one(pointer: &str, problem: Problem) -> Vec<(String, Problem)> {
    vec![(pointer.to_owned(), problem)]
}

// Parsing and defaults.

#[test]
fn the_two_field_body_parses_with_every_default() {
    let event = parse(minimal());
    assert_eq!(event.kind().as_str(), "app.deploy");
    assert_eq!(event.title(), "Deployed");
    assert_eq!(event.dedup_key(), &DedupKey::assigned(event_id()));
    assert_eq!(event.dedup_key().client(), None);
    assert_eq!(event.severity(), Severity::Info);
    assert_eq!(event.occurred_at(), RECEIVED);
    assert_eq!(event.body(), None);
    assert_eq!(event.subject(), &Subject::default());
    assert_eq!(event.market(), &MarketLink::Unknown);
    assert!(event.tags().is_empty());
    assert!(event.amounts().is_empty());
    assert!(event.data().is_empty());
}

#[test]
fn assigned_dedup_keys_differ_per_event() {
    let other = EventId::from_uuid(Uuid::from_u128(7));
    let first = deserialize(minimal()).parse(event_id(), RECEIVED).unwrap();
    let second = deserialize(minimal()).parse(other, RECEIVED).unwrap();
    assert_ne!(first.dedup_key(), second.dedup_key());
    assert_eq!(first.content_hash(), second.content_hash());
}

#[test]
fn every_field_parses() {
    let event = parse(json!({
        "kind": "ci.build-failed",
        "title": "Build 42 failed",
        "dedup_key": "build-42",
        "severity": "error",
        "occurred_at": "2025-11-30T13:00:00.250+01:00",
        "body": "Step test failed",
        "subject": {
            "market": {"condition_id": format!("0x{}", "cc".repeat(32)), "token_id": TOKEN},
            "wallet": format!("0x{}", "AB".repeat(20)),
            "url": "https://ci.example.com/builds/42"
        },
        "tags": ["ci", "main"],
        "amounts": {"duration_s": "312.5", "delta": "-0.000001"},
        "data": {"commit": "abc123", "nested": {"n": 1}}
    }));
    assert_eq!(event.dedup_key().client(), Some("build-42"));
    assert_eq!(event.severity(), Severity::Error);
    assert_eq!(
        event.occurred_at(),
        UtcMillis::from_millis(1_764_504_000_250)
    );
    assert_eq!(event.body(), Some("Step test failed"));
    let subject = event.subject();
    assert_eq!(
        subject.market,
        Some(MarketSubject::ConditionAndToken {
            condition_id: ConditionId::from_bytes([0xcc; 32]),
            token_id: token(),
        })
    );
    assert_eq!(subject.wallet, Some(Wallet::from_bytes([0xab; 20])));
    assert_eq!(
        subject.url.as_ref().map(url::Url::as_str),
        Some("https://ci.example.com/builds/42")
    );
    let tags: Vec<&str> = event.tags().iter().map(Tag::as_str).collect();
    assert_eq!(tags, ["ci", "main"]);
    let amounts: Vec<(String, i64)> = event
        .amounts()
        .iter()
        .map(|(name, amount)| (name.to_string(), amount.as_micros()))
        .collect();
    assert_eq!(
        amounts,
        [
            ("delta".to_owned(), -1),
            ("duration_s".to_owned(), 312_500_000)
        ]
    );
    assert_eq!(event.data().get("commit"), Some(&json!("abc123")));
}

#[test]
fn every_problem_is_reported_at_once() {
    let mut found = problems(json!({
        "severity": "loud",
        "tags": ["a", "a"],
        "amounts": {"Fee": "1", "ok": "1e3"},
        "colour": "red"
    }));
    found.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        found,
        [
            ("/amounts/Fee".to_owned(), Problem::BadAmountName),
            (
                "/amounts/ok".to_owned(),
                Problem::BadAmount(ParseMoneyError::Exponent)
            ),
            ("/colour".to_owned(), Problem::UnknownField),
            ("/kind".to_owned(), Problem::Required),
            ("/severity".to_owned(), Problem::BadSeverity),
            ("/tags/1".to_owned(), Problem::Duplicate),
            ("/title".to_owned(), Problem::Required),
        ]
    );
}

#[test]
fn field_errors_display_pointer_and_problem() {
    let error = FieldError {
        pointer: "/title".to_owned(),
        problem: Problem::TooLong { max: 200 },
    };
    assert_eq!(error.to_string(), "/title: longer than 200 characters");
}

// Caps, each at its limit and one past it.

#[test]
fn kind_is_capped_at_64_characters() {
    let at_limit = "a".repeat(64);
    assert_eq!(
        parse(with("kind", json!(at_limit))).kind().as_str(),
        at_limit
    );
    assert_eq!(
        problems(with("kind", json!("a".repeat(65)))),
        one("/kind", Problem::TooLong { max: 64 })
    );
}

#[test]
fn title_is_capped_at_200_characters_not_bytes() {
    let at_limit = "é".repeat(200);
    assert_eq!(parse(with("title", json!(at_limit))).title(), at_limit);
    assert_eq!(
        problems(with("title", json!("é".repeat(201)))),
        one("/title", Problem::TooLong { max: 200 })
    );
    assert_eq!(
        problems(with("title", json!(""))),
        one("/title", Problem::Empty)
    );
}

#[test]
fn dedup_key_takes_1_to_128_characters() {
    let at_limit = "k".repeat(128);
    assert_eq!(
        parse(with("dedup_key", json!(at_limit)))
            .dedup_key()
            .client(),
        Some(at_limit.as_str())
    );
    assert_eq!(
        parse(with("dedup_key", json!("k"))).dedup_key().client(),
        Some("k")
    );
    assert_eq!(
        problems(with("dedup_key", json!("k".repeat(129)))),
        one("/dedup_key", Problem::TooLong { max: 128 })
    );
    assert_eq!(
        problems(with("dedup_key", json!(""))),
        one("/dedup_key", Problem::Empty)
    );
}

#[test]
fn body_is_capped_at_2000_characters() {
    let at_limit = "b".repeat(2_000);
    assert_eq!(
        parse(with("body", json!(at_limit))).body(),
        Some(at_limit.as_str())
    );
    assert_eq!(parse(with("body", json!(""))).body(), Some(""));
    assert_eq!(
        problems(with("body", json!("b".repeat(2_001)))),
        one("/body", Problem::TooLong { max: 2_000 })
    );
}

#[test]
fn tags_are_capped_at_10_of_32_characters() {
    let ten: Vec<String> = (0..10).map(|n| format!("t{n}")).collect();
    assert_eq!(parse(with("tags", json!(ten))).tags().len(), 10);
    let eleven: Vec<String> = (0..11).map(|n| format!("t{n}")).collect();
    assert_eq!(
        problems(with("tags", json!(eleven))),
        one("/tags", Problem::TooMany { max: 10 })
    );
    assert_eq!(parse(with("tags", json!(["x".repeat(32)]))).tags().len(), 1);
    assert_eq!(
        problems(with("tags", json!(["ok", "x".repeat(33)]))),
        one("/tags/1", Problem::TooLong { max: 32 })
    );
    assert!(parse(with("tags", json!([]))).tags().is_empty());
}

#[test]
fn tags_refuse_empty_duplicate_control_and_non_string_entries() {
    assert_eq!(
        problems(with("tags", json!([""]))),
        one("/tags/0", Problem::Empty)
    );
    assert_eq!(
        problems(with("tags", json!(["a", "b", "a"]))),
        one("/tags/2", Problem::Duplicate)
    );
    assert_eq!(
        problems(with("tags", json!(["a\nb"]))),
        one("/tags/0", Problem::ControlCharacter)
    );
    assert_eq!(
        problems(with("tags", json!([1]))),
        one("/tags/0", Problem::NotAString)
    );
    assert_eq!(
        problems(with("tags", json!("a"))),
        one("/tags", Problem::NotAnArray)
    );
}

#[test]
fn amounts_are_capped_at_8_with_names_of_up_to_32_characters() {
    let eight: Map<String, Value> = (0..8).map(|n| (format!("a{n}"), json!("1"))).collect();
    assert_eq!(
        parse(with("amounts", Value::Object(eight))).amounts().len(),
        8
    );
    let nine: Map<String, Value> = (0..9).map(|n| (format!("a{n}"), json!("1"))).collect();
    assert_eq!(
        problems(with("amounts", Value::Object(nine))),
        one("/amounts", Problem::TooMany { max: 8 })
    );
    let long_name = "n".repeat(32);
    assert_eq!(
        parse(with("amounts", json!({ long_name.clone(): "1" })))
            .amounts()
            .len(),
        1
    );
    let too_long = "n".repeat(33);
    assert_eq!(
        problems(with("amounts", json!({ too_long.clone(): "1" }))),
        one(&format!("/amounts/{too_long}"), Problem::BadAmountName)
    );
    assert!(parse(with("amounts", json!({}))).amounts().is_empty());
}

#[test]
fn data_is_capped_at_4_kib_of_canonical_json() {
    // {"x":"<s>"} is 8 bytes plus the string.
    let at_limit = json!({"x": "d".repeat(4_088)});
    assert_eq!(canonical(&at_limit).len(), 4_096);
    assert_eq!(parse(with("data", at_limit)).data().len(), 1);
    assert_eq!(
        problems(with("data", json!({"x": "d".repeat(4_089)}))),
        one("/data", Problem::TooLarge { max: 4_096 })
    );
    assert_eq!(
        problems(with("data", json!([1]))),
        one("/data", Problem::NotAnObject)
    );
}

#[test]
fn subject_url_is_https_and_capped_at_2048_characters() {
    let base = "https://example.com/";
    let at_limit = format!("{base}{}", "p".repeat(2_048 - base.len()));
    let event = parse(with("subject", json!({"url": at_limit})));
    assert_eq!(
        event.subject().url.as_ref().map(url::Url::as_str),
        Some(at_limit.as_str())
    );
    assert_eq!(
        problems(with("subject", json!({"url": format!("{at_limit}p")}))),
        one("/subject/url", Problem::TooLong { max: 2_048 })
    );
    assert_eq!(
        problems(with("subject", json!({"url": "http://example.com/"}))),
        one("/subject/url", Problem::NotHttps)
    );
    assert_eq!(
        problems(with("subject", json!({"url": "example.com"}))),
        one("/subject/url", Problem::BadUrl)
    );
}

// Unknown fields, types and grammars.

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    assert_eq!(
        problems(with("colour", json!("red"))),
        one("/colour", Problem::UnknownField)
    );
    assert_eq!(
        problems(with("subject", json!({"wallets": []}))),
        one("/subject/wallets", Problem::UnknownField)
    );
    assert_eq!(
        problems(with(
            "subject",
            json!({"market": {"token_id": TOKEN, "slug": "x"}})
        )),
        one("/subject/market/slug", Problem::UnknownField)
    );
    assert_eq!(
        problems(with("a/b~c", json!(1))),
        one("/a~1b~0c", Problem::UnknownField)
    );
}

#[test]
fn data_is_free_form() {
    let event = parse(with("data", json!({"anything": [1, null, {"deep": true}]})));
    assert_eq!(event.data().len(), 1);
}

#[test]
fn null_and_wrong_types_are_refused() {
    for field in [
        "kind",
        "title",
        "dedup_key",
        "severity",
        "occurred_at",
        "body",
    ] {
        assert_eq!(
            problems(with(field, Value::Null)),
            one(&format!("/{field}"), Problem::NotAString),
            "{field}"
        );
        assert_eq!(
            problems(with(field, json!(5))),
            one(&format!("/{field}"), Problem::NotAString),
            "{field}"
        );
    }
    assert_eq!(
        problems(with("subject", json!("x"))),
        one("/subject", Problem::NotAnObject)
    );
    assert_eq!(
        problems(with("amounts", json!(["1"]))),
        one("/amounts", Problem::NotAnObject)
    );
    assert_eq!(
        problems(with("amounts", json!({"fee": 1.5}))),
        one("/amounts/fee", Problem::NotAString)
    );
}

#[test]
fn bodies_that_are_not_objects_or_repeat_a_key_are_refused() {
    for body in ["[]", "\"x\"", "null", "1"] {
        assert!(
            serde_json::from_str::<ConnectorEventIn>(body).is_err(),
            "{body}"
        );
    }
    let repeated_top = r#"{"kind":"a.b","title":"one","title":"two"}"#;
    let repeated_nested = r#"{"kind":"a.b","title":"t","data":{"x":{"y":1,"y":2}}}"#;
    for body in [repeated_top, repeated_nested] {
        let error = serde_json::from_str::<ConnectorEventIn>(body).unwrap_err();
        assert!(error.to_string().contains("duplicate key"), "{error}");
    }
}

#[test]
fn kind_grammar_is_dotted_segments_of_lowercase_digits_underscore_and_dash() {
    for kind in [
        "app.deploy",
        "deploy",
        "a",
        "ci.build-failed",
        "a_b.c-d.e9",
        "0.1",
    ] {
        assert_eq!(kind.parse::<ConnectorKind>().unwrap().as_str(), kind);
    }
    for kind in [
        "App.deploy",
        "app..deploy",
        ".app",
        "app.",
        ".",
        "app deploy",
        "app/deploy",
        "äpp",
        "app.deploy!",
        "app:deploy",
    ] {
        assert_eq!(
            kind.parse::<ConnectorKind>(),
            Err(Problem::BadKind),
            "{kind}"
        );
    }
    assert_eq!("".parse::<ConnectorKind>(), Err(Problem::Empty));
    assert_eq!(
        problems(with("kind", json!("App.Deploy"))),
        one("/kind", Problem::BadKind)
    );
}

#[test]
fn amount_names_are_1_to_32_of_lowercase_digits_and_underscore() {
    for name in ["a", "fee_usd", "x9", "_", &"z".repeat(32)] {
        assert_eq!(name.parse::<AmountName>().unwrap().as_str(), name);
    }
    for name in [
        "",
        "Fee",
        "fee-usd",
        "fee.usd",
        "fee usd",
        "é",
        &"z".repeat(33),
    ] {
        assert_eq!(
            name.parse::<AmountName>(),
            Err(Problem::BadAmountName),
            "{name:?}"
        );
    }
}

#[test]
fn amount_values_are_strict_decimal_strings() {
    let valid = [
        ("0", 0),
        ("1.5", 1_500_000),
        ("-2", -2_000_000),
        ("0.000001", 1),
        ("-0.000001", -1),
        ("9223372036854.775807", i64::MAX),
        ("-9223372036854.775808", i64::MIN),
    ];
    for (text, micros) in valid {
        assert_eq!(
            text.parse::<Amount>().map(Amount::as_micros),
            Ok(micros),
            "{text}"
        );
    }
    let invalid = [
        ("", ParseMoneyError::Empty),
        ("1e3", ParseMoneyError::Exponent),
        ("+1", ParseMoneyError::Sign),
        ("1.0000001", ParseMoneyError::TooPrecise { scale: 6 }),
        (" 1", ParseMoneyError::Syntax),
        ("1,5", ParseMoneyError::Syntax),
        ("NaN", ParseMoneyError::Syntax),
        ("9223372036854.775808", ParseMoneyError::OutOfRange),
    ];
    for (text, error) in invalid {
        assert_eq!(
            text.parse::<Amount>(),
            Err(Problem::BadAmount(error)),
            "{text}"
        );
    }
    assert_eq!(Amount::from_micros(-1_500_000).to_string(), "-1.500000");
}

#[test]
fn severity_takes_exact_names_only() {
    for severity in Severity::ALL {
        assert_eq!(
            parse(with("severity", json!(severity.as_str()))).severity(),
            severity
        );
    }
    for name in ["INFO", "warning", ""] {
        assert_eq!(
            problems(with("severity", json!(name))),
            one("/severity", Problem::BadSeverity)
        );
    }
}

#[test]
fn occurred_at_takes_rfc3339_with_an_offset() {
    let event = parse(with("occurred_at", json!("2025-11-30T13:00:00+01:00")));
    assert_eq!(event.occurred_at(), RECEIVED);
    let before_epoch = parse(with("occurred_at", json!("1969-12-31T23:59:59Z")));
    assert_eq!(before_epoch.occurred_at(), UtcMillis::from_millis(-1_000));
    for text in ["2025-11-30T12:00:00", "2025-11-30", "yesterday", ""] {
        assert_eq!(
            problems(with("occurred_at", json!(text))),
            one("/occurred_at", Problem::BadTime),
            "{text}"
        );
    }
}

#[test]
fn subject_market_needs_a_condition_or_a_token() {
    let condition = format!("0x{}", "cc".repeat(32));
    let only_condition = parse(with(
        "subject",
        json!({"market": {"condition_id": condition}}),
    ));
    let market = only_condition.subject().market.unwrap();
    assert_eq!(
        market,
        MarketSubject::Condition(ConditionId::from_bytes([0xcc; 32]))
    );
    assert_eq!(market.token_id(), None);
    let only_token = parse(with("subject", json!({"market": {"token_id": TOKEN}})));
    let market = only_token.subject().market.unwrap();
    assert_eq!(market, MarketSubject::Token(token()));
    assert_eq!(market.condition_id(), None);
    assert_eq!(
        problems(with("subject", json!({"market": {}}))),
        one("/subject/market", Problem::MarketWithoutId)
    );
    assert_eq!(
        problems(with("subject", json!({"market": {"token_id": "01"}}))),
        one(
            "/subject/market/token_id",
            Problem::BadId(IdError::BadDecimal)
        )
    );
    assert_eq!(
        problems(with("subject", json!({"market": {"condition_id": "0x12"}}))),
        one(
            "/subject/market/condition_id",
            Problem::BadId(IdError::WrongLength { expected: 64 })
        )
    );
    assert_eq!(
        problems(with("subject", json!({"wallet": "0xzz"}))),
        one(
            "/subject/wallet",
            Problem::BadId(IdError::WrongLength { expected: 40 })
        )
    );
    assert_eq!(
        parse(with("subject", json!({}))).subject(),
        &Subject::default()
    );
}

#[test]
fn enrichment_sets_the_market_without_changing_the_hash() {
    let mut event = parse(with("subject", json!({"market": {"token_id": TOKEN}})));
    let hash = event.content_hash();
    event.set_market(MarketLink::Combo {
        condition_id: ConditionId::from_bytes([1; 32]),
    });
    assert!(matches!(event.market(), MarketLink::Combo { .. }));
    assert_eq!(event.content_hash(), hash);
}

// Content hashes.

#[test]
fn identical_content_hashes_identically_regardless_of_key_order() {
    let a =
        r#"{"kind":"app.deploy","title":"T","dedup_key":"k","data":{"a":1,"b":{"c":2,"d":[3,4]}}}"#;
    let b = r#"{ "data": {"b": {"d": [3, 4], "c": 2}, "a": 1},
                 "dedup_key": "k", "title": "T", "kind": "app.deploy" }"#;
    let hash = |text: &str| {
        serde_json::from_str::<ConnectorEventIn>(text)
            .unwrap()
            .parse(event_id(), RECEIVED)
            .unwrap()
            .content_hash()
    };
    assert_eq!(hash(a), hash(b));
    let reordered_array =
        r#"{"kind":"app.deploy","title":"T","dedup_key":"k","data":{"a":1,"b":{"c":2,"d":[4,3]}}}"#;
    assert_ne!(hash(a), hash(reordered_array));
}

#[test]
fn a_minimal_keyed_event_received_at_two_times_hashes_identically() {
    let body = with("dedup_key", json!("deploy-7"));
    let first = deserialize(body.clone())
        .parse(event_id(), RECEIVED)
        .unwrap();
    let later = deserialize(body)
        .parse(
            EventId::from_uuid(Uuid::from_u128(9)),
            UtcMillis::from_millis(RECEIVED.as_millis() + 86_400_000),
        )
        .unwrap();
    assert_ne!(first.occurred_at(), later.occurred_at());
    assert_eq!(first.content_hash(), later.content_hash());
}

#[test]
fn different_client_content_hashes_differently() {
    let base = parse(with("dedup_key", json!("k"))).content_hash();
    let mut other = with("dedup_key", json!("k"));
    other["title"] = json!("Deployed!");
    assert_ne!(parse(other).content_hash(), base);
    // A sent default is still client content: only receive-time defaults are left out.
    let mut explicit = with("dedup_key", json!("k"));
    explicit["severity"] = json!("info");
    assert_ne!(parse(explicit).content_hash(), base);
}

#[test]
fn content_hash_is_sha256_of_canonical_json() {
    let hash = ContentHash::of_json(&json!({"b": 1, "a": "x"}));
    let digest = ring::digest::digest(&ring::digest::SHA256, br#"{"a":"x","b":1}"#);
    assert_eq!(hash.as_bytes().as_slice(), digest.as_ref());
    assert_eq!(ContentHash::from_bytes(*hash.as_bytes()), hash);
    let hex = hash.to_string();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[test]
fn canonical_json_sorts_keys_and_escapes_like_serde_json() {
    let value = json!({
        "z": [1, -2, 1.5, true, false, null],
        "a": {"y": "quote \" back \\ nl \n tab \t bell \u{7} del \u{7f} é 😀", "b": {}},
        "": [],
    });
    assert_eq!(canonical(&value), serde_json::to_vec(&value).unwrap());
    assert_eq!(
        String::from_utf8(canonical(&json!({"b": {"d": 1, "c": 2}, "a": 0}))).unwrap(),
        r#"{"a":0,"b":{"c":2,"d":1}}"#
    );
}

// Fact keys and ids.

#[test]
fn fact_keys_follow_every_row_of_the_identity_table() {
    let tx = TxHash::from_bytes([0xaa; 32]);
    let wallet = Wallet::from_bytes([0x11; 20]);
    let tx_hex = format!("0x{}", "aa".repeat(32));
    let wallet_hex = format!("0x{}", "11".repeat(20));
    assert_eq!(
        FactKey::trade_leg(
            ChainId::POLYGON,
            tx,
            wallet,
            token(),
            Side::Buy,
            Role::Taker
        )
        .as_str(),
        format!("leg:137:{tx_hex}:{wallet_hex}:{TOKEN}:buy:taker")
    );
    assert_eq!(
        FactKey::trade_leg(
            ChainId::new(80_002),
            tx,
            wallet,
            token(),
            Side::Sell,
            Role::Maker
        )
        .as_str(),
        format!("leg:80002:{tx_hex}:{wallet_hex}:{TOKEN}:sell:maker")
    );
    assert_eq!(
        FactKey::position_change(wallet, token(), tx).as_str(),
        format!("pos:{wallet_hex}:{TOKEN}:{tx_hex}")
    );
    assert_eq!(
        FactKey::event(event_id()).as_str(),
        "evt:evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"
    );
    assert_eq!(
        FactKey::market_stage(
            ConditionId::from_bytes([0xcc; 32]),
            MarketStageKind::ResolutionProposed,
            1
        )
        .as_str(),
        format!("mkt:0x{}:resolution_proposed:1", "cc".repeat(32))
    );
    assert_eq!(
        FactKey::market_listed(ConditionId::from_bytes([0xcc; 32])).as_str(),
        format!("mkt:0x{}:listed:0", "cc".repeat(32))
    );
    let group: GroupKey = "wallet:0x11".parse().unwrap();
    assert_eq!(
        FactKey::signal_edge(rule_id(), &group, UtcMillis::from_millis(1_764_504_000_123)).as_str(),
        format!("sig:{}:wallet:0x11:1764504000123", rule_id())
    );
    assert_eq!(
        FactKey::signal_edge(rule_id(), &group, UtcMillis::from_millis(-5)).as_str(),
        format!("sig:{}:wallet:0x11:-5", rule_id())
    );
}

#[test]
fn payload_fact_keys_match_the_builders() {
    let leg = trade_leg();
    assert_eq!(
        leg.fact_key(ChainId::POLYGON),
        FactKey::trade_leg(
            ChainId::POLYGON,
            leg.tx,
            leg.wallet,
            leg.token,
            leg.side,
            leg.role
        )
    );
    let change = position_change();
    assert_eq!(
        change.fact_key(),
        FactKey::position_change(change.wallet, change.token, change.tx)
    );
    let stage = market_stage();
    assert_eq!(
        stage.fact_key(),
        FactKey::market_stage(stage.condition_id, stage.stage, stage.revision)
    );
    let edge = signal_edge();
    assert_eq!(
        edge.fact_key(),
        FactKey::signal_edge(edge.rule_id, &edge.group, edge.at)
    );
}

#[test]
fn stored_fact_keys_parse_back_and_unknown_ones_are_refused() {
    let key = FactKey::event(event_id());
    assert_eq!(key.as_str().parse::<FactKey>(), Ok(key.clone()));
    assert_eq!(serde_json::to_value(&key).unwrap(), json!(key.as_str()));
    assert_eq!(
        serde_json::from_value::<FactKey>(json!(key.as_str())).unwrap(),
        key
    );
    for text in ["", "leg:", "evt", "alr:x", "LEG:x", " evt:x"] {
        assert_eq!(text.parse::<FactKey>(), Err(BadFactKey), "{text:?}");
    }
    assert!(serde_json::from_value::<FactKey>(json!("nope:x")).is_err());
}

#[test]
fn alert_transition_and_delivery_ids_come_from_their_natural_keys() {
    let fact = FactKey::event(event_id());
    let alert = alert_id(tenant_id(), rule_id(), &fact);
    assert_eq!(alert, alert_id(tenant_id(), rule_id(), &fact));
    assert_ne!(
        alert,
        alert_id(
            tenant_id(),
            rule_id(),
            &FactKey::event(EventId::from_uuid(Uuid::nil()))
        )
    );
    let first = transition_id(alert, NonZeroU32::MIN);
    let second = transition_id(alert, NonZeroU32::new(2).unwrap());
    assert_ne!(first, second);
    assert_eq!(first, transition_id(alert, NonZeroU32::MIN));
    let destination = DestinationId::from_uuid(Uuid::from_u128(5));
    assert_eq!(
        delivery_id(first, destination),
        delivery_id(first, destination)
    );
    assert_ne!(
        delivery_id(first, destination),
        delivery_id(second, destination)
    );
}

#[test]
fn tags_and_group_keys_refuse_empty_long_and_control_text() {
    assert_eq!("".parse::<Tag>(), Err(TextError::Empty));
    assert!("t".repeat(64).parse::<Tag>().is_ok());
    assert_eq!(
        "t".repeat(65).parse::<Tag>(),
        Err(TextError::TooLong { max: 64 })
    );
    assert_eq!("a\u{0}".parse::<Tag>(), Err(TextError::ControlCharacter));
    assert!("g".repeat(256).parse::<GroupKey>().is_ok());
    assert_eq!(
        "g".repeat(257).parse::<GroupKey>(),
        Err(TextError::TooLong { max: 256 })
    );
    assert_eq!(
        serde_json::to_value("x".parse::<Tag>().unwrap()).unwrap(),
        json!("x")
    );
    assert!(serde_json::from_value::<Tag>(json!("")).is_err());
}

#[test]
fn source_refs_name_their_kind() {
    let cases = [
        (
            SourceRef::Chain {
                provider: "publicnode".to_owned(),
            },
            SourceKind::Chain,
        ),
        (SourceRef::DataApi, SourceKind::DataApi),
        (SourceRef::Gamma, SourceKind::Gamma),
        (SourceRef::Clob, SourceKind::Clob),
        (SourceRef::Connector(source_id()), SourceKind::Connector),
        (SourceRef::System, SourceKind::System),
    ];
    for (source, kind) in cases {
        assert_eq!(source.kind(), kind);
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(kind.as_str()));
    }
}

#[test]
fn a_connector_envelope_carries_the_event_id_tenant_and_receive_time() {
    let event = parse(with("occurred_at", json!("2025-11-30T11:00:00Z")));
    let envelope = Envelope::connector(event_id(), tenant_id(), source_id(), RECEIVED, event);
    assert_eq!(envelope.schema, SchemaVersion::V1);
    assert_eq!(envelope.fact_key, FactKey::event(event_id()));
    assert_eq!(envelope.revision, 0);
    assert_eq!(envelope.scope, Scope::Tenant(tenant_id()));
    assert_eq!(envelope.source, SourceRef::Connector(source_id()));
    assert_eq!(
        envelope.occurred_at,
        UtcMillis::from_millis(RECEIVED.as_millis() - 3_600_000)
    );
    assert_eq!(envelope.observed_at, RECEIVED);
    assert_eq!(envelope.finality, Finality::NotApplicable);
    assert!(!envelope.delayed);
}

// Goldens: one polyzing.event/v1 payload per event kind, one alert payload per transition type.

#[cfg(test)]
fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi/examples")
}

/// Compares `value`, pretty-printed, with the example file `name` byte for byte.
#[cfg(test)]
fn golden(name: &str, value: &Value) {
    let path = examples_dir().join(name);
    let rendered = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    let expected = std::fs::read_to_string(&path).expect("golden file; UPDATE_GOLDENS=1 writes it");
    assert_eq!(rendered, expected, "{name}");
}

#[cfg(test)]
fn market() -> MarketRef {
    MarketRef {
        condition_id: ConditionId::from_bytes([0xcc; 32]),
        question: "Will it rain in Lisbon on 1 December?".to_owned(),
        outcome: Some("Yes".to_owned()),
        tags: vec!["weather".parse().unwrap(), "europe".parse().unwrap()],
        end_date: Some(UtcMillis::from_millis(1_764_633_600_000)),
        protocol: ProtocolVersion::PmV2,
    }
}

#[cfg(test)]
fn trade_leg() -> TradeLeg {
    TradeLeg {
        protocol: ProtocolVersion::PmV2,
        exchange: Wallet::from_bytes([0xe0; 20]),
        tx: TxHash::from_bytes([0xaa; 32]),
        block: BlockNumber::new(79_000_123),
        block_hash: Some(BlockHash::from_bytes([0xbb; 32])),
        wallet: Wallet::from_bytes([0x11; 20]),
        role: Role::Taker,
        side: Side::Buy,
        token: token(),
        shares: Shares::from_micros(12_500_000).unwrap(),
        notional: Usdc::from_micros(6_250_000).unwrap(),
        price: Price::from_micros(500_000).unwrap(),
        fills: 2,
        market: MarketLink::Known(market()),
    }
}

#[cfg(test)]
fn position_change() -> PositionChange {
    PositionChange {
        wallet: Wallet::from_bytes([0x11; 20]),
        token: token(),
        tx: TxHash::from_bytes([0xaa; 32]),
        block: BlockNumber::new(79_000_123),
        change: PositionChangeKind::Add,
        size_before: Shares::from_micros(10_000_000).unwrap(),
        size_after: Shares::from_micros(22_500_000).unwrap(),
        fill: None,
        cost_before: None,
        cost_after: None,
        market: MarketLink::Combo {
            condition_id: ConditionId::from_bytes([0xcd; 32]),
        },
    }
}

fn market_stage() -> MarketStage {
    MarketStage {
        condition_id: ConditionId::from_bytes([0xcc; 32]),
        stage: MarketStageKind::Resolved,
        revision: 0,
        outcome: Some("Yes".to_owned()),
        tags: Vec::new(),
    }
}

#[cfg(test)]
fn signal_edge() -> SignalEdge {
    let facts = json!({"move_pct": "12.50", "window": "5m", "price": "0.420000"});
    SignalEdge {
        rule_id: rule_id(),
        rule_version: RuleVersion::new(3).unwrap(),
        group: TOKEN.parse().unwrap(),
        token: token(),
        edge: Edge::Crossed,
        at: UtcMillis::from_millis(1_764_504_000_500),
        incident: 4,
        facts: facts.as_object().unwrap().clone(),
    }
}

fn envelope(kind: EventKind, source: SourceRef, finality: Finality) -> Envelope {
    Envelope {
        schema: SchemaVersion::V1,
        id: event_id(),
        fact_key: FactKey::event(event_id()),
        revision: 0,
        scope: Scope::Public,
        source,
        occurred_at: UtcMillis::from_millis(1_764_503_999_000),
        observed_at: RECEIVED,
        finality,
        delayed: false,
        kind,
    }
}

#[cfg(test)]
fn connector_envelope() -> Envelope {
    let body = std::fs::read_to_string(examples_dir().join("event_in_full.json")).unwrap();
    let event = serde_json::from_str::<ConnectorEventIn>(&body)
        .unwrap()
        .parse(event_id(), RECEIVED)
        .unwrap();
    Envelope::connector(event_id(), tenant_id(), source_id(), RECEIVED, event)
}

#[test]
fn input_examples_parse() {
    for name in ["event_in_minimal.json", "event_in_full.json"] {
        let body = std::fs::read_to_string(examples_dir().join(name)).unwrap();
        let event = serde_json::from_str::<ConnectorEventIn>(&body).unwrap();
        assert!(event.parse(event_id(), RECEIVED).is_ok(), "{name}");
    }
}

#[test]
fn event_v1_golden_per_kind() {
    let chain = SourceRef::Chain {
        provider: "publicnode".to_owned(),
    };
    let mut leg = envelope(
        EventKind::TradeLeg(trade_leg()),
        chain.clone(),
        Finality::Final,
    );
    leg.fact_key = trade_leg().fact_key(ChainId::POLYGON);
    let mut change = envelope(
        EventKind::PositionChanged(position_change()),
        chain.clone(),
        Finality::Pending,
    );
    change.fact_key = position_change().fact_key();
    change.delayed = true;
    let mut listed = envelope(
        EventKind::MarketListed(market()),
        SourceRef::Gamma,
        Finality::NotApplicable,
    );
    listed.fact_key = FactKey::market_listed(market().condition_id);
    let mut lifecycle = envelope(
        EventKind::MarketLifecycle(market_stage()),
        SourceRef::DataApi,
        Finality::NotApplicable,
    );
    lifecycle.fact_key = market_stage().fact_key();
    let mut edge = envelope(
        EventKind::SignalEdge(signal_edge()),
        SourceRef::Clob,
        Finality::NotApplicable,
    );
    edge.fact_key = signal_edge().fact_key();
    let details = json!({"destination_id": "dst_0190f0e4000070008000000000000005", "status": 404});
    let system = envelope(
        EventKind::System(SystemEvent {
            kind: SystemKind::DestinationDisabled,
            severity: Severity::Warn,
            title: "Webhook disabled after 404".to_owned(),
            details: details.as_object().unwrap().clone(),
        }),
        SourceRef::System,
        Finality::NotApplicable,
    );
    let mut retraction = envelope(
        EventKind::Retraction {
            of: trade_leg().fact_key(ChainId::POLYGON),
            reason: RetractReason::Reorg,
        },
        chain,
        Finality::Final,
    );
    retraction.fact_key = trade_leg().fact_key(ChainId::POLYGON);
    retraction.revision = 1;
    let mut provisional = envelope(
        EventKind::TradeLeg(TradeLeg {
            block_hash: None,
            role: Role::Maker,
            market: MarketLink::Unknown,
            ..trade_leg()
        }),
        SourceRef::DataApi,
        Finality::Provisional,
    );
    provisional.fact_key = trade_leg().fact_key(ChainId::POLYGON);

    let cases = [
        ("event_out_trade_leg.json", leg),
        ("event_out_trade_leg_provisional.json", provisional),
        ("event_out_position_changed.json", change),
        ("event_out_market_listed.json", listed),
        ("event_out_market_lifecycle.json", lifecycle),
        ("event_out_signal_edge.json", edge),
        ("event_out_connector.json", connector_envelope()),
        ("event_out_system.json", system),
        ("event_out_retraction.json", retraction),
    ];
    for (name, envelope) in cases {
        let payload = event_v1(&envelope).unwrap();
        assert_eq!(payload["type"], json!(envelope.kind.type_name()), "{name}");
        golden(name, &payload);
    }
}

#[test]
fn a_minimal_connector_event_writes_nulls_and_empties() {
    let event = parse(minimal());
    let payload = event_v1(&Envelope::connector(
        event_id(),
        tenant_id(),
        source_id(),
        RECEIVED,
        event,
    ))
    .unwrap();
    assert_eq!(
        payload["payload"],
        json!({
            "kind": "app.deploy",
            "title": "Deployed",
            "dedup_key": null,
            "severity": "info",
            "occurred_at": "2025-11-30T12:00:00.000Z",
            "body": null,
            "subject": {"market": null, "wallet": null, "url": null},
            "market": null,
            "tags": [],
            "amounts": {},
            "data": {}
        })
    );
}

#[test]
fn a_time_outside_rfc3339_fails_the_payload() {
    let mut envelope = envelope(
        EventKind::MarketListed(market()),
        SourceRef::Gamma,
        Finality::NotApplicable,
    );
    envelope.occurred_at = UtcMillis::from_millis(i64::MAX);
    assert_eq!(event_v1(&envelope), Err(JsonError::TimeOutOfRange));
}

#[cfg(test)]
fn transition(kind: TransitionKind, n: u32) -> AlertTransition {
    let alert = alert_id(tenant_id(), rule_id(), &FactKey::event(event_id()));
    let n = NonZeroU32::new(n).unwrap();
    let facts = json!({"kind": "ci.build-failed", "title": "Build 42 failed", "amounts": {"duration_s": "312.500000"}});
    AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind,
        at: RECEIVED,
        rule_id: rule_id(),
        rule_version: RuleVersion::new(2).unwrap(),
        severity: Severity::Error,
        facts: facts.as_object().unwrap().clone(),
        corrects: None,
    }
}

#[test]
fn alert_v1_golden_per_transition_type() {
    let fired = transition(TransitionKind::Fired, 1);
    let alert = fired.alert_id.to_string();
    let rule = json!({"id": rule_id().to_string(), "version": 2});
    let facts = Value::Object(fired.facts.clone());
    let event = connector_envelope();
    let expected = |kind: &str, n: u32| {
        let id = transition_id(fired.alert_id, NonZeroU32::new(n).unwrap()).to_string();
        json!({
            "schema": "polyzing.alert/v1",
            "type": kind,
            "alert_id": alert,
            "transition": {"id": id, "n": n, "at": "2025-11-30T12:00:00.000Z"},
            "rule": rule,
            "severity": "error",
            "facts": facts,
        })
    };

    let mut with_event = expected("alert.fired", 1);
    with_event["event"] = event_v1(&event).unwrap();
    assert_eq!(alert_v1(&fired, Some(&event)).unwrap(), with_event);
    assert_eq!(alert_v1(&fired, None).unwrap(), expected("alert.fired", 1));

    let updated = transition(TransitionKind::Updated, 2);
    assert_eq!(
        alert_v1(&updated, None).unwrap(),
        expected("alert.updated", 2)
    );

    let cleared = transition(TransitionKind::Cleared, 3);
    assert_eq!(
        alert_v1(&cleared, None).unwrap(),
        expected("alert.cleared", 3)
    );

    let mut retracted = transition(TransitionKind::Retracted, 2);
    retracted.corrects = Some(fired.id);
    let mut correcting = expected("alert.retracted", 2);
    correcting["corrects"] = json!(fired.id.to_string());
    assert_eq!(alert_v1(&retracted, None).unwrap(), correcting);

    let names: Vec<&str> = TransitionKind::ALL
        .iter()
        .map(|kind| kind.type_name())
        .collect();
    assert_eq!(
        names,
        [
            "alert.fired",
            "alert.updated",
            "alert.cleared",
            "alert.retracted"
        ]
    );
}
