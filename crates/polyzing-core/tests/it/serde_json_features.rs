//! Canaries for the workspace's serde_json features. `arbitrary_precision` must stay off:
//! it buffers numbers as maps, which breaks internally tagged enums with numeric fields.
//! `raw_value` must stay on: money is parsed from the raw JSON text of a number.

use serde::Deserialize;
use serde_json::value::RawValue;

#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Tagged {
    Fill { size: u64, delta: i64 },
    Ping,
}

#[test]
fn internally_tagged_enum_with_numeric_fields_deserialises() {
    let fill: Tagged =
        serde_json::from_str(r#"{"type":"fill","size":18446744073709551615,"delta":-7}"#).unwrap();
    assert_eq!(
        fill,
        Tagged::Fill {
            size: u64::MAX,
            delta: -7
        }
    );
    let ping: Tagged = serde_json::from_str(r#"{"type":"ping"}"#).unwrap();
    assert_eq!(ping, Tagged::Ping);
}

#[test]
fn raw_value_keeps_the_exact_number_text() {
    #[derive(Deserialize)]
    struct Row<'a> {
        #[serde(borrow)]
        price: &'a RawValue,
    }
    let row: Row<'_> = serde_json::from_str(r#"{"price": 0.10}"#).unwrap();
    assert_eq!(row.price.get(), "0.10");
}
