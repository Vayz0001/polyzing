//! U08: the opaque pull and SSE cursor codec.

use polyzing_core::ids::Seq;
use polyzing_store::events::{BadCursor, SeqCursor};

#[test]
fn a_cursor_round_trips_through_its_text_form() {
    let seq = |n| Seq::new(n).unwrap();
    for n in [0, 1, 41, 0x7fff_ffff, i64::MAX] {
        let cursor = SeqCursor::after(seq(n));
        let text = cursor.to_string();
        assert_eq!(text.len(), 19, "{text}");
        assert_eq!(text.parse::<SeqCursor>(), Ok(cursor));
        assert_eq!(cursor.seq(), seq(n));
    }
    assert_eq!(SeqCursor::START.to_string(), "c1_0000000000000000");
    assert_eq!(
        SeqCursor::after(seq(255)).to_string(),
        "c1_00000000000000ff"
    );
}

#[test]
fn cursors_order_by_their_seq() {
    let seq = |n| Seq::new(n).unwrap();
    assert!(SeqCursor::after(seq(2)) < SeqCursor::after(seq(10)));
    assert!(SeqCursor::START < SeqCursor::after(seq(1)));
}

#[test]
fn only_the_one_text_form_of_a_cursor_parses() {
    for bad in [
        "",
        "c1_",
        "c1_ff",
        "c1_00000000000000FF",
        "C1_00000000000000ff",
        "c2_00000000000000ff",
        "00000000000000ff",
        "c1_000000000000000ff",
        "c1_0000000000000ff",
        "c1_8000000000000000",
        "c1_ffffffffffffffff",
        "c1_+000000000000001",
        "c1_-000000000000001",
        "c1_00000000000000fg",
        " c1_00000000000000ff",
        "c1_00000000000000ff ",
        "41",
    ] {
        assert_eq!(bad.parse::<SeqCursor>(), Err(BadCursor), "{bad:?}");
    }
}
