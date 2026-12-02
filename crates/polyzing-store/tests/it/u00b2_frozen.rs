//! U00b2: pins `BatchItem`'s variants (BUILD-PLAN 0.1). Adding, removing or renaming one stops
//! this file compiling; U2C extended the pin with `FinalityCommit` and its fields and with
//! `SourceCursor`.

use polyzing_store::batch::BatchItem;

fn batch_item(item: &BatchItem) -> &'static str {
    match item {
        BatchItem::Event(_) => "event",
        BatchItem::Alert(_) => "alert",
        BatchItem::Transition(_) => "transition",
        BatchItem::AlertFinality(_) => "alert_finality",
        BatchItem::SeenFact(_) => "seen_fact",
        BatchItem::RuleState(_) => "rule_state",
        BatchItem::Suppression(_) => "suppression",
        BatchItem::RuleCounters(_) => "rule_counters",
        BatchItem::Usage(_) => "usage",
        BatchItem::FinalityCommit {
            through_block: _,
            positions: _,
        } => "finality_commit",
        BatchItem::SourceCursor(_) => "source_cursor",
    }
}

#[test]
fn batch_item_variants_are_pinned() {
    // The payloads are U08's and U12's placeholders, so the pin is compiled, not called.
    let _: fn(&BatchItem) -> &'static str = batch_item;
}
