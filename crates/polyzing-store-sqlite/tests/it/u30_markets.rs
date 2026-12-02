//! U30 (milestone 2): the markets contract suite on SQLite.

use polyzing_store::contract::{self, SuiteReport};

use crate::u06b_tenancy::SqliteBackend;

#[tokio::test]
async fn the_markets_suite_passes() {
    let report = contract::run_markets(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "markets",
        cases: 15,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}
