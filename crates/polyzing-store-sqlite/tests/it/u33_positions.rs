//! U33 (milestone 2): the positions contract suite on SQLite.

use polyzing_store::contract::{self, SuiteReport};

use crate::u06b_tenancy::SqliteBackend;

#[tokio::test]
async fn the_positions_suite_passes() {
    let report = contract::run_positions(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "positions",
        cases: 11,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}
