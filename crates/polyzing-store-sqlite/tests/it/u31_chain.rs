//! U31 (milestone 2): the chain contract suite on SQLite.

use polyzing_store::contract::{self, SuiteReport};

use crate::u06b_tenancy::SqliteBackend;

#[tokio::test]
async fn the_chain_suite_passes() {
    let report = contract::run_chain(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "chain",
        cases: 11,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}
