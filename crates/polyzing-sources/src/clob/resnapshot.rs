//! Budgeted REST `POST /books` for tokens quiet 5 min and for a best-level mismatch, applied only
//! if not older than the last WS book (A §3.6).
//!
//! A shard queues a token when its book reports a mismatch, when it got no socket `book` for
//! [`QUIET_AFTER`], and again while a mismatch stays unrepaired for [`RETRY_AFTER`]. It keeps one
//! request in flight, of at most [`MAX_TOKENS_PER_REQUEST`] queued tokens, run in a task of its own
//! so the read loop never waits for it. Each request first takes one request of the
//! [`CLOB_BOOKS`] budget (A §3.10). The book applies a REST snapshot only if its `timestamp` is
//! at or after the newest frame it applied ([`Book::apply_snapshot`]).
//!
//! [`Book::apply_snapshot`]: polyzing_core::book::Book::apply_snapshot

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::book::Snapshot;
use polyzing_core::clock::Clock;
use polyzing_core::ids::TokenId;
use polyzing_net::budget::{Budget, BudgetError, CLOB_BOOKS};
use polyzing_net::http::{HttpClient, HttpError, Request};
use serde_json::json;
use serde_json::value::RawValue;
use url::Url;

use super::ws::book;
use crate::data_api::client::{Fetcher, InvalidOrigin};
use crate::data_api::types::{ParseNotes, RowError};

/// A token with no socket `book` for this long gets a REST snapshot (A §3.6).
pub const QUIET_AFTER: Duration = Duration::from_secs(5 * 60);

/// A book still desynced this long after its last REST request is asked for again.
pub const RETRY_AFTER: Duration = Duration::from_secs(30);

/// The most tokens one `POST /books` asks for.
pub const MAX_TOKENS_PER_REQUEST: usize = 50;

/// The endpoint name unknown REST fields are counted under.
pub const ENDPOINT: &str = "clob_books";

/// One token's book from `POST /books`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestBook {
    /// The token.
    pub token: TokenId,
    /// Its book.
    pub snapshot: Snapshot,
}

/// Why a request for books failed. Nothing in it quotes the response.
#[derive(Debug, thiserror::Error)]
pub enum ResnapshotError {
    /// The budget refused the request.
    #[error(transparent)]
    Budget(#[from] BudgetError),
    /// The request failed on the wire.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The CLOB answered with this status.
    #[error("the CLOB answered {0}")]
    Status(u16),
    /// The body is not a JSON array of books.
    #[error("the books response is not a JSON array")]
    Body,
    /// The request could not be built.
    #[error("the books request could not be built")]
    Request,
}

/// Fetches books over REST within the budget. Clones share the client and the budget.
#[derive(Clone, Debug)]
pub struct Resnapshots {
    http: HttpClient,
    books: Url,
    budget: Arc<Budget>,
    fetcher: Fetcher,
}

impl Resnapshots {
    /// Books from the CLOB at `origin` (`POLYZING_CLOB_URL`), within `budget`'s
    /// [`CLOB_BOOKS`] family.
    ///
    /// # Errors
    ///
    /// [`InvalidOrigin`] when `origin` is more than an http or https origin.
    pub fn new(
        http: HttpClient,
        origin: Url,
        budget: Arc<Budget>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, InvalidOrigin> {
        let fetcher = Fetcher::new(http.clone(), origin, Arc::clone(&budget), clock)?;
        let books = fetcher.url("/books", &[]);
        Ok(Self {
            http,
            books,
            budget,
            fetcher,
        })
    }

    /// The books of `tokens` that parsed; entries that did not are counted and skipped, and
    /// a token the CLOB has no book for is simply missing.
    ///
    /// # Errors
    ///
    /// [`ResnapshotError`] when the request could not be made or answered.
    pub async fn fetch(&self, tokens: &[TokenId]) -> Result<Vec<RestBook>, ResnapshotError> {
        self.budget.acquire(&CLOB_BOOKS, 1).await?;
        let body: Vec<_> = tokens
            .iter()
            .map(|token| json!({ "token_id": token.to_string() }))
            .collect();
        let body = serde_json::Value::Array(body).to_string().into_bytes();
        // Converted rather than named: this crate does not depend on the header types' crate.
        let content_type = "application/json"
            .try_into()
            .map_err(|_| ResnapshotError::Request)?;
        let response = self
            .http
            .send(Request::post(self.books.clone(), content_type, body))
            .await?;
        if !response.status.is_success() {
            return Err(ResnapshotError::Status(response.status.as_u16()));
        }
        let mut notes = ParseNotes::default();
        let parsed = parse_books(&response.body, &mut notes);
        self.report(ENDPOINT, &notes);
        let (books, rejected) = parsed?;
        if let Some(first) = rejected.first() {
            metrics::counter!("clob_books_rejected_total")
                .increment(u64::try_from(rejected.len()).unwrap_or(u64::MAX));
            tracing::warn!(
                field = first.field(),
                count = rejected.len(),
                "books that did not parse were skipped"
            );
        }
        Ok(books)
    }

    /// Counts and logs the unknown field names of a CLOB response or frame, under the label bound
    /// every Polymarket client shares.
    pub(crate) fn report(&self, endpoint: &'static str, notes: &ParseNotes) {
        self.fetcher.report(endpoint, notes);
    }
}

/// Parses a `POST /books` body: the books that parsed and why the others did not.
///
/// # Errors
///
/// [`ResnapshotError::Body`] when the body is not a JSON array.
pub fn parse_books(
    body: &[u8],
    notes: &mut ParseNotes,
) -> Result<(Vec<RestBook>, Vec<RowError>), ResnapshotError> {
    let raws: Vec<&RawValue> = serde_json::from_slice(body).map_err(|_| ResnapshotError::Body)?;
    let mut books = Vec::with_capacity(raws.len());
    let mut rejected = Vec::new();
    for raw in raws {
        match book(raw.get(), "books.", notes) {
            Ok((token, _, snapshot)) => books.push(RestBook { token, snapshot }),
            Err(error) => rejected.push(error),
        }
    }
    Ok((books, rejected))
}

/// A shard's tokens waiting for a REST snapshot, each once, oldest first.
#[derive(Debug, Default)]
pub(crate) struct Queue {
    waiting: VecDeque<TokenId>,
    queued: BTreeSet<TokenId>,
}

impl Queue {
    /// Queues `token` unless it already waits; says whether it was added.
    pub(crate) fn push(&mut self, token: TokenId) -> bool {
        let added = self.queued.insert(token);
        if added {
            self.waiting.push_back(token);
        }
        added
    }

    /// Forgets `token`, which got a fresh book or left the shard.
    pub(crate) fn remove(&mut self, token: &TokenId) {
        if self.queued.remove(token) {
            self.waiting.retain(|waiting| waiting != token);
        }
    }

    /// The next request's tokens, at most [`MAX_TOKENS_PER_REQUEST`].
    pub(crate) fn take_batch(&mut self) -> Vec<TokenId> {
        let count = self.waiting.len().min(MAX_TOKENS_PER_REQUEST);
        let batch: Vec<TokenId> = self.waiting.drain(..count).collect();
        for token in &batch {
            self.queued.remove(token);
        }
        batch
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }
}
