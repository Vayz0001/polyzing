//! The delivery component: one actor per active destination (U15b), with every contributed sender;
//! started after every sender contribution.
//!
//! Stub: U25a fills `start`. Frozen by U00b3: the signature of `start`.

use polyzing_delivery::registry::SenderRegistry;

use super::{Component, StartCtx, StartError};

/// Starts delivery actors for every active destination, after `release_all_leases`.
///
/// # Errors
///
/// [`StartError`] when the destinations cannot be read.
#[expect(clippy::todo, reason = "stub: U25a")]
pub async fn start(_ctx: &StartCtx, _senders: SenderRegistry) -> Result<Component, StartError> {
    todo!()
}
