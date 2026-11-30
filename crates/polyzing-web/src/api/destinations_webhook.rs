//! `POST /v1/destinations/{id}/rotate-secret`: a webhook's new signing secret, shown once; both
//! secrets sign for 24 h (A §7.5).
//!
//! The webhook kind makes the rotation through its `DestinationKindOps::prepare`, asked with
//! `{"rotate_secret": true}` and the stored destination: it keeps the URL, makes a new secret and
//! keeps the replaced one signing for 24 h. The target is unchanged, so `config_generation` is
//! too and queued rows go out signed with both secrets. Scope `destinations:manage`. The answer
//! carries the destination id, the new secret (the only time it is shown), the public config and
//! how activation went, with `Cache-Control: no-store`. A destination of another kind is 409, and
//! so is a rotation while the secret the last one replaced still signs, saying until when; a
//! process that builds no webhook kind, or a stored config that does not open, answers 503.
//!
//! The store writes a destination's whole sealed config and has no compare-and-set, so two
//! changes prepared from one read would lose one of them: a secret already shown, or a new URL.
//! A rotation therefore holds the destination's lock ([`lock_destination`]) across the read,
//! the kind's `prepare` and the write, and so must every other change to a destination's config,
//! such as the generic PATCH.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use polyzing_core::destination::DestinationKind;
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_delivery::kinds::PrepareError;
use polyzing_delivery::webhook::ROTATE_SECRET;
use polyzing_store::auth::ApiScope;
use polyzing_store::rules::{DestinationPatch, SealedConfig};
use secrecy::ExposeSecret as _;
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use super::rules::{
    ApiError, activation, allow, conflict, internal, not_found, parse_id, store_error, with,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// This module's route: `POST /v1/destinations/{id}/rotate-secret`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/destinations/{id}/rotate-secret", post(rotate::<S>))
}

/// Rotates the webhook `id`'s signing secret and stores the new config.
async fn rotate<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let id: DestinationId = parse_id(&id)?;
    let held = lock_destination(tenant, id).await;
    let destination = ctx
        .store
        .destination(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    if destination.kind != DestinationKind::Webhook {
        return Err(conflict(
            "Only a webhook destination has a signing secret to rotate.",
        ));
    }
    let Some(webhooks) = ctx.destination_kinds.get(DestinationKind::Webhook) else {
        return Err(unavailable(
            "Webhook destinations are not available in this process.",
        ));
    };
    let mut request = Map::new();
    request.insert(ROTATE_SECRET.to_owned(), Value::Bool(true));
    let rotated = webhooks
        .prepare(tenant, &Value::Object(request), Some(&destination))
        .await
        .map_err(prepare_error)?;
    let Some(secret) = rotated.reveal else {
        return Err(internal("a webhook rotation revealed no secret"));
    };
    let patch = DestinationPatch {
        config: Some(SealedConfig {
            sealed: rotated.sealed,
            target: rotated.target,
        }),
        ..DestinationPatch::default()
    };
    let revision = ctx
        .store
        .update_destination(tenant, id, &patch, ctx.clock.now())
        .await
        .map_err(store_error)?;
    drop(held);
    let activation = activation(&ctx, tenant, revision).await;
    let body = json!({
        "id": id.to_string(),
        "secret": secret.expose_secret(),
        "config": rotated.public,
    });
    Ok(([(CACHE_CONTROL, "no-store")], Json(with(body, activation))).into_response())
}

/// `/unavailable`, saying why.
fn unavailable(detail: &str) -> ApiError {
    Problem::Unavailable { retry_after: None }
        .response(Some(detail))
        .into()
}

/// A refused rotation: one still in progress, a stored config the kind cannot open now, or a bug.
fn prepare_error(error: PrepareError) -> ApiError {
    match error {
        PrepareError::Unavailable(detail) => {
            unavailable(&format!("The rotation failed: {detail}."))
        }
        PrepareError::Store(error) => store_error(error),
        PrepareError::Invalid(problems) => {
            let rotation = format!("/{ROTATE_SECRET}");
            // The kind refuses a rotation while the last one's replaced secret still signs, and
            // says until when: a conflict with the stored config, not a malformed request.
            match problems.iter().find(|problem| problem.pointer == rotation) {
                Some(in_progress) => conflict(&in_progress.detail),
                None => internal(format!(
                    "the webhook kind refused its own rotation request: {problems:?}"
                )),
            }
        }
    }
}

/// This process's destination locks by tenant and destination. An entry is live while a request
/// holds or waits for its lock; dead entries are dropped when a lock is released or created.
static LOCKS: LazyLock<Locks> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// What a destination lock is keyed by.
type LockKey = (TenantId, DestinationId);

/// A weak handle to each live destination lock.
type Locks = Mutex<HashMap<LockKey, Weak<AsyncMutex<()>>>>;

/// A destination's config lock, held until dropped.
pub(crate) struct DestinationLock {
    key: LockKey,
    guard: Option<OwnedMutexGuard<()>>,
}

/// Waits for the config lock of `tenant`'s `destination` and holds it until the returned value
/// is dropped. A request that reads a destination's sealed config, has its kind prepare a new one
/// from it and writes that back holds it across all three; requests for other destinations never
/// wait. One registry serves the whole process, so every router that changes destination configs
/// shares it without wiring. The web runs in one process, so in-process locking is enough.
pub(crate) async fn lock_destination(
    tenant: TenantId,
    destination: DestinationId,
) -> DestinationLock {
    let key = (tenant, destination);
    let lock = {
        let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        match locks.get(&key).and_then(Weak::upgrade) {
            Some(lock) => lock,
            None => {
                // Waiters that gave up leave dead entries behind; few locks are ever live.
                locks.retain(|_, lock| lock.strong_count() > 0);
                let lock = Arc::new(AsyncMutex::new(()));
                locks.insert(key, Arc::downgrade(&lock));
                lock
            }
        }
    };
    DestinationLock {
        key,
        guard: Some(lock.lock_owned().await),
    }
}

impl Drop for DestinationLock {
    fn drop(&mut self) {
        // Released first: the entry is then unused unless another request holds or waits for it.
        drop(self.guard.take());
        let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        if locks
            .get(&self.key)
            .is_some_and(|lock| lock.strong_count() == 0)
        {
            locks.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use polyzing_core::clock::UtcMillis;

    use super::*;

    fn tracked(key: LockKey) -> bool {
        LOCKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&key)
    }

    #[tokio::test]
    async fn released_and_abandoned_locks_leave_no_entry_behind() {
        let key = (
            TenantId::new(UtcMillis::UNIX_EPOCH),
            DestinationId::new(UtcMillis::UNIX_EPOCH),
        );
        let held = lock_destination(key.0, key.1).await;
        assert!(tracked(key));
        // A waiter that gives up leaves nothing for the holder to keep alive.
        let waiter =
            tokio::time::timeout(Duration::from_millis(50), lock_destination(key.0, key.1));
        assert!(waiter.await.is_err(), "the lock was taken twice");
        assert!(tracked(key));
        drop(held);
        assert!(!tracked(key));
        drop(lock_destination(key.0, key.1).await);
        assert!(!tracked(key), "taken and released again");
    }
}
