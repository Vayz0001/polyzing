//! Standard Webhooks destinations: the webhook `Sender` on the egress client, signing with dual
//! secrets after rotation, and the webhook `DestinationKindOps` (A §7.5, §13).
//!
//! [`WebhookSender`] is both the `webhook` sender and its kind operations. Every request goes
//! through the egress [`HttpClient`], which applies the egress policy again at send (names are
//! resolved again and every address checked, literal addresses are checked before connecting),
//! never follows a redirect, reads at most 64 KiB of an answer and gives up after 15 s.
//!
//! **Config.** The API gives a webhook's config as `{"url": <URL>}`, unknown members refused. A
//! change may leave `url` out to keep it, and `"rotate_secret": true` makes a new signing secret
//! while the one it replaces keeps signing for [`ROTATION_OVERLAP`]; while it does, another
//! rotation is refused, so no receiver loses the overlap it was promised. The signing secret is
//! always made here, never supplied. The sealed config holds the URL, the `whsec_` secret and,
//! during a rotation, the replaced secret and when it stops signing.
//!
//! A URL can hold the receiver's own credential in its path or query, so the URL appears only in
//! the sealed config. The `target` is its SHA-256: a rotation keeps it, so queued rows stay
//! sendable, and a new URL changes it, so they are skipped (A §7.1). The public config shows the
//! URL with its query and every long path segment masked, a masked secret, and when the replaced
//! secret stops signing.
//!
//! **Sealing.** A sealed config is bound to its tenant and destination (`SealContext`), so a blob
//! copied to another row does not open. [`WebhookSender::prepare_for`] and
//! [`WebhookSender::public_config_for`] take both ids. The trait's `prepare` has no id for a new
//! destination and its `public_config` has no tenant, so through the trait a webhook can be
//! changed, rotated, sent to and verified, but not created or shown.
//!
//! **Send.** The body is the canonical `polyzing.alert/v1` of the row's transition, with the
//! event as committed when the row's format includes it: the same bytes on every retry (A §7.2).
//! `webhook-id` is the delivery id, so every retry of a row carries the id of its first try, and
//! `webhook-timestamp` is the attempt's time. A 2xx is accepted; any other answer (a redirect
//! included), a timeout, a network error or an egress refusal is a retry, and the actor's
//! schedule, expiry and disable rule decide what follows (A §7.3). Only a 429's `Retry-After` is
//! passed on, as a 429 uses none of a row's tries; any other failure keeps to the schedule. A
//! `Retry-After` date counts from when the answer came. A row that cannot be rendered, or a
//! config that cannot be opened, is `failed(render)`.
//!
//! **Verify.** `verify` sends the signed [`PING_BODY`] with a fresh `webhook-id` and reports
//! the answer.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::standard_webhooks::{self, WebhookId, WebhookSecret, WebhookTimestamp};
use polyzing_core::crypto::{SealContext, SealedSecret, SecretCipher};
use polyzing_core::event::fact::ContentHash;
use polyzing_core::event::json::canonical;
use polyzing_core::ids::{DestinationId, EventId, TenantId};
use polyzing_core::render::format::{MachineFormat, RenderError, RenderSpec};
use polyzing_core::render::json::alert_payload;
use polyzing_core::time::format_rfc3339;
use polyzing_net::egress::{EgressError, EgressPolicy};
use polyzing_net::http::{ClientKind, HttpClient, HttpError, Request, Response, TransportError};
use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent, DeliveryError};
use polyzing_store::rules::StoredDestination;
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, InvalidHeaderValue, RETRY_AFTER};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, PrepareError, PreparedConfig,
    VerifyOutcome,
};
use crate::registry::{FailureScope, SendOutcome, SendRequest, Sender};

/// How long the replaced secret keeps signing after a rotation (A §7.5).
pub const ROTATION_OVERLAP: Duration = Duration::from_secs(24 * 3_600);

/// The body of the verify `ping`, equal byte for byte to `docs/openapi/examples/ping.json`.
pub const PING_BODY: &[u8] = br#"{"type":"ping"}"#;

/// The longest webhook URL, in bytes, after normalisation.
pub const MAX_URL_LEN: usize = 2_048;

/// The config member that asks for a new signing secret.
pub const ROTATE_SECRET: &str = "rotate_secret";

/// The public URL masks every path segment at least this many characters long: long enough to
/// be a token.
pub const MASKED_SEGMENT_LEN: usize = 16;

/// What the public URL shows in place of a masked part.
const MASK: &str = "\u{2026}";

/// The shortest wait a receiver's `Retry-After` can ask for: a 429 uses none of a row's tries,
/// so `Retry-After: 0` would otherwise have the actor resend in a tight loop.
pub const MIN_RETRY_AFTER: Duration = Duration::from_secs(1);

/// What the public config shows in place of the signing secret.
const MASKED_SECRET: &str = "whsec_********";

/// The public config member saying when the replaced secret stops signing.
const PREVIOUS_EXPIRES: &str = "previous_secret_expires_at";

const WEBHOOK_ID: &str = "webhook-id";
const WEBHOOK_TIMESTAMP: &str = "webhook-timestamp";
const WEBHOOK_SIGNATURE: &str = "webhook-signature";
const APPLICATION_JSON: &str = "application/json";

/// Why `DestinationKindOps::prepare` refuses a new destination.
const NO_ID_YET: &str = "a new webhook destination cannot be sealed before it has an id";

/// Webhook destinations: their `Sender` and their `DestinationKindOps`, over the egress client
/// and the instance's `SecretCipher`. `Debug` shows no secret.
#[derive(Debug)]
pub struct WebhookSender {
    cipher: SecretCipher,
    client: HttpClient,
    policy: EgressPolicy,
    clock: Arc<dyn Clock>,
}

impl WebhookSender {
    /// Webhooks sealed with `cipher`, sent through an egress client of `policy`, timed by
    /// `clock`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] when the egress client cannot be built.
    pub fn new(
        cipher: SecretCipher,
        policy: EgressPolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, HttpError> {
        let client = HttpClient::new(ClientKind::Egress(policy.clone()), Arc::clone(&clock))?;
        Ok(Self {
            cipher,
            client,
            policy,
            clock,
        })
    }

    /// Parses, checks and seals `config` for the destination `destination` of `tenant`.
    ///
    /// Without `current` it is a new destination, with a new signing secret to reveal. With
    /// `current`, the stored destination, a member `config` leaves out keeps its value, and the
    /// secret stays unless `rotate_secret` asks for a new one. A URL the request names is checked
    /// by the egress policy, its host resolved.
    ///
    /// # Errors
    ///
    /// [`PrepareError::Invalid`] for a config or URL the policy refuses,
    /// [`PrepareError::Unavailable`] when the host cannot be resolved now or `current`'s config
    /// cannot be opened.
    pub async fn prepare_for(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        config: &Value,
        current: Option<&StoredDestination>,
    ) -> Result<PreparedConfig, PrepareError> {
        if current.is_some_and(|current| current.id != destination) {
            return Err(invalid(
                "",
                "the stored destination is not the destination being prepared",
            ));
        }
        let request = ConfigRequest::parse(config)?;
        let stored = match current {
            Some(current) => Some(self.open(tenant, current).map_err(|ConfigUnreadable| {
                PrepareError::Unavailable("the stored webhook config cannot be opened".to_owned())
            })?),
            None => None,
        };
        let url = match (request.url, &stored) {
            (Some(text), _) => self.admit(text).await?,
            (None, Some(stored)) => stored.url.clone(),
            (None, None) => return Err(invalid("/url", "required")),
        };
        let now = self.clock.now();
        let (secret, previous, reveal) = match stored {
            Some(stored) if !request.rotate_secret => {
                let previous = stored.previous.filter(|previous| previous.signs_at(now));
                (stored.secret, previous, None)
            }
            Some(stored) => {
                if let Some(previous) = stored.previous.filter(|previous| previous.signs_at(now)) {
                    return Err(rotation_in_progress(previous.until));
                }
                let (secret, reveal) = new_secret()?;
                let previous = Previous {
                    secret: stored.secret,
                    until: now.saturating_add(ROTATION_OVERLAP),
                };
                (secret, Some(previous), Some(reveal))
            }
            None => {
                let (secret, reveal) = new_secret()?;
                (secret, None, Some(reveal))
            }
        };
        let config = WebhookConfig {
            url,
            secret,
            previous,
        };
        let context = SealContext {
            tenant,
            destination,
        };
        let plaintext = config.plaintext().map_err(|_| {
            PrepareError::Unavailable("the webhook config could not be written".to_owned())
        })?;
        let sealed = self.cipher.seal(context, &plaintext).map_err(|error| {
            PrepareError::Unavailable(format!("the webhook config could not be sealed: {error}"))
        })?;
        let public = config.public(now).map_err(|error| {
            PrepareError::Unavailable(format!("the webhook config cannot be shown: {error}"))
        })?;
        Ok(PreparedConfig {
            sealed: sealed.as_bytes().to_vec(),
            target: target(&config.url),
            public,
            reveal,
        })
    }

    /// The config of `tenant`'s `destination` as the API and pages show it: the URL, the secret
    /// masked, and when the replaced secret stops signing (`null` outside a rotation).
    ///
    /// # Errors
    ///
    /// [`ConfigUnreadable`] when the config does not open for this tenant and destination.
    pub fn public_config_for(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        self.open(tenant, destination)?
            .public(self.clock.now())
            .map_err(|_| ConfigUnreadable)
    }

    /// Checks `text` as a webhook URL: its form, then the egress policy.
    async fn admit(&self, text: &str) -> Result<Url, PrepareError> {
        let url = Url::parse(text).map_err(|_| invalid("/url", "is not a URL"))?;
        if url.as_str().len() > MAX_URL_LEN {
            return Err(invalid(
                "/url",
                format!("is longer than {MAX_URL_LEN} bytes"),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("/url", "must not hold a user name or password"));
        }
        match self.policy.admit(&url).await {
            Ok(admitted) => Ok(admitted.into_url()),
            Err(error @ (EgressError::Resolve(_) | EgressError::ResolveTimeout)) => {
                Err(PrepareError::Unavailable(error.to_string()))
            }
            Err(error) => Err(invalid("/url", error.to_string())),
        }
    }

    /// The config of `tenant`'s `destination`, opened.
    fn open(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<WebhookConfig, ConfigUnreadable> {
        let context = SealContext {
            tenant,
            destination: destination.id,
        };
        let sealed = SealedSecret::from_bytes(destination.config_enc.clone());
        let plaintext = self
            .cipher
            .open(context, &sealed)
            .map_err(|_| ConfigUnreadable)?;
        WebhookConfig::read(plaintext.expose_secret())
    }

    /// Sends `body` to `config`'s URL, signed for `id` at `now`.
    async fn post(
        &self,
        config: &WebhookConfig,
        id: &WebhookId,
        now: UtcMillis,
        body: Vec<u8>,
    ) -> Result<Result<Response, HttpError>, InvalidHeaderValue> {
        let request = config.signed(id, now, body)?;
        Ok(self.client.send(request).await)
    }
}

impl Sender for WebhookSender {
    fn send<'a>(&'a self, request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            let destination = request.destination.id;
            let delivery = request.delivery.id;
            let Ok(config) = self.open(request.tenant, request.destination) else {
                tracing::error!(
                    %destination,
                    %delivery,
                    "a webhook destination's config cannot be opened: the delivery fails as failed(render)"
                );
                return RENDER_FAILURE;
            };
            let body = match body(request.delivery) {
                Ok(body) => body,
                Err(error) => {
                    tracing::error!(
                        %error,
                        %destination,
                        %delivery,
                        "a webhook delivery cannot be rendered: it fails as failed(render)"
                    );
                    return RENDER_FAILURE;
                }
            };
            let id = WebhookId::from(delivery);
            match self.post(&config, &id, request.now, body).await {
                Ok(sent) => outcome(sent, self.clock.now(), destination),
                Err(error) => {
                    tracing::error!(%error, %destination, %delivery, "a webhook header is invalid");
                    RENDER_FAILURE
                }
            }
        })
    }
}

impl DestinationKindOps for WebhookSender {
    /// Changes an existing webhook through [`WebhookSender::prepare_for`]. Without `current`
    /// there is no destination id to seal for: [`PrepareError::Unavailable`].
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        Box::pin(async move {
            match current {
                Some(current) => {
                    self.prepare_for(tenant, current.id, config, Some(current))
                        .await
                }
                None => Err(PrepareError::Unavailable(NO_ID_YET.to_owned())),
            }
        })
    }

    /// The config is sealed for its tenant, which this call does not name: always
    /// [`ConfigUnreadable`]. [`WebhookSender::public_config_for`] takes the tenant.
    fn public_config(&self, _destination: &StoredDestination) -> Result<Value, ConfigUnreadable> {
        Err(ConfigUnreadable)
    }

    fn verify<'a>(
        &'a self,
        tenant: TenantId,
        destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(async move {
            let Ok(config) = self.open(tenant, destination) else {
                return failed("The destination's config cannot be opened.");
            };
            let now = self.clock.now();
            let Ok(id) = ping_id(now) else {
                return failed("No ping id could be made.");
            };
            match self.post(&config, &id, now, PING_BODY.to_vec()).await {
                Ok(Ok(response)) if response.status.is_success() => VerifyOutcome::Verified,
                Ok(Ok(response)) if response.status.is_redirection() => failed(&format!(
                    "The endpoint answered with a redirect (HTTP {}); redirects are not followed.",
                    response.status.as_u16()
                )),
                Ok(Ok(response)) => failed(&format!(
                    "The endpoint answered HTTP {}.",
                    response.status.as_u16()
                )),
                Ok(Err(error)) => failed(&format!("The ping was not delivered: {error}.")),
                Err(_) => failed("The ping could not be signed."),
            }
        })
    }
}

const RENDER_FAILURE: SendOutcome = SendOutcome::Permanent {
    error: DeliveryError::Render,
    scope: FailureScope::Delivery,
};

fn failed(detail: &str) -> VerifyOutcome {
    VerifyOutcome::Failed {
        detail: detail.to_owned(),
    }
}

/// A fresh `webhook-id` for a ping: `ping_` and the 32 hex digits of a new UUIDv7.
fn ping_id(now: UtcMillis) -> Result<WebhookId, standard_webhooks::InvalidWebhookId> {
    WebhookId::parse(&format!("ping_{}", EventId::new(now).as_uuid().simple()))
}

/// What one attempt came to; `answered` is when the answer came.
fn outcome(
    sent: Result<Response, HttpError>,
    answered: UtcMillis,
    destination: DestinationId,
) -> SendOutcome {
    let response = match sent {
        Ok(response) => response,
        Err(error) => {
            let error = match error {
                HttpError::Egress(_) => {
                    // The refusal itself is left out: it can name an address from the URL.
                    tracing::warn!(%destination, "the egress policy refused a webhook at send");
                    DeliveryError::Egress
                }
                HttpError::Timeout(_) | HttpError::Transport(TransportError::Timeout) => {
                    DeliveryError::Timeout
                }
                HttpError::Transport(_)
                | HttpError::BackingOff { .. }
                | HttpError::Tls(_)
                | HttpError::Build(_)
                | HttpError::BodyTooLarge { .. } => DeliveryError::Network,
            };
            return SendOutcome::Retry { after: None, error };
        }
    };
    if response.status.is_success() {
        return SendOutcome::Sent(None);
    }
    let after = if response.status == StatusCode::TOO_MANY_REQUESTS {
        retry_after(&response.headers, answered)
    } else {
        None
    };
    SendOutcome::Retry {
        after,
        error: DeliveryError::Http(response.status.as_u16()),
    }
}

/// A `Retry-After` of delta-seconds or an HTTP date, at least [`MIN_RETRY_AFTER`]; `None`
/// when absent or unreadable.
fn retry_after(headers: &HeaderMap, now: UtcMillis) -> Option<Duration> {
    let text = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let wait = if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        // Digits past u64 are only a longer wait; the actor never waits past a row's expiry.
        text.parse().map_or(Duration::MAX, Duration::from_secs)
    } else {
        let at = jiff::fmt::rfc2822::DateTimeParser::new()
            .parse_timestamp(text)
            .ok()?;
        UtcMillis::from_millis(at.as_millisecond()).saturating_duration_since(now)
    };
    Some(wait.max(MIN_RETRY_AFTER))
}

/// Why a row has no webhook body.
#[derive(Debug, thiserror::Error)]
enum BodyError {
    /// The stored format is not a `RenderSpec`.
    #[error("the stored format is not a render spec")]
    Spec,
    /// v1 has no webhook payload for a digest; Machine routes never digest (A §7.7).
    #[error("a webhook has no digest payload")]
    Digest,
    /// The renderer refused the transition.
    #[error(transparent)]
    Render(#[from] RenderError),
}

/// The canonical `polyzing.alert/v1` body of `delivery`, with the event as committed when its
/// format includes it. A Human format, which needs the body presets of milestone 3, gets the
/// same canonical body.
fn body(delivery: &ClaimedDelivery) -> Result<Vec<u8>, BodyError> {
    let DeliveryContent::Transition(transition) = &delivery.content else {
        return Err(BodyError::Digest);
    };
    let include_event = match RenderSpec::deserialize(&delivery.render_spec) {
        Ok(RenderSpec::Machine(format)) => format.include_event,
        Ok(RenderSpec::Human(_)) => false,
        Err(_) => return Err(BodyError::Spec),
    };
    let without_event = MachineFormat {
        include_event: false,
    };
    let mut payload = alert_payload(transition, without_event, None)?;
    if include_event {
        let event = delivery.event.clone().ok_or(RenderError::MissingEvent)?;
        if let Value::Object(members) = &mut payload {
            members.insert("event".to_owned(), event);
        }
    }
    Ok(canonical(&payload))
}

/// A config change as the API gives it.
struct ConfigRequest<'a> {
    url: Option<&'a str>,
    rotate_secret: bool,
}

impl<'a> ConfigRequest<'a> {
    /// Reads `config`, naming every member at fault.
    fn parse(config: &'a Value) -> Result<Self, PrepareError> {
        let Value::Object(members) = config else {
            return Err(invalid("", "must be a JSON object"));
        };
        let mut request = Self {
            url: None,
            rotate_secret: false,
        };
        let mut problems = Vec::new();
        for (name, value) in members {
            match (name.as_str(), value) {
                ("url", Value::String(url)) => request.url = Some(url),
                ("url", _) => problems.push(problem("/url", "must be a string")),
                (ROTATE_SECRET, Value::Bool(rotate)) => request.rotate_secret = *rotate,
                (ROTATE_SECRET, _) => {
                    problems.push(problem(&pointer(ROTATE_SECRET), "must be true or false"));
                }
                (other, _) => problems.push(problem(&pointer(other), "unknown field")),
            }
        }
        if problems.is_empty() {
            Ok(request)
        } else {
            Err(PrepareError::Invalid(problems))
        }
    }
}

/// A new signing secret and its text, to reveal once.
fn new_secret() -> Result<(WebhookSecret, SecretString), PrepareError> {
    let secret = WebhookSecret::generate()
        .map_err(|error| PrepareError::Unavailable(format!("no new secret: {error}")))?;
    let reveal = SecretString::from(secret.expose_secret());
    Ok((secret, reveal))
}

/// The refusal of a rotation while the secret the last one replaced signs until `until`.
fn rotation_in_progress(until: UtcMillis) -> PrepareError {
    match format_rfc3339(until) {
        Ok(until) => invalid(
            &pointer(ROTATE_SECRET),
            format!(
                "A rotation is in progress: the replaced secret signs until {until}; rotate again \
                 after that."
            ),
        ),
        Err(error) => {
            PrepareError::Unavailable(format!("the rotation in progress cannot be shown: {error}"))
        }
    }
}

/// A destination's target: the SHA-256 of its URL as a canonical JSON string. The store compares
/// targets only by digest, so a new URL still makes a new generation, and a credential in the URL
/// stays out of `PreparedConfig` and `SealedConfig`, whose `Debug` prints the target.
fn target(url: &Url) -> String {
    ContentHash::of_json(&Value::from(url.as_str())).to_string()
}

/// `url` as the public config shows it: scheme, host, port and path, with every path segment of
/// [`MASKED_SEGMENT_LEN`] or more characters and the whole query masked, since either can hold
/// the receiver's credential. The fragment, which is never sent, is left out.
fn shown_url(url: &Url) -> String {
    let mut shown = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
    if let Some(port) = url.port() {
        shown.push(':');
        shown.push_str(&port.to_string());
    }
    for segment in url.path_segments().into_iter().flatten() {
        shown.push('/');
        if segment.chars().count() >= MASKED_SEGMENT_LEN {
            shown.push_str(MASK);
        } else {
            shown.push_str(segment);
        }
    }
    if url.query().is_some() {
        shown.push('?');
        shown.push_str(MASK);
    }
    shown
}

fn problem(pointer: &str, detail: impl Into<String>) -> ConfigProblem {
    ConfigProblem {
        pointer: pointer.to_owned(),
        detail: detail.into(),
    }
}

fn invalid(pointer: &str, detail: impl Into<String>) -> PrepareError {
    PrepareError::Invalid(vec![problem(pointer, detail)])
}

/// The JSON pointer of the member `name` (RFC 6901).
fn pointer(name: &str) -> String {
    format!("/{}", name.replace('~', "~0").replace('/', "~1"))
}

/// A webhook's config, opened.
struct WebhookConfig {
    url: Url,
    secret: WebhookSecret,
    /// The secret a rotation replaced, while it still signs.
    previous: Option<Previous>,
}

/// A replaced secret and when it stops signing.
struct Previous {
    secret: WebhookSecret,
    until: UtcMillis,
}

impl Previous {
    fn signs_at(&self, now: UtcMillis) -> bool {
        now < self.until
    }
}

/// The sealed form. Secrets are borrowed from the opened plaintext, which is wiped on drop, so
/// reading copies them only into `WebhookSecret`s; base64 never needs a JSON escape.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed<'a> {
    #[serde(borrow)]
    url: Cow<'a, str>,
    secret: &'a str,
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    previous: Option<SealedPrevious<'a>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedPrevious<'a> {
    secret: &'a str,
    /// Unix milliseconds.
    until: i64,
}

impl WebhookConfig {
    /// Reads an opened config.
    fn read(plaintext: &[u8]) -> Result<Self, ConfigUnreadable> {
        let sealed: Sealed<'_> = serde_json::from_slice(plaintext).map_err(|_| ConfigUnreadable)?;
        let previous = match sealed.previous {
            Some(previous) => Some(Previous {
                secret: WebhookSecret::parse(previous.secret).map_err(|_| ConfigUnreadable)?,
                until: UtcMillis::from_millis(previous.until),
            }),
            None => None,
        };
        Ok(Self {
            url: Url::parse(&sealed.url).map_err(|_| ConfigUnreadable)?,
            secret: WebhookSecret::parse(sealed.secret).map_err(|_| ConfigUnreadable)?,
            previous,
        })
    }

    /// The sealed form's JSON, in a buffer wiped on drop and sized up front so no reallocation
    /// leaves a copy behind.
    fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
        let sealed = Sealed {
            url: Cow::Borrowed(self.url.as_str()),
            secret: self.secret.expose_secret(),
            previous: self.previous.as_ref().map(|previous| SealedPrevious {
                secret: previous.secret.expose_secret(),
                until: previous.until.as_millis(),
            }),
        };
        let room = 128 + 2 * self.url.as_str().len() + 2 * sealed.secret.len();
        let mut plaintext = Zeroizing::new(Vec::with_capacity(room));
        serde_json::to_writer(&mut *plaintext, &sealed)?;
        Ok(plaintext)
    }

    /// The public form at `now`.
    fn public(&self, now: UtcMillis) -> Result<Value, polyzing_core::time::TimeError> {
        let previous = match &self.previous {
            Some(previous) if previous.signs_at(now) => {
                Value::from(format_rfc3339(previous.until)?)
            }
            _ => Value::Null,
        };
        let mut public = Map::new();
        public.insert("url".to_owned(), shown_url(&self.url).into());
        public.insert("secret".to_owned(), MASKED_SECRET.into());
        public.insert(PREVIOUS_EXPIRES.to_owned(), previous);
        Ok(Value::Object(public))
    }

    /// A POST of `body` with the Standard Webhooks headers for `id` at `now`, signed by the
    /// secret and, while it signs, the one it replaced.
    fn signed(
        &self,
        id: &WebhookId,
        now: UtcMillis,
        body: Vec<u8>,
    ) -> Result<Request, InvalidHeaderValue> {
        let timestamp = WebhookTimestamp::at(now);
        let previous = self
            .previous
            .as_ref()
            .filter(|previous| previous.signs_at(now))
            .map(|previous| &previous.secret);
        let signature = standard_webhooks::sign(&self.secret, previous, id, timestamp, &body);
        let header = |name: &'static str, value: &str| {
            HeaderValue::from_str(value).map(|value| (HeaderName::from_static(name), value))
        };
        let (id_name, id_value) = header(WEBHOOK_ID, id.as_str())?;
        let (at_name, at_value) = header(WEBHOOK_TIMESTAMP, &timestamp.to_string())?;
        let (signature_name, signature_value) = header(WEBHOOK_SIGNATURE, &signature)?;
        Ok(Request::post(
            self.url.clone(),
            HeaderValue::from_static(APPLICATION_JSON),
            body,
        )
        .header(id_name, id_value)
        .header(at_name, at_value)
        .header(signature_name, signature_value))
    }
}
