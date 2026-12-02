//! Standard Webhooks destinations: the webhook `Sender` on the egress client, signing with dual
//! secrets after rotation, and the webhook `DestinationKindOps` (A §7.5, §13).
//!
//! [`WebhookSender`] is both the `webhook` sender and its kind operations. Every request goes
//! through the egress [`HttpClient`], which applies the egress policy again at send (names are
//! resolved again and every address checked, literal addresses are checked before connecting),
//! never follows a redirect, reads at most 64 KiB of an answer and gives up after 15 s.
//!
//! **Config.** A webhook takes a `url` and an optional `body` preset; unknown members are refused.
//! A change keeps omitted values. `"rotate_secret": true` makes a new signing secret while the
//! prior one keeps signing for [`ROTATION_OVERLAP`]; another rotation is refused during overlap.
//! The signing secret is never supplied by the user. The sealed config holds the URL, preset,
//! signing secret, and any unexpired prior secret.
//!
//! A URL can hold the receiver's own credential in its path or query, so the URL appears only in
//! the sealed config. Targets depend on the URL and class, not on the body preset or secret.
//! A class change skips queued rows whose routing policy no longer applies. The public config
//! shows only the URL's origin,
//! marking where a path or query was, the preset if noncanonical, a masked secret, and when
//! the replaced secret stops signing.
//!
//! **Sealing.** A sealed config is bound to its tenant and destination (`SealContext`), so a blob
//! copied to another row does not open: `prepare` seals for the destination id its caller minted
//! (or the stored destination's own, for a change), and `public_config` opens with the tenant it
//! is given.
//!
//! **Send.** The canonical body is `polyzing.alert/v1`, with the committed event when requested.
//! The `text`, `slack` and `ntfy` presets render notifications and can send digests.
//! `webhook-id` is the delivery id, so every retry of a row carries the id of its first try, and
//! `webhook-timestamp` is the attempt's time. A 2xx is accepted; any other answer (a redirect
//! included), a timeout, a network error or an egress refusal is a retry, and the actor's
//! schedule, expiry and disable rule decide what follows (A §7.3). Only a 429's `Retry-After` is
//! passed on, as a 429 uses none of a row's tries; any other failure keeps to the schedule. A
//! `Retry-After` dates count from when the answer came. Failed rule-version lookups retry without
//! spending a receiver attempt or affecting its failure streak.
//! A missing version, render error, or unreadable config fails as `failed(render)`.
//!
//! **Verify.** `verify` sends a signed ping in the destination's format with a fresh `webhook-id`.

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
use polyzing_core::rules::policy::Notify;
use polyzing_core::severity::Severity;
use polyzing_core::time::format_rfc3339;
use polyzing_net::egress::{EgressError, EgressPolicy, masked_url};
use polyzing_net::http::{ClientKind, HttpClient, HttpError, Request, Response, TransportError};
use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent, DeliveryError};
use polyzing_store::rules::{RuleStore, StoredDestination};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, InvalidHeaderValue, RETRY_AFTER};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::kinds::{
    ConfigProblem, ConfigTarget, ConfigUnreadable, DestinationKindOps, PrepareError,
    PreparedConfig, VerifyOutcome,
};
use crate::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use crate::webhook_bodies::{Body, BodyError, HumanRenderer, WebhookBody};

/// How long the replaced secret keeps signing after a rotation (A §7.5).
pub const ROTATION_OVERLAP: Duration = Duration::from_secs(24 * 3_600);

/// The body of the verify `ping`, equal byte for byte to `docs/openapi/examples/ping.json`.
pub const PING_BODY: &[u8] = br#"{"type":"ping"}"#;

/// The longest webhook URL, in bytes, after normalisation.
pub const MAX_URL_LEN: usize = 2_048;

/// The config member that asks for a new signing secret.
pub const ROTATE_SECRET: &str = "rotate_secret";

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

/// Webhook destinations: their `Sender` and their `DestinationKindOps`, over the egress client
/// and the instance's `SecretCipher`. `Debug` shows no secret.
#[derive(Debug)]
pub struct WebhookSender {
    cipher: SecretCipher,
    client: HttpClient,
    policy: EgressPolicy,
    clock: Arc<dyn Clock>,
    human: Option<HumanRenderer>,
}

impl WebhookSender {
    /// Webhooks sealed with `cipher`, sent through an egress client of `policy`, timed by
    /// `clock`. For human presets, also supply [`Self::with_render_context`].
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
            human: None,
        })
    }

    /// Enable human presets using the rule version each alert was made with.
    #[must_use]
    pub fn with_render_context(
        mut self,
        rules: impl RuleStore + 'static,
        public_url: Option<Url>,
    ) -> Self {
        self.human = Some(HumanRenderer::new(rules, public_url));
        self
    }

    /// `DestinationKindOps::prepare`: parses, checks and seals `config` for `tenant`'s
    /// destination `id`.
    ///
    /// Without `current` it is a new destination, with a new signing secret to reveal. With
    /// `current`, the stored destination, a member `config` leaves out keeps its value, and the
    /// secret stays unless `rotate_secret` asks for a new one. A URL the request names is checked
    /// by the egress policy, its host resolved.
    ///
    /// [`PrepareError::Invalid`] for a `current` that is not `id`, or a config or URL the policy
    /// refuses; [`PrepareError::Unavailable`] when the host cannot be resolved now or `current`'s
    /// config cannot be opened.
    async fn prepare_for(
        &self,
        tenant: TenantId,
        id: DestinationId,
        config: &Value,
        current: Option<&StoredDestination>,
    ) -> Result<PreparedConfig, PrepareError> {
        if current.is_some_and(|current| current.id != id) {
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
        let preset = request
            .body
            .or_else(|| stored.as_ref().map(|old| old.body))
            .unwrap_or_default();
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
            body: preset,
            secret,
            previous,
        };
        let context = SealContext {
            tenant,
            destination: id,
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
        body: Body,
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
            let rendered = match config.body {
                WebhookBody::Canonical => body(request.delivery).map(Body::json),
                WebhookBody::Human(preset) => match &self.human {
                    Some(renderer) => renderer.render(preset, request).await,
                    None => Err(BodyError::NotConfigured),
                },
            };
            let body = match rendered {
                Ok(body) => body,
                Err(BodyError::Store(error)) => {
                    tracing::warn!(%error, %destination, %delivery, "a webhook delivery's rule version cannot be read now");
                    return SendOutcome::Retry {
                        after: None,
                        error: DeliveryError::Lookup,
                    };
                }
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
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        id: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        Box::pin(self.prepare_for(tenant, id, config, current))
    }

    /// The URL's origin only, the secret masked, and when the replaced secret stops signing
    /// (`null` outside a rotation).
    fn public_config(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        self.open(tenant, destination)?
            .public(self.clock.now())
            .map_err(|_| ConfigUnreadable)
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
            let body = match config.body {
                WebhookBody::Canonical => Body::json(PING_BODY.to_vec()),
                WebhookBody::Human(preset) => {
                    let text = "PolyZing webhook test";
                    let Ok(body) =
                        preset.message(text.to_owned(), text, Severity::Info, Notify::Push)
                    else {
                        return failed("The ping could not be rendered.");
                    };
                    body
                }
            };
            match self.post(&config, &id, now, body).await {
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

/// The frozen `polyzing.alert/v1` body of `delivery`, with the committed event when requested.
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
    body: Option<WebhookBody>,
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
            body: None,
            rotate_secret: false,
        };
        let mut problems = Vec::new();
        for (name, value) in members {
            match (name.as_str(), value) {
                ("url", Value::String(url)) => request.url = Some(url),
                ("url", _) => problems.push(problem("/url", "must be a string")),
                ("body", value) => match WebhookBody::parse(value) {
                    Some(body) => request.body = Some(body),
                    None => problems.push(problem("/body", WebhookBody::EXPECTED)),
                },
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

/// Keep the legacy Machine target. Human work is fenced separately because it can be digested.
fn target(url: &Url) -> ConfigTarget {
    let url = url.as_str();
    ConfigTarget::ByClass {
        machine: ContentHash::of_json(&Value::from(url)).to_string(),
        human: ContentHash::of_json(&serde_json::json!([url, "human"])).to_string(),
    }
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
    body: WebhookBody,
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
    #[serde(default, skip_serializing_if = "is_canonical")]
    body: WebhookBody,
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

fn is_canonical(body: &WebhookBody) -> bool {
    *body == WebhookBody::Canonical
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
            body: sealed.body,
            secret: WebhookSecret::parse(sealed.secret).map_err(|_| ConfigUnreadable)?,
            previous,
        })
    }

    /// The sealed form's JSON, in a buffer wiped on drop and sized up front so no reallocation
    /// leaves a copy behind.
    fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
        let sealed = Sealed {
            url: Cow::Borrowed(self.url.as_str()),
            body: self.body,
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
        public.insert("url".to_owned(), masked_url(&self.url).into());
        public.insert("secret".to_owned(), MASKED_SECRET.into());
        public.insert(PREVIOUS_EXPIRES.to_owned(), previous);
        if !is_canonical(&self.body) {
            public.insert("body".to_owned(), serde_json::json!(self.body));
        }
        Ok(Value::Object(public))
    }

    /// A POST of `body` with the Standard Webhooks headers for `id` at `now`, signed by the
    /// secret and, while it signs, the one it replaced.
    fn signed(
        &self,
        id: &WebhookId,
        now: UtcMillis,
        body: Body,
    ) -> Result<Request, InvalidHeaderValue> {
        let timestamp = WebhookTimestamp::at(now);
        let previous = self
            .previous
            .as_ref()
            .filter(|previous| previous.signs_at(now))
            .map(|previous| &previous.secret);
        let signature = standard_webhooks::sign(&self.secret, previous, id, timestamp, &body.bytes);
        let header = |name: &'static str, value: &str| {
            HeaderValue::from_str(value).map(|value| (HeaderName::from_static(name), value))
        };
        let (id_name, id_value) = header(WEBHOOK_ID, id.as_str())?;
        let (at_name, at_value) = header(WEBHOOK_TIMESTAMP, &timestamp.to_string())?;
        let (signature_name, signature_value) = header(WEBHOOK_SIGNATURE, &signature)?;
        let mut request = Request::post(
            self.url.clone(),
            HeaderValue::from_static(body.content_type),
            body.bytes,
        )
        .header(id_name, id_value)
        .header(at_name, at_value)
        .header(signature_name, signature_value);
        for (name, value) in &body.headers {
            request = request.header(name.clone(), value.clone());
        }
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use polyzing_core::crypto::standard_webhooks::SignedHeaders;
    use polyzing_testkit::clock::ManualClock;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;
    use crate::webhook_bodies::HumanBody;

    #[tokio::test]
    async fn signed_ntfy_request_carries_notification_headers_and_verifies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ntfy", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let now = UtcMillis::from_millis(2_000);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(now));
        let policy = EgressPolicy::new(vec!["127.0.0.1/32".parse().unwrap()], Arc::clone(&clock));
        let client = HttpClient::new(ClientKind::Egress(policy), clock).unwrap();
        let config = WebhookConfig {
            url,
            body: WebhookBody::Human(HumanBody::Ntfy),
            secret: WebhookSecret::generate().unwrap(),
            previous: None,
        };
        let id = WebhookId::parse("ntfy-test").unwrap();
        let notify = HumanBody::Ntfy
            .message(
                "Build failed".to_owned(),
                "Build status",
                Severity::Error,
                Notify::Silent,
            )
            .unwrap();
        let request = config.signed(&id, now, notify).unwrap();
        let receive = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            let mut headers = HashMap::new();
            while socket.read_line(&mut line).await.unwrap() != 0 && line != "\r\n" {
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                }
                line.clear();
            }
            let mut bytes = [0; b"Build failed".len()];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"Build failed");
            assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
            assert_eq!(headers["title"], "Build status");
            assert_eq!(headers["priority"], "1");
            assert_eq!(headers["tags"], "x");
            assert_eq!(headers[WEBHOOK_ID], "ntfy-test");
            assert_eq!(headers[WEBHOOK_TIMESTAMP], "2");
            let signed = SignedHeaders {
                id: &headers[WEBHOOK_ID],
                timestamp: &headers[WEBHOOK_TIMESTAMP],
                signature: &headers[WEBHOOK_SIGNATURE],
            };
            standard_webhooks::verify(&config.secret, &signed, &bytes, now).unwrap();
            socket
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        };
        let (sent, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(client.send(request), receive)
        })
        .await
        .unwrap();
        assert_eq!(sent.unwrap().status, StatusCode::NO_CONTENT);
    }
}
