//! Discord webhook destinations: a pasted URL parsed into id and token for the fixed origin, and
//! the `discord_webhook` `DestinationKindOps` (A §7.4).
//!
//! **Config.** The API gives a Discord webhook's config as `{"url": <webhook URL>}`, unknown
//! members refused; a change may leave `url` out to keep the webhook. The URL is only read for
//! its id and token, which are always sent to the fixed origin (`polyzing_net::http::DiscordOrigin`):
//! `https://` and one of Discord's hosts, `/api/webhooks/{id}/{token}` (or `/api/v{n}/...`),
//! nothing more, a numeric id and a token of Discord's alphabet.
//!
//! **Secrets.** The token is a secret: it is only in the sealed config, bound to its tenant and
//! destination (`SealContext`), and never in a log, a `Debug`, an error or a response. The
//! `target` is the webhook id, so a new token for the same webhook keeps queued rows sendable,
//! and the public config shows the id only.
//!
//! **Verify.** `verify` sends a test message, which pings nobody, and reports Discord's answer.

use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::crypto::{SealContext, SealedSecret, SecretCipher};
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_delivery::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, PrepareError, PreparedConfig,
    VerifyOutcome,
};
use polyzing_store::rules::StoredDestination;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use crate::errors::rate_limit_wait;
use crate::sender::{Attempt, DiscordSender};

/// The hosts a pasted webhook URL may name: Discord's, and its older and test-client domains.
pub const WEBHOOK_HOSTS: [&str; 4] = [
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
];

/// The longest webhook token accepted; Discord's are 68 characters.
pub const MAX_TOKEN_LEN: usize = 128;

/// What the verify test message says.
pub const TEST_MESSAGE: &str =
    "PolyZing test message: alerts routed to this destination will arrive here.";

/// A Discord webhook: its id and token. `Debug` shows the id only.
pub struct DiscordWebhook {
    id: NonZeroU64,
    token: SecretString,
}

/// Why a pasted text is not a Discord webhook URL. Never echoes the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum WebhookUrlError {
    /// Not an absolute URL, or one holding a control character such as a tab or newline.
    #[error("is not a URL")]
    NotAUrl,
    /// Not https.
    #[error("must start with https://")]
    Scheme,
    /// A host that is not Discord's, a port, a user name or a password.
    #[error("must be a Discord webhook URL on discord.com")]
    Host,
    /// A path other than `/api/webhooks/{id}/{token}`, or a query or fragment.
    #[error("must be https://discord.com/api/webhooks/<id>/<token>, nothing more")]
    Path,
    /// The id is not a Discord id.
    #[error("the webhook id must be a number")]
    Id,
    /// The token is empty, too long or holds other characters.
    #[error("the webhook token is not valid")]
    Token,
}

impl DiscordWebhook {
    /// The webhook of a pasted URL such as `https://discord.com/api/webhooks/{id}/{token}`.
    ///
    /// # Errors
    ///
    /// [`WebhookUrlError`] for anything else: another scheme, host or port, credentials, a path
    /// with more or other segments, a query or fragment, a non-numeric id or a malformed token.
    pub fn parse_url(text: &str) -> Result<Self, WebhookUrlError> {
        let text = text.trim();
        // URL parsing drops tabs and newlines before it resolves the path, so `.\t.` would become
        // a `..` segment that the raw-text check below never saw.
        if text.chars().any(|c| c.is_ascii_control()) {
            return Err(WebhookUrlError::NotAUrl);
        }
        let url = Url::parse(text).map_err(|_| WebhookUrlError::NotAUrl)?;
        if url.scheme() != "https" {
            return Err(WebhookUrlError::Scheme);
        }
        let host_ok = url
            .host_str()
            .is_some_and(|host| WEBHOOK_HOSTS.contains(&host));
        if !host_ok
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(WebhookUrlError::Host);
        }
        if url.query().is_some() || url.fragment().is_some() || has_dot_segment(text) {
            return Err(WebhookUrlError::Path);
        }
        let segments: Vec<&str> = url.path().split('/').skip(1).collect();
        let (id, token) = match segments.as_slice() {
            ["api", "webhooks", id, token] => (*id, *token),
            ["api", version, "webhooks", id, token] if is_api_version(version) => (*id, *token),
            _ => return Err(WebhookUrlError::Path),
        };
        Ok(Self {
            id: parse_id(id).ok_or(WebhookUrlError::Id)?,
            token: parse_token(token).ok_or(WebhookUrlError::Token)?,
        })
    }

    /// The webhook's id.
    #[must_use]
    pub const fn id(&self) -> NonZeroU64 {
        self.id
    }

    /// The token, for the request path only.
    pub(crate) fn token(&self) -> &str {
        self.token.expose_secret()
    }

    /// The sealed form's JSON, in a buffer wiped on drop and sized up front so no reallocation
    /// leaves a copy behind.
    fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
        let id = self.id.to_string();
        let sealed = Sealed {
            id: &id,
            token: self.token(),
        };
        let mut plaintext =
            Zeroizing::new(Vec::with_capacity(64 + id.len() + 2 * sealed.token.len()));
        serde_json::to_writer(&mut *plaintext, &sealed)?;
        Ok(plaintext)
    }

    /// Reads an opened config.
    fn read(plaintext: &[u8]) -> Result<Self, ConfigUnreadable> {
        let sealed: Sealed<'_> = serde_json::from_slice(plaintext).map_err(|_| ConfigUnreadable)?;
        Ok(Self {
            id: parse_id(sealed.id).ok_or(ConfigUnreadable)?,
            token: parse_token(sealed.token).ok_or(ConfigUnreadable)?,
        })
    }

    /// The config as the API shows it: the webhook id only.
    fn public(&self) -> Value {
        let mut public = Map::new();
        public.insert("webhook_id".to_owned(), self.id.to_string().into());
        Value::Object(public)
    }
}

impl fmt::Debug for DiscordWebhook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordWebhook")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Whether the path of the raw `text` holds a `.` or `..` segment, plainly or percent-encoded,
/// or a backslash, which URL parsing would resolve away: a URL is checked as it was pasted, not
/// as it normalises.
fn has_dot_segment(text: &str) -> bool {
    if text.contains('\\') {
        return true;
    }
    let after_scheme = text.split_once("://").map_or(text, |(_, rest)| rest);
    let before_query = after_scheme.split(['?', '#']).next().unwrap_or_default();
    before_query.split('/').skip(1).any(|segment| {
        matches!(
            segment.to_ascii_lowercase().as_str(),
            "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
        )
    })
}

/// `v` and a decimal API version, such as `v10`.
fn is_api_version(segment: &str) -> bool {
    segment.strip_prefix('v').is_some_and(|digits| {
        !digits.is_empty() && digits.len() <= 3 && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// A Discord id: decimal digits without a leading zero, not 0, within 64 bits.
fn parse_id(text: &str) -> Option<NonZeroU64> {
    let canonical = !text.is_empty()
        && !text.starts_with('0')
        && text.bytes().all(|byte| byte.is_ascii_digit());
    canonical.then(|| text.parse().ok()).flatten()
}

/// A webhook token: 1 to [`MAX_TOKEN_LEN`] characters of `A-Z a-z 0-9 _ -`, so it never needs
/// escaping in a path.
fn parse_token(text: &str) -> Option<SecretString> {
    let valid = !text.is_empty()
        && text.len() <= MAX_TOKEN_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    valid.then(|| SecretString::from(text))
}

/// The sealed form. The token is borrowed from the opened plaintext, which is wiped on drop.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed<'a> {
    id: &'a str,
    token: &'a str,
}

/// The config of `tenant`'s `destination`, opened with `cipher`.
pub(crate) fn open(
    cipher: &SecretCipher,
    tenant: TenantId,
    destination: &StoredDestination,
) -> Result<DiscordWebhook, ConfigUnreadable> {
    let context = SealContext {
        tenant,
        destination: destination.id,
    };
    let sealed = SealedSecret::from_bytes(destination.config_enc.clone());
    let plaintext = cipher
        .open(context, &sealed)
        .map_err(|_| ConfigUnreadable)?;
    DiscordWebhook::read(plaintext.expose_secret())
}

/// The `discord_webhook` destination kind: validates and seals configs, shows them masked and
/// verifies them with a test message, through the Discord sender's client.
#[derive(Debug)]
pub struct DiscordWebhookKind {
    sender: Arc<DiscordSender>,
}

impl DiscordWebhookKind {
    /// The kind, sending through `sender`.
    #[must_use]
    pub const fn new(sender: Arc<DiscordSender>) -> Self {
        Self { sender }
    }

    /// `DestinationKindOps::prepare`: parses, checks and seals `config` for `tenant`'s
    /// destination `id`. With `current`, a config without `url` keeps its webhook.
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
        let url = requested_url(config)?;
        let webhook = match (url, current) {
            (Some(url), _) => DiscordWebhook::parse_url(url)
                .map_err(|error| invalid("/url", error.to_string()))?,
            (None, Some(current)) => {
                open(self.sender.cipher(), tenant, current).map_err(|ConfigUnreadable| {
                    PrepareError::Unavailable(
                        "the stored Discord webhook config cannot be opened".to_owned(),
                    )
                })?
            }
            (None, None) => return Err(invalid("/url", "required")),
        };
        let plaintext = webhook.plaintext().map_err(|_| {
            PrepareError::Unavailable("the Discord webhook config could not be written".to_owned())
        })?;
        let context = SealContext {
            tenant,
            destination: id,
        };
        let sealed = self
            .sender
            .cipher()
            .seal(context, &plaintext)
            .map_err(|error| {
                PrepareError::Unavailable(format!(
                    "the Discord webhook config could not be sealed: {error}"
                ))
            })?;
        Ok(PreparedConfig {
            sealed: sealed.as_bytes().to_vec(),
            target: webhook.id.to_string().into(),
            public: webhook.public(),
            reveal: None,
        })
    }

    async fn verify_for(&self, tenant: TenantId, destination: &StoredDestination) -> VerifyOutcome {
        let Ok(webhook) = open(self.sender.cipher(), tenant, destination) else {
            return failed("The destination's config cannot be opened.".to_owned());
        };
        let message = json!({
            "content": TEST_MESSAGE,
            "allowed_mentions": {"parse": []},
        });
        let response = match self.sender.execute(&webhook, &message).await {
            Ok(Attempt::Answered(Ok(response))) => response,
            Ok(Attempt::Held(wait)) => {
                return failed(format!(
                    "Discord is rate limiting this webhook; try again in {} s.",
                    whole_seconds(wait)
                ));
            }
            Ok(Attempt::Busy(wait)) => {
                return failed(format!(
                    "Another request to this webhook is still in progress; try again in {} s.",
                    whole_seconds(wait)
                ));
            }
            Ok(Attempt::Answered(Err(error))) => {
                return failed(format!("The test message was not delivered: {error}."));
            }
            Err(_) => return failed("The test message could not be built.".to_owned()),
        };
        let status = response.status.as_u16();
        match status {
            200..=299 => VerifyOutcome::Verified,
            401 | 403 => failed(format!(
                "Discord refused the webhook's token (HTTP {status}); paste the webhook URL again."
            )),
            404 => failed(
                "Discord does not know this webhook (HTTP 404); it may have been deleted."
                    .to_owned(),
            ),
            429 => failed(match rate_limit_wait(&response) {
                Some(wait) => format!(
                    "Discord is rate limiting this webhook (HTTP 429); try again in {} s.",
                    whole_seconds(wait)
                ),
                None => {
                    "Discord is rate limiting this webhook (HTTP 429); try again later.".to_owned()
                }
            }),
            _ => failed(format!("Discord answered HTTP {status}.")),
        }
    }
}

impl DestinationKindOps for DiscordWebhookKind {
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        id: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        Box::pin(self.prepare_for(tenant, id, config, current))
    }

    /// The webhook id only.
    fn public_config(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        Ok(open(self.sender.cipher(), tenant, destination)?.public())
    }

    fn verify<'a>(
        &'a self,
        tenant: TenantId,
        destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(self.verify_for(tenant, destination))
    }
}

/// The `url` of a config change, if it names one, every member at fault named.
fn requested_url(config: &Value) -> Result<Option<&str>, PrepareError> {
    let Value::Object(members) = config else {
        return Err(invalid("", "must be a JSON object"));
    };
    let mut url = None;
    let mut problems = Vec::new();
    let mut unknown = false;
    for (name, value) in members {
        match (name.as_str(), value) {
            ("url", Value::String(text)) => url = Some(text.as_str()),
            ("url", _) => problems.push(problem("/url", "must be a string")),
            _ => unknown = true,
        }
    }
    // A member's name could be a pasted webhook URL, token included, so it is never echoed.
    if unknown {
        problems.push(problem("", "unknown field: the config holds only url"));
    }
    if problems.is_empty() {
        Ok(url)
    } else {
        Err(PrepareError::Invalid(problems))
    }
}

fn failed(detail: String) -> VerifyOutcome {
    VerifyOutcome::Failed { detail }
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

/// `wait` in whole seconds, rounded up, at least 1.
fn whole_seconds(wait: Duration) -> u64 {
    let rounded = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    rounded.max(1)
}
