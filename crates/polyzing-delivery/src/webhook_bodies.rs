//! Human-class webhook body presets: `text`, `slack` and `ntfy`, with Standard Webhooks
//! signature headers on every body (A §7.9, milestone 3).

use std::fmt;
use std::num::NonZeroUsize;

use futures_util::future::{BoxFuture, try_join_all};
use polyzing_core::destination::DestinationClass;
use polyzing_core::event::alert::AlertTransition;
use polyzing_core::event::json::canonical;
use polyzing_core::ids::{RuleId, RuleVersion, TenantId};
use polyzing_core::render::format::{
    HumanAlert, RenderError, RenderSpec, default_fields, digest_layout, layout,
};
use polyzing_core::render::{ntfy, slack, text};
use polyzing_core::rules::ast::FormatStyle;
use polyzing_core::rules::policy::Notify;
use polyzing_core::severity::Severity;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::DeliveryContent;
use polyzing_store::rules::{RuleStore, StoredRuleVersion};
use reqwest::header::{HeaderMap, HeaderValue, InvalidHeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::actor::during_lookup;
use crate::registry::SendRequest;

/// A webhook's configured wire format, independent of its routing class.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookBody {
    /// The frozen `polyzing.alert/v1` payload. No digest payload.
    #[default]
    Canonical,
    /// A notification for people.
    #[serde(untagged)]
    Human(HumanBody),
}

impl WebhookBody {
    /// Validation detail for an invalid preset.
    pub const EXPECTED: &str = "must be canonical, text, slack or ntfy";

    /// Parse a config member with no coercion or fallback.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        value.as_str()?;
        Self::deserialize(value).ok()
    }

    /// The class used when the caller does not override it.
    #[must_use]
    pub const fn default_class(self) -> DestinationClass {
        match self {
            Self::Canonical => DestinationClass::Machine,
            Self::Human(_) => DestinationClass::Human,
        }
    }
}

/// Available formats for human webhook notifications.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanBody {
    /// Plain text.
    Text,
    /// Slack incoming-webhook JSON.
    Slack,
    /// Plain text with ntfy notification headers.
    Ntfy,
}

pub(crate) struct Body {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub headers: HeaderMap,
}

impl Body {
    pub(crate) fn json(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            content_type: "application/json",
            headers: HeaderMap::new(),
        }
    }

    fn text(text: String) -> Self {
        Self {
            bytes: text.into_bytes(),
            content_type: "text/plain; charset=utf-8",
            headers: HeaderMap::new(),
        }
    }
}

impl HumanBody {
    pub(crate) fn message(
        self,
        text: String,
        title: &str,
        severity: Severity,
        notify: Notify,
    ) -> Result<Body, InvalidHeaderValue> {
        match self {
            Self::Text => Ok(Body::text(text)),
            Self::Slack => Ok(Body::json(canonical(&slack::message(text)))),
            Self::Ntfy => {
                let message = ntfy::message(title, text, severity);
                let mut body = Body::text(message.text);
                body.headers
                    .insert("title", HeaderValue::from_str(&message.title)?);
                let priority = if notify == Notify::Silent {
                    "1"
                } else {
                    message.priority
                };
                body.headers
                    .insert("priority", HeaderValue::from_static(priority));
                body.headers
                    .insert("tags", HeaderValue::from_static(message.tags));
                Ok(body)
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum BodyError {
    #[error("the stored format is not a render spec")]
    Spec,
    #[error("a canonical webhook has no digest payload")]
    Digest,
    #[error("human webhook rendering was not configured")]
    NotConfigured,
    #[error("the alert's rule version is missing")]
    MissingRuleVersion,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Render(#[from] RenderError),
    #[error(transparent)]
    Header(#[from] InvalidHeaderValue),
}

trait RuleVersions: Send + Sync {
    fn get(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>>;
}

impl<S: RuleStore> RuleVersions for S {
    fn get(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>> {
        Box::pin(self.rule_version(tenant, rule, version))
    }
}

pub(crate) struct HumanRenderer {
    rules: Box<dyn RuleVersions>,
    public_url: Option<Url>,
}

impl fmt::Debug for HumanRenderer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HumanRenderer").finish_non_exhaustive()
    }
}

const DEFAULT_DIGEST_ITEMS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(24);

impl HumanRenderer {
    pub(crate) fn new(rules: impl RuleStore + 'static, public_url: Option<Url>) -> Self {
        Self {
            rules: Box::new(rules),
            public_url,
        }
    }

    async fn version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> Result<StoredRuleVersion, BodyError> {
        during_lookup(self.rules.get(tenant, rule, version))
            .await?
            .ok_or(BodyError::MissingRuleVersion)
    }

    /// Renders each attempt using the destination's current preset, item limit and public URL.
    /// These settings may change the bytes under the same delivery id: Human receivers don't
    /// deduplicate by `webhook-id`. Canonical webhook retries still use the committed bytes.
    pub(crate) async fn render(
        &self,
        preset: HumanBody,
        request: SendRequest<'_>,
    ) -> Result<Body, BodyError> {
        let delivery = request.delivery;
        let public_url = self.public_url.as_ref();
        match &delivery.content {
            DeliveryContent::Transition(transition) => {
                let version = self
                    .version(request.tenant, transition.rule_id, transition.rule_version)
                    .await?;
                let alert = human_alert(transition, &version);
                let format = match RenderSpec::deserialize(&delivery.render_spec) {
                    Ok(RenderSpec::Human(format)) => format,
                    Ok(RenderSpec::Machine(_)) => polyzing_core::render::format::HumanFormat {
                        style: FormatStyle::Compact,
                        fields: default_fields(alert.trigger, FormatStyle::Compact),
                    },
                    Err(_) => return Err(BodyError::Spec),
                };
                let layout = layout(&alert, &format, public_url)?;
                Ok(preset.message(
                    text::write_alert(&layout),
                    &layout.title,
                    layout.severity,
                    delivery.notify,
                )?)
            }
            DeliveryContent::Digest { members, .. } => {
                let key =
                    |transition: &AlertTransition| (transition.rule_id, transition.rule_version);
                let mut keys: Vec<_> = members
                    .iter()
                    .map(|member| key(&member.transition))
                    .collect();
                keys.sort_unstable();
                keys.dedup();
                let versions = try_join_all(
                    keys.iter()
                        .map(|&(rule, version)| self.version(request.tenant, rule, version)),
                )
                .await?;
                let alerts = members
                    .iter()
                    .map(|member| {
                        let index = keys
                            .binary_search(&key(&member.transition))
                            .map_err(|_| BodyError::MissingRuleVersion)?;
                        Ok(human_alert(&member.transition, &versions[index]))
                    })
                    .collect::<Result<Vec<_>, BodyError>>()?;
                let max_items = request
                    .destination
                    .digest_max_items
                    .and_then(|items| NonZeroUsize::try_from(items).ok())
                    .unwrap_or(DEFAULT_DIGEST_ITEMS);
                let layout = digest_layout(&alerts, max_items, public_url)?;
                Ok(preset.message(
                    text::write_digest(&layout),
                    &layout.title,
                    layout.severity,
                    delivery.notify,
                )?)
            }
        }
    }
}

fn human_alert<'a>(
    transition: &'a AlertTransition,
    version: &'a StoredRuleVersion,
) -> HumanAlert<'a> {
    HumanAlert {
        transition,
        trigger: version.body.trigger.kind,
        rule_name: version.body.name.as_str(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfy_maps_severity_to_headers_and_silent_only_lowers_priority() {
        for (severity, priority, tags) in [
            (Severity::Info, "2", "information_source"),
            (Severity::Warn, "3", "warning"),
            (Severity::Error, "4", "x"),
            (Severity::Critical, "5", "rotating_light"),
        ] {
            for (notify, expected) in [(Notify::Push, priority), (Notify::Silent, "1")] {
                let msg = HumanBody::Ntfy
                    .message(
                        "Build failed".to_owned(),
                        "Build\r\nstatus",
                        severity,
                        notify,
                    )
                    .unwrap();
                assert_eq!(msg.headers["title"], "Build  status");
                assert_eq!(msg.headers["priority"], expected);
                assert_eq!(msg.headers["tags"], tags);
            }
        }
    }
}
