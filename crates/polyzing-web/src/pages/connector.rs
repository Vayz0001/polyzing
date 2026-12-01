//! The connector page (A §9): sources, keys shown once with curl, Python and TypeScript snippets,
//! a new source's rule "every event from this source, severity from the event" (on by default),
//! and "Send test event", which links to the alert the event raised.
//!
//! Creating a source makes, through the API in process (`api_call::call_api`): the source
//! (`POST /v1/sources`), its first `events:write` key (`POST /v1/keys`) and, unless unticked, the
//! rule (`POST /v1/rules` with the "every event from a source" preset, which like any new rule
//! routes to the `auto_route` destinations). A key is shown once, in the answer that made it
//! (`no-store`, like every page), with snippets holding the instance's base URL and that key and
//! no other secret. The base URL is `POLYZING_PUBLIC_URL`, else the request's origin; a URL with a
//! character that could end a shell, Python or TypeScript string is never put into a snippet. The
//! test event goes through ingest and the engine and is answered after its commit, so the alert
//! it raised, if a rule matched, is already stored and is found by its fact `evt:<event id>`.
//! Writes need the CSRF header that htmx sends from `hx-headers`, so a plain form post gets 403.

use std::num::NonZeroU32;

use askama::Template;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{get, post};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{AlertId, ApiKeyId, EventId, SourceId, TenantId};
use polyzing_store::alerts::AlertFilter;
use polyzing_store::auth::{ApiScope, ApiScopes, SourceStatus};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::api_call::{ApiAnswer, call_api};
use super::destinations::{Choice, api_path, time_text};
use super::login::page;
use super::presets::Preset;
use super::rules::{Applied, Notice, PageReply, Stop, page_csrf, store_failure, unreadable_form};
use crate::ctx::{AppCtx, WebSettings, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, about_blank};

/// The base URL in snippets when neither the public URL nor the request gives a usable one: the
/// default bind.
const DEFAULT_BASE: &str = "http://127.0.0.1:18080";

/// How many of the newest alerts are searched for a test event's alert. It was committed just
/// before the search, so it is among the newest unless that many others committed in between.
const RECENT_ALERTS: NonZeroU32 = NonZeroU32::MIN.saturating_add(49);

/// This module's routes:
/// - `GET /connector`
/// - `POST /connector/sources`: a source, its first key and, by default, its rule
/// - `POST /connector/sources/{id}/test-event`
/// - `POST /connector/keys`
/// - `POST /connector/keys/{id}/revoke`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/connector", get(show::<S>))
        .route("/connector/sources", post(create_source::<S>))
        .route("/connector/sources/{id}/test-event", post(test_event::<S>))
        .route("/connector/keys", post(create_key::<S>))
        .route("/connector/keys/{id}/revoke", post(revoke_key::<S>))
}

// --- Snippets ----------------------------------------------------------------------------------

/// What a key's snippets do: send an event with an `events:write` key, else read what it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Ingest,
    Read(&'static str),
}

impl Call {
    fn of(scopes: ApiScopes) -> Self {
        let reads = [
            (ApiScope::EventsWrite, None),
            (ApiScope::AlertsRead, Some("/v1/alerts?limit=10")),
            (ApiScope::EventsRead, Some("/v1/events?limit=10")),
            (ApiScope::RulesRead, Some("/v1/rules")),
            (ApiScope::RulesWrite, Some("/v1/rules")),
            (ApiScope::DestinationsManage, Some("/v1/destinations")),
        ];
        reads
            .into_iter()
            .find(|(scope, _)| scopes.contains(*scope))
            .and_then(|(_, path)| path)
            .map_or(Self::Ingest, Self::Read)
    }
}

/// A key's snippets: curl, Python (standard library) and TypeScript (`fetch`).
struct Snippets {
    curl: String,
    python: String,
    typescript: String,
}

/// The snippets for `key` at `base`, which [`plain_base`] has checked.
fn snippets(base: &str, key: &str, call: Call) -> Snippets {
    match call {
        Call::Ingest => Snippets {
            curl: format!(
                "curl -sS -X POST '{base}/v1/events' \\\n  -H 'Authorization: Bearer {key}' \\\n  \
                 -H 'Content-Type: application/json' \\\n  \
                 -d '{{\"kind\":\"app.deploy\",\"title\":\"Deployed\",\"severity\":\"info\"}}'"
            ),
            python: format!(
                "import json\nimport urllib.request\n\nrequest = urllib.request.Request(\n    \
                 \"{base}/v1/events\",\n    \
                 data=json.dumps({{\"kind\": \"app.deploy\", \"title\": \"Deployed\", \"severity\": \"info\"}}).encode(),\n    \
                 headers={{\"Authorization\": \"Bearer {key}\", \"Content-Type\": \"application/json\"}},\n    \
                 method=\"POST\",\n)\nwith urllib.request.urlopen(request, timeout=10) as response:\n    \
                 print(response.status, response.read().decode())"
            ),
            typescript: format!(
                "const response = await fetch(\"{base}/v1/events\", {{\n  method: \"POST\",\n  \
                 headers: {{ Authorization: \"Bearer {key}\", \"Content-Type\": \"application/json\" }},\n  \
                 body: JSON.stringify({{ kind: \"app.deploy\", title: \"Deployed\", severity: \"info\" }}),\n  \
                 signal: AbortSignal.timeout(10_000),\n}});\nconsole.log(response.status, await response.json());"
            ),
        },
        Call::Read(path) => Snippets {
            curl: format!("curl -sS '{base}{path}' \\\n  -H 'Authorization: Bearer {key}'"),
            python: format!(
                "import urllib.request\n\nrequest = urllib.request.Request(\n    \
                 \"{base}{path}\",\n    headers={{\"Authorization\": \"Bearer {key}\"}},\n)\n\
                 with urllib.request.urlopen(request, timeout=10) as response:\n    \
                 print(response.status, response.read().decode())"
            ),
            typescript: format!(
                "const response = await fetch(\"{base}{path}\", {{\n  \
                 headers: {{ Authorization: \"Bearer {key}\" }},\n  \
                 signal: AbortSignal.timeout(10_000),\n}});\nconsole.log(response.status, await response.json());"
            ),
        },
    }
}

/// `text` as a snippet's base URL: an http or https URL with no credentials, query or fragment,
/// without its trailing slash, whose every character is plain, so it cannot end the quoted string
/// it goes in or run anything in a shell.
fn plain_base(text: &str) -> Option<String> {
    let url = Url::parse(text).ok()?;
    let clean = matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    let base = url.as_str().trim_end_matches('/');
    let plain = base
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~:/[]%".contains(&byte));
    (clean && plain).then(|| base.to_owned())
}

/// The base URL for snippets: `POLYZING_PUBLIC_URL`, else the request's origin (`Origin`, else
/// `http://` and `Host`), else the default bind.
fn base_url(settings: &WebSettings, headers: &HeaderMap) -> String {
    let header = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let from_request = || {
        header(ORIGIN)
            .filter(|origin| *origin != "null")
            .map(str::to_owned)
            .or_else(|| header(HOST).map(|host| format!("http://{host}")))
    };
    settings
        .public_url
        .as_ref()
        .map(|url| url.as_str().to_owned())
        .or_else(from_request)
        .and_then(|text| plain_base(&text))
        .unwrap_or_else(|| DEFAULT_BASE.to_owned())
}

// --- The page ----------------------------------------------------------------------------------

struct SourceRow {
    id: String,
    name: String,
    status: &'static str,
    is_active: bool,
}

struct KeyRow {
    id: String,
    scopes: String,
    source: String,
    created: String,
    state: String,
    is_live: bool,
}

/// The new-source form as typed.
struct SourceForm {
    name: String,
    default_rule: bool,
    errors: Vec<FieldError>,
}

impl Default for SourceForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            default_rule: true,
            errors: Vec::new(),
        }
    }
}

/// A scope's checkbox on the new-key form.
struct ScopeBox {
    field: &'static str,
    scope: &'static str,
    checked: bool,
}

/// The new-key form as typed.
struct KeyForm {
    scopes: Vec<ScopeBox>,
    source: String,
    errors: Vec<FieldError>,
}

impl KeyForm {
    fn of(input: Option<&KeyIn>, errors: Vec<FieldError>) -> Self {
        let checked = input.map_or_else(ApiScopes::empty, KeyIn::scopes);
        Self {
            scopes: KeyIn::FIELDS
                .into_iter()
                .map(|(field, scope)| ScopeBox {
                    field,
                    scope: scope.as_str(),
                    checked: checked.contains(scope),
                })
                .collect(),
            source: input.map(|input| input.source.clone()).unwrap_or_default(),
            errors,
        }
    }
}

/// A key just made, shown this once with its snippets.
struct CreatedKey {
    key: String,
    scopes: String,
    snippets: Snippets,
}

/// A test event and the alert it raised.
struct TestResult {
    source: String,
    event: String,
    alert: Option<String>,
}

#[derive(Template)]
#[template(path = "connector.html")]
struct ConnectorPage {
    csrf: String,
    notice: Option<Notice>,
    sources: Vec<SourceRow>,
    keys: Vec<KeyRow>,
    source_form: SourceForm,
    key_form: KeyForm,
    source_choices: Vec<Choice>,
    created: Option<CreatedKey>,
    test: Option<TestResult>,
}

/// What a write adds to the page.
#[derive(Default)]
struct Shown {
    notice: Option<Notice>,
    source_form: SourceForm,
    key_form: Option<KeyForm>,
    created: Option<CreatedKey>,
    test: Option<TestResult>,
}

async fn render<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    shown: Shown,
) -> PageReply {
    let now = ctx.clock.now();
    let (sources, keys) = tokio::try_join!(ctx.store.sources(tenant), ctx.store.api_keys(tenant))
        .map_err(store_failure)?;
    let source_name = |id: SourceId| {
        sources
            .iter()
            .find(|source| source.id == id)
            .map_or_else(|| id.to_string(), |source| source.name.to_string())
    };
    let keys = keys
        .iter()
        .map(|key| {
            let expired = key.expires_at.is_some_and(|at| at <= now);
            let state = match (key.revoked_at, expired) {
                (Some(at), _) => format!("revoked {}", time_text(at)),
                (None, true) => "expired".to_owned(),
                (None, false) => key.last_used_at.map_or_else(
                    || "never used".to_owned(),
                    |at| format!("last used {}", time_text(at)),
                ),
            };
            KeyRow {
                id: key.id.to_string(),
                scopes: key.grant.scopes().to_string(),
                source: key.grant.source().map(source_name).unwrap_or_default(),
                created: time_text(key.created_at),
                state,
                is_live: key.revoked_at.is_none() && !expired,
            }
        })
        .collect();
    let rows = sources
        .iter()
        .map(|source| SourceRow {
            id: source.id.to_string(),
            name: source.name.to_string(),
            status: source.status.as_str(),
            is_active: source.status == SourceStatus::Active,
        })
        .collect();
    let source_choices = sources
        .iter()
        .map(|source| Choice {
            id: source.id.to_string(),
            name: source.name.to_string(),
        })
        .collect();
    let template = ConnectorPage {
        csrf,
        notice: shown.notice,
        sources: rows,
        keys,
        source_form: shown.source_form,
        key_form: shown
            .key_form
            .unwrap_or_else(|| KeyForm::of(None, Vec::new())),
        source_choices,
        created: shown.created,
        test: shown.test,
    };
    Ok(page(StatusCode::OK, &template))
}

/// `GET /connector`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    render(&ctx, principal.tenant(), csrf, Shown::default()).await
}

/// 500: an API answer without what it always carries.
fn malformed() -> Stop {
    tracing::error!("connector page: an API answer lacked a member it always has");
    Stop::from(about_blank(StatusCode::INTERNAL_SERVER_ERROR, None))
}

/// The key a `POST /v1/keys` answer made, with its snippets.
fn created_key(answer: &ApiAnswer, base: &str) -> CreatedKey {
    let scopes: ApiScopes = answer
        .body
        .get("scopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|scope| scope.as_str()?.parse().ok())
        .collect();
    let key = answer.text("key");
    let snippets = snippets(base, &key, Call::of(scopes));
    CreatedKey {
        key,
        scopes: scopes.to_string(),
        snippets,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceIn {
    #[serde(default)]
    name: String,
    default_rule: Option<String>,
}

/// `POST /connector/sources`: the source, its first `events:write` key, shown once, and the
/// rule unless unticked.
async fn create_source<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<SourceIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let body = json!({ "name": input.name.trim() });
    let answer = call_api(&ctx, &headers, Method::POST, "/v1/sources", Some(&body)).await?;
    if !answer.is_success() {
        let (notice, errors) = answer.refusal("The source was not created")?;
        let shown = Shown {
            notice: Some(notice),
            source_form: SourceForm {
                name: input.name,
                default_rule: input.default_rule.is_some(),
                errors,
            },
            ..Shown::default()
        };
        return render(&ctx, tenant, csrf, shown).await;
    }
    let source: SourceId = answer.text("id").parse().map_err(|_| malformed())?;
    let source_name = answer.text("name");
    let mut said = vec![format!("Created the source {source_name}.")];
    let mut failed = false;
    let key_body = json!({
        "scopes": [ApiScope::EventsWrite.as_str()],
        "source": source.to_string(),
    });
    let key = call_api(&ctx, &headers, Method::POST, "/v1/keys", Some(&key_body)).await?;
    let created = if key.is_success() {
        Some(created_key(&key, &base_url(&ctx.settings, &headers)))
    } else {
        failed = true;
        said.push(key.refusal("Its key was not made")?.0.text);
        None
    };
    if input.default_rule.is_some() {
        let (text, rule_failed) = default_rule(&ctx, &headers, source, &source_name).await?;
        failed |= rule_failed;
        said.push(text);
    }
    let text = said.join(" ");
    let notice = if failed {
        Notice::error(text)
    } else {
        Notice::ok(text)
    };
    let shown = Shown {
        notice: Some(notice),
        created,
        ..Shown::default()
    };
    render(&ctx, tenant, csrf, shown).await
}

/// Creates the rule "every event from `source`, severity from the event": what to say about it,
/// and whether that is a failure.
async fn default_rule<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    source: SourceId,
    source_name: &str,
) -> Result<(String, bool), Stop> {
    let mut rule = Preset::EverySourceEvent
        .rule_json(Some(source))
        .map_err(|_| malformed())?;
    let name = format!("Every event from {source_name}");
    if let Some(fields) = rule.as_object_mut() {
        fields.insert("name".to_owned(), Value::from(name.as_str()));
    }
    let answer = call_api(ctx, headers, Method::POST, "/v1/rules", Some(&rule)).await?;
    if !answer.is_success() {
        let (notice, errors) = answer.refusal("The rule was not created")?;
        let details: Vec<String> = errors
            .into_iter()
            .map(|error| format!("{} {}", error.pointer, error.detail))
            .collect();
        let text = if details.is_empty() {
            notice.text
        } else {
            format!("The rule was not created: {}", details.join("; "))
        };
        return Ok((text, true));
    }
    Ok(match answer.applied() {
        Applied::Active => (format!("Created the rule \"{name}\"."), false),
        applied => {
            let notice = applied.notice("");
            (
                format!("Created the rule \"{name}\". {}", notice.text),
                notice.is_error,
            )
        }
    })
}

/// `POST /connector/sources/{id}/test-event`: sends the source's test event and links to the
/// alert it raised.
async fn test_event<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let source: SourceId = id
        .parse()
        .map_err(|_| Stop::from(about_blank(StatusCode::NOT_FOUND, None)))?;
    let uri = format!("/v1/sources/{source}/test-event");
    let answer = call_api(&ctx, &headers, Method::POST, &uri, None).await?;
    if !answer.is_success() {
        let shown = Shown {
            notice: Some(answer.refusal("The test event was not sent")?.0),
            ..Shown::default()
        };
        return render(&ctx, tenant, csrf, shown).await;
    }
    let event: EventId = answer.text("id").parse().map_err(|_| malformed())?;
    let (stored, alert) = tokio::join!(
        ctx.store.source(tenant, source),
        alert_of(&ctx, tenant, event)
    );
    let name = stored
        .map_err(store_failure)?
        .map_or_else(|| source.to_string(), |stored| stored.name.to_string());
    let shown = Shown {
        test: Some(TestResult {
            source: name,
            event: event.to_string(),
            alert: alert?.map(|alert| alert.to_string()),
        }),
        ..Shown::default()
    };
    render(&ctx, tenant, csrf, shown).await
}

/// The alert `event` raised, if a rule matched it: the newest alert on its fact.
async fn alert_of<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    event: EventId,
) -> Result<Option<AlertId>, Stop> {
    let fact = FactKey::event(event);
    let recent = ctx
        .store
        .recent_alerts(tenant, None, &AlertFilter::default(), RECENT_ALERTS)
        .await
        .map_err(store_failure)?;
    Ok(recent
        .iter()
        .find(|alert| alert.fact_key == fact)
        .map(|alert| alert.id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyIn {
    events_write: Option<String>,
    events_read: Option<String>,
    alerts_read: Option<String>,
    rules_read: Option<String>,
    rules_write: Option<String>,
    destinations_manage: Option<String>,
    #[serde(default)]
    source: String,
}

impl KeyIn {
    /// The form fields of the scopes, in `ApiScope::ALL` order.
    const FIELDS: [(&'static str, ApiScope); 6] = [
        ("events_write", ApiScope::EventsWrite),
        ("events_read", ApiScope::EventsRead),
        ("alerts_read", ApiScope::AlertsRead),
        ("rules_read", ApiScope::RulesRead),
        ("rules_write", ApiScope::RulesWrite),
        ("destinations_manage", ApiScope::DestinationsManage),
    ];

    fn scopes(&self) -> ApiScopes {
        let ticked = [
            &self.events_write,
            &self.events_read,
            &self.alerts_read,
            &self.rules_read,
            &self.rules_write,
            &self.destinations_manage,
        ];
        Self::FIELDS
            .into_iter()
            .zip(ticked)
            .filter(|(_, ticked)| ticked.is_some())
            .map(|((_, scope), _)| scope)
            .collect()
    }

    /// The `POST /v1/keys` body; the API checks the scopes and the source together.
    fn body(&self) -> Value {
        let scopes: Vec<&str> = self.scopes().iter().map(ApiScope::as_str).collect();
        let mut body = json!({ "scopes": scopes });
        let source = self.source.trim();
        if let (false, Some(fields)) = (source.is_empty(), body.as_object_mut()) {
            fields.insert("source".to_owned(), Value::from(source));
        }
        body
    }
}

/// `POST /connector/keys`: a key, shown once with its snippets.
async fn create_key<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<KeyIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let answer = call_api(
        &ctx,
        &headers,
        Method::POST,
        "/v1/keys",
        Some(&input.body()),
    )
    .await?;
    let shown = if answer.is_success() {
        Shown {
            notice: Some(Notice::ok("Created the key.")),
            created: Some(created_key(&answer, &base_url(&ctx.settings, &headers))),
            ..Shown::default()
        }
    } else {
        let (notice, errors) = answer.refusal("The key was not made")?;
        Shown {
            notice: Some(notice),
            key_form: Some(KeyForm::of(Some(&input), errors)),
            ..Shown::default()
        }
    };
    render(&ctx, tenant, csrf, shown).await
}

/// `POST /connector/keys/{id}/revoke`: the key stops working at once.
async fn revoke_key<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let uri = api_path::<ApiKeyId>("/v1/keys", &id)?;
    let answer = call_api(&ctx, &headers, Method::DELETE, &uri, None).await?;
    let notice = if answer.is_success() {
        Notice::ok("The key was revoked.")
    } else {
        answer.refusal("The key was not revoked")?.0
    };
    let shown = Shown {
        notice: Some(notice),
        ..Shown::default()
    };
    render(&ctx, principal.tenant(), csrf, shown).await
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::http::{HeaderName, HeaderValue};

    use super::*;

    const KEY: &str = "pzk_KEYID_secret-part";

    fn settings(public_url: Option<&str>) -> WebSettings {
        WebSettings {
            public_url: public_url.map(|url| Url::parse(url).unwrap()),
            setup_token_path: PathBuf::from("setup-token"),
        }
    }

    fn headers(pairs: &[(HeaderName, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn the_public_url_wins_then_the_origin_then_the_host() {
        let request = headers(&[(ORIGIN, "http://127.0.0.1:18090"), (HOST, "localhost:1")]);
        assert_eq!(
            base_url(&settings(Some("https://alerts.example/pz/")), &request),
            "https://alerts.example/pz"
        );
        assert_eq!(
            base_url(&settings(None), &request),
            "http://127.0.0.1:18090"
        );
        let host_only = headers(&[(ORIGIN, "null"), (HOST, "localhost:18080")]);
        assert_eq!(
            base_url(&settings(None), &host_only),
            "http://localhost:18080"
        );
        assert_eq!(base_url(&settings(None), &HeaderMap::new()), DEFAULT_BASE);
    }

    #[test]
    fn a_base_that_could_break_out_of_a_string_is_never_used() {
        for bad in [
            "http://a'b.example",
            "http://x.example/it's",
            "http://x.example/$(id)",
            "http://x.example/?q=1",
            "http://x.example/#top",
            "http://user:pw@x.example",
            "ftp://x.example",
            "javascript:alert(1)",
            "not a url",
        ] {
            assert_eq!(plain_base(bad), None, "{bad}");
        }
        // What the URL parser percent-encodes is plain once encoded.
        assert_eq!(
            plain_base("http://x.example/a b/`id`\"").as_deref(),
            Some("http://x.example/a%20b/%60id%60%22")
        );
        assert_eq!(
            plain_base("http://[::1]:18080/").as_deref(),
            Some("http://[::1]:18080")
        );
        let request = headers(&[(HOST, "evil';rm -rf ~;'")]);
        assert_eq!(base_url(&settings(None), &request), DEFAULT_BASE);
    }

    #[test]
    fn an_ingest_key_sends_an_event_and_others_read() {
        let write = ApiScopes::empty()
            .with(ApiScope::EventsWrite)
            .with(ApiScope::AlertsRead);
        assert_eq!(Call::of(write), Call::Ingest);
        let read = ApiScopes::empty()
            .with(ApiScope::EventsRead)
            .with(ApiScope::AlertsRead);
        assert_eq!(Call::of(read), Call::Read("/v1/alerts?limit=10"));
        let manage = ApiScopes::empty().with(ApiScope::DestinationsManage);
        assert_eq!(Call::of(manage), Call::Read("/v1/destinations"));
    }

    #[test]
    fn snippets_hold_the_base_and_the_key_and_nothing_else_secret() {
        for call in [Call::Ingest, Call::Read("/v1/alerts?limit=10")] {
            let snippets = snippets("https://alerts.example", KEY, call);
            for text in [&snippets.curl, &snippets.python, &snippets.typescript] {
                assert!(text.contains("https://alerts.example/v1/"), "{text}");
                assert_eq!(text.matches(KEY).count(), 1, "{text}");
                assert!(text.contains("Bearer "), "{text}");
            }
        }
        let ingest = snippets("http://h", KEY, Call::Ingest);
        assert!(
            ingest
                .curl
                .contains(r#"-d '{"kind":"app.deploy","title":"Deployed","severity":"info"}'"#)
        );
        assert!(ingest.python.contains("timeout=10"));
        assert!(ingest.typescript.contains("AbortSignal.timeout(10_000)"));
    }

    #[test]
    fn key_scopes_come_from_the_ticked_boxes() {
        let input = KeyIn {
            events_write: None,
            events_read: Some("on".to_owned()),
            alerts_read: Some("on".to_owned()),
            rules_read: None,
            rules_write: None,
            destinations_manage: None,
            source: " ".to_owned(),
        };
        assert_eq!(
            input.body(),
            json!({"scopes": ["events:read", "alerts:read"]})
        );
        let none = KeyIn {
            events_read: None,
            alerts_read: None,
            ..input
        };
        assert_eq!(
            none.body(),
            json!({"scopes": []}),
            "the API refuses no scope"
        );
    }
}
