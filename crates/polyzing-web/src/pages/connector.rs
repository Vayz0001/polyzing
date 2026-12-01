//! The connector page (A §9): sources, keys shown once with curl, Python and TypeScript snippets,
//! a new source's rule "every event from this source, severity from the event" (on by default),
//! and "Send test event", which links to the alert the event raised.
//!
//! Creating a source makes, through the API in process (`api_call::call_api`): the source
//! (`POST /v1/sources`), its first `events:write` key (`POST /v1/keys`) and, unless unticked, the
//! rule (`POST /v1/rules` with the "every event from a source" preset, which like any new rule
//! routes to the `auto_route` destinations). A key is shown once, in the answer that made it
//! (`no-store`, like every page), even when a later step fails, with snippets holding the
//! instance's base URL and that key and no other secret, and only for a call the key's scopes
//! allow. The base URL is `POLYZING_PUBLIC_URL`, else that of a browser on this machine reaching
//! the server directly ([`snippet_base`]); otherwise no snippet names an address. A URL with a
//! character that could end a shell, Python or TypeScript string is never put into a snippet. The
//! test event goes through ingest and the engine and is answered after its commit, so the alert
//! it raised, if a rule matched, is already stored and is found by its fact `evt:<event id>`.
//! Writes need the CSRF header that htmx sends from `hx-headers`, so a plain form post gets 403,
//! and an action button's post that carries any field is 400.

use std::net::SocketAddr;

use askama::Template;
use axum::Extension;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{ConnectInfo, Form, Path, State};
use axum::http::header::ORIGIN;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{get, post};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{AlertId, ApiKeyId, EventId, SourceId, TenantId};
use polyzing_store::auth::{ApiScope, ApiScopes, SourceStatus};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::api_call::{ApiAnswer, call_api};
use super::destinations::{Choice, api_path, time_text};
use super::login::page;
use super::presets::Preset;
use super::rules::{
    Applied, NoFields, Notice, PageReply, Stop, page_csrf, store_failure, unreadable_form,
};
use crate::csrf;
use crate::ctx::{AppCtx, WebSettings, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, about_blank};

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

/// What a key's snippets do: send an event with an `events:write` key, else read something its
/// scopes allow; `None` for scopes no read is open to, such as `rules:write` alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Ingest,
    Read(&'static str),
    None,
}

impl Call {
    fn of(scopes: ApiScopes) -> Self {
        let calls = [
            (ApiScope::EventsWrite, Self::Ingest),
            (ApiScope::AlertsRead, Self::Read("/v1/alerts?limit=10")),
            (ApiScope::EventsRead, Self::Read("/v1/events?limit=10")),
            (ApiScope::RulesRead, Self::Read("/v1/rules")),
            (ApiScope::DestinationsManage, Self::Read("/v1/destinations")),
        ];
        calls
            .into_iter()
            .find(|(scope, _)| scopes.contains(*scope))
            .map_or(Self::None, |(_, call)| call)
    }
}

/// A key's snippets: curl, Python (standard library) and TypeScript (`fetch`). None of them
/// sends the key on after a redirect: curl follows none without `-L`, Python's
/// `add_unredirected_header` is not copied onto a redirected request, and `fetch` fails on one.
struct Snippets {
    curl: String,
    python: String,
    typescript: String,
}

/// The snippets for `key` at `base`, which [`plain_base`] has checked, or `None` when the
/// key's scopes allow no example.
fn snippets(base: &str, key: &str, call: Call) -> Option<Snippets> {
    match call {
        Call::Ingest => Some(Snippets {
            curl: format!(
                "curl -sS -X POST '{base}/v1/events' \\\n  -H 'Authorization: Bearer {key}' \\\n  \
                 -H 'Content-Type: application/json' \\\n  \
                 -d '{{\"kind\":\"app.deploy\",\"title\":\"Deployed\",\"severity\":\"info\"}}'"
            ),
            python: format!(
                "import json\nimport urllib.request\n\nrequest = urllib.request.Request(\n    \
                 \"{base}/v1/events\",\n    \
                 data=json.dumps({{\"kind\": \"app.deploy\", \"title\": \"Deployed\", \"severity\": \"info\"}}).encode(),\n    \
                 headers={{\"Content-Type\": \"application/json\"}},\n    \
                 method=\"POST\",\n)\n\
                 request.add_unredirected_header(\"Authorization\", \"Bearer {key}\")\n\
                 with urllib.request.urlopen(request, timeout=10) as response:\n    \
                 print(response.status, response.read().decode())"
            ),
            typescript: format!(
                "const response = await fetch(\"{base}/v1/events\", {{\n  method: \"POST\",\n  \
                 headers: {{ Authorization: \"Bearer {key}\", \"Content-Type\": \"application/json\" }},\n  \
                 body: JSON.stringify({{ kind: \"app.deploy\", title: \"Deployed\", severity: \"info\" }}),\n  \
                 redirect: \"error\",\n  \
                 signal: AbortSignal.timeout(10_000),\n}});\nconsole.log(response.status, await response.json());"
            ),
        }),
        Call::Read(path) => Some(Snippets {
            curl: format!("curl -sS '{base}{path}' \\\n  -H 'Authorization: Bearer {key}'"),
            python: format!(
                "import urllib.request\n\nrequest = urllib.request.Request(\"{base}{path}\")\n\
                 request.add_unredirected_header(\"Authorization\", \"Bearer {key}\")\n\
                 with urllib.request.urlopen(request, timeout=10) as response:\n    \
                 print(response.status, response.read().decode())"
            ),
            typescript: format!(
                "const response = await fetch(\"{base}{path}\", {{\n  \
                 headers: {{ Authorization: \"Bearer {key}\" }},\n  \
                 redirect: \"error\",\n  \
                 signal: AbortSignal.timeout(10_000),\n}});\nconsole.log(response.status, await response.json());"
            ),
        }),
        Call::None => None,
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

/// Where a new key's snippets send it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Base {
    /// A checked base URL.
    Known(String),
    /// No address is known for sure: snippets are left out.
    Unknown,
    /// `POLYZING_PUBLIC_URL` is set but cannot go into a snippet: an error, never a fallback.
    Unusable,
}

/// The base URL for a key's snippets. `POLYZING_PUBLIC_URL` when it is set. Without it, only a
/// browser on this machine reaching the server directly: a loopback peer whose `Origin` is
/// `http://` and the loopback `Host` it sent the request to, which the CSRF check also accepts
/// as direct loopback access. Behind a proxy, which may rewrite the `Host`, the address users
/// reach is not knowable, so no snippet names one. Handlers cannot see the listener's own address
/// (`serve` passes only the peer), so the port is the one the browser used.
fn snippet_base(settings: &WebSettings, headers: &HeaderMap, peer: Option<SocketAddr>) -> Base {
    if let Some(url) = &settings.public_url {
        return plain_base(url.as_str()).map_or(Base::Unusable, Base::Known);
    }
    let direct = peer.is_some_and(|peer| peer.ip().to_canonical().is_loopback());
    let origin = headers
        .get(ORIGIN)
        .and_then(|origin| origin.to_str().ok())
        .filter(|origin| *origin != "null");
    match origin {
        Some(origin) if direct && csrf::check_origin(headers, None).is_ok() => {
            plain_base(origin).map_or(Base::Unknown, Base::Known)
        }
        _ => Base::Unknown,
    }
}

/// What the page says when `POLYZING_PUBLIC_URL` cannot go into a snippet.
const UNUSABLE_PUBLIC_URL: &str = "POLYZING_PUBLIC_URL cannot be put into a snippet: it must be an \
     http or https URL with no credentials, query, fragment or quotes. Fix it and restart PolyZing.";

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
    /// `None` when no example can be shown, and `why_none` says why.
    snippets: Option<Snippets>,
    why_none: &'static str,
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
    let mut shown = shown;
    let read = tokio::try_join!(ctx.store.sources(tenant), ctx.store.api_keys(tenant));
    let (sources, keys) = match read {
        Ok(read) => read,
        // A key just made is shown whatever else fails: this answer holds its only copy.
        Err(error) if shown.created.is_some() => {
            tracing::warn!(%error, "connector page: sources and keys could not be read");
            shown.notice = Some(with_error(
                shown.notice,
                "The sources and keys could not be read: copy the key, then reload the page.",
            ));
            (Vec::new(), Vec::new())
        }
        Err(error) => return Err(store_failure(error)),
    };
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

/// `notice` with `text` added, as an error.
fn with_error(notice: Option<Notice>, text: &str) -> Notice {
    Notice::error(notice.map_or_else(
        || text.to_owned(),
        |notice| format!("{} {text}", notice.text),
    ))
}

/// The key a `POST /v1/keys` answer made, with its snippets for `base`.
fn created_key(answer: &ApiAnswer, base: &Base) -> CreatedKey {
    let scopes: ApiScopes = answer
        .body
        .get("scopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|scope| scope.as_str()?.parse().ok())
        .collect();
    let key = answer.text("key");
    let call = Call::of(scopes);
    let (snippets, why_none) = match base {
        Base::Known(base) => (
            snippets(base, &key, call),
            "There is no example request for these scopes alone.",
        ),
        Base::Unknown | Base::Unusable => (
            None,
            "Set POLYZING_PUBLIC_URL to the address you reach PolyZing at to see ready-to-run \
             curl, Python and TypeScript snippets.",
        ),
    };
    CreatedKey {
        key,
        scopes: scopes.to_string(),
        snippets,
        why_none,
    }
}

/// The notice for a key just made: `done`, or an error when `POLYZING_PUBLIC_URL` is unusable.
fn key_notice(base: &Base, done: String, failed: bool) -> Notice {
    match (base, failed) {
        (Base::Unusable, _) => Notice::error(format!("{done} {UNUSABLE_PUBLIC_URL}")),
        (_, true) => Notice::error(done),
        (_, false) => Notice::ok(done),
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
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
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
    let base = snippet_base(
        &ctx.settings,
        &headers,
        peer.map(|Extension(ConnectInfo(at))| at),
    );
    let created = if key.is_success() {
        Some(created_key(&key, &base))
    } else {
        failed = true;
        said.push(key.refusal("Its key was not made")?.0.text);
        None
    };
    if input.default_rule.is_some() {
        // Once a key is made nothing may stop the page: it holds the key's only copy.
        let (text, rule_failed) = default_rule(&ctx, &headers, source, &source_name)
            .await
            .unwrap_or_else(|_| {
                let text = "The rule was not created: PolyZing could not finish the request.";
                (text.to_owned(), true)
            });
        failed |= rule_failed;
        said.push(text);
    }
    let base = if created.is_some() {
        base
    } else {
        Base::Unknown
    };
    let notice = key_notice(&base, said.join(" "), failed);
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
    form: Result<Form<NoFields>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let source: SourceId = id
        .parse()
        .map_err(|_| Stop::from(about_blank(StatusCode::NOT_FOUND, None)))?;
    let Form(NoFields {}) = form.map_err(|_| unreadable_form())?;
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

/// An alert `event` raised, if a rule matched it: found by its fact, `evt:<event id>`, in the
/// tenant, however many alerts committed since.
async fn alert_of<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    event: EventId,
) -> Result<Option<AlertId>, Stop> {
    let found = ctx
        .store
        .alerts_for_facts(&[FactKey::event(event)])
        .await
        .map_err(store_failure)?;
    Ok(found
        .iter()
        .find(|alert| alert.tenant == tenant)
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
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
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
        let base = snippet_base(
            &ctx.settings,
            &headers,
            peer.map(|Extension(ConnectInfo(at))| at),
        );
        Shown {
            notice: Some(key_notice(&base, "Created the key.".to_owned(), false)),
            created: Some(created_key(&answer, &base)),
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
    form: Result<Form<NoFields>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let uri = api_path::<ApiKeyId>("/v1/keys", &id)?;
    let Form(NoFields {}) = form.map_err(|_| unreadable_form())?;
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;

    use axum::http::header::HOST;
    use axum::http::{HeaderName, HeaderValue};

    use super::*;

    const KEY: &str = "pzk_KEYID_secret-part";

    const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50_000);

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

    fn known(base: &str) -> Base {
        Base::Known(base.to_owned())
    }

    #[test]
    fn the_public_url_wins_and_an_unusable_one_is_never_replaced() {
        let local = headers(&[
            (ORIGIN, "http://localhost:18080"),
            (HOST, "localhost:18080"),
        ]);
        let public = settings(Some("https://alerts.example/pz/"));
        assert_eq!(
            snippet_base(&public, &local, Some(LOCAL)),
            known("https://alerts.example/pz")
        );
        assert_eq!(
            snippet_base(&public, &HeaderMap::new(), None),
            known("https://alerts.example/pz")
        );
        for unusable in [
            "https://alerts.example/it's",
            "https://alerts.example/?x=1",
            "https://u:p@alerts.example",
        ] {
            let settings = settings(Some(unusable));
            assert_eq!(
                snippet_base(&settings, &local, Some(LOCAL)),
                Base::Unusable,
                "{unusable}"
            );
        }
    }

    #[test]
    fn without_a_public_url_only_direct_loopback_access_names_an_address() {
        let none = settings(None);
        let local = headers(&[
            (ORIGIN, "http://localhost:18080"),
            (HOST, "localhost:18080"),
        ]);
        assert_eq!(
            snippet_base(&none, &local, Some(LOCAL)),
            known("http://localhost:18080")
        );
        let v6 = headers(&[(ORIGIN, "http://[::1]:18090"), (HOST, "[::1]:18090")]);
        let v6_peer = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1);
        assert_eq!(
            snippet_base(&none, &v6, Some(v6_peer)),
            known("http://[::1]:18090")
        );
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 1);
        assert_eq!(
            snippet_base(&none, &local, Some(mapped)),
            known("http://localhost:18080")
        );

        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 1);
        let cases = [
            (
                "a remote peer, the Host rewritten by a proxy",
                local.clone(),
                Some(remote),
            ),
            ("no peer known", local.clone(), None),
            (
                "an origin that is not the Host",
                headers(&[(ORIGIN, "http://localhost:18080"), (HOST, "localhost:1")]),
                Some(LOCAL),
            ),
            (
                "a host that is not loopback",
                headers(&[
                    (ORIGIN, "http://alerts.lan:18080"),
                    (HOST, "alerts.lan:18080"),
                ]),
                Some(LOCAL),
            ),
            (
                "no origin",
                headers(&[
                    (HOST, "localhost:18080"),
                    (HeaderName::from_static("sec-fetch-site"), "same-origin"),
                ]),
                Some(LOCAL),
            ),
            (
                "a null origin",
                headers(&[(ORIGIN, "null"), (HOST, "localhost:18080")]),
                Some(LOCAL),
            ),
            (
                "https on loopback",
                headers(&[
                    (ORIGIN, "https://localhost:18080"),
                    (HOST, "localhost:18080"),
                ]),
                Some(LOCAL),
            ),
        ];
        for (case, headers, peer) in cases {
            assert_eq!(snippet_base(&none, &headers, peer), Base::Unknown, "{case}");
        }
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
    fn a_key_gets_only_the_snippets_its_scopes_allow() {
        let write_rules = ApiScopes::empty().with(ApiScope::RulesWrite);
        assert_eq!(Call::of(write_rules), Call::None);
        assert!(snippets("http://h", KEY, Call::None).is_none());
        let read_rules = write_rules.with(ApiScope::RulesRead);
        assert_eq!(Call::of(read_rules), Call::Read("/v1/rules"));
        assert_eq!(Call::of(ApiScopes::empty()), Call::None);
    }

    #[test]
    fn snippets_hold_the_base_and_the_key_and_nothing_else_secret() {
        for call in [Call::Ingest, Call::Read("/v1/alerts?limit=10")] {
            let snippets = snippets("https://alerts.example", KEY, call).unwrap();
            for text in [&snippets.curl, &snippets.python, &snippets.typescript] {
                assert!(text.contains("https://alerts.example/v1/"), "{text}");
                assert_eq!(text.matches(KEY).count(), 1, "{text}");
                assert!(text.contains("Bearer "), "{text}");
            }
        }
        let ingest = snippets("http://h", KEY, Call::Ingest).unwrap();
        assert!(
            ingest
                .curl
                .contains(r#"-d '{"kind":"app.deploy","title":"Deployed","severity":"info"}'"#)
        );
        assert!(ingest.python.contains("timeout=10"));
        assert!(ingest.typescript.contains("AbortSignal.timeout(10_000)"));
    }

    #[test]
    fn no_snippet_sends_the_key_on_after_a_redirect() {
        for call in [Call::Ingest, Call::Read("/v1/alerts?limit=10")] {
            let snippet = snippets("http://h", KEY, call).unwrap();
            assert!(!snippet.curl.contains(" -L"), "{}", snippet.curl);
            assert!(
                snippet.python.contains(&format!(
                    "add_unredirected_header(\"Authorization\", \"Bearer {KEY}\")"
                )),
                "{}",
                snippet.python
            );
            assert!(
                !snippet.python.contains("\"Authorization\":"),
                "{}",
                snippet.python
            );
            assert!(
                snippet.typescript.contains("redirect: \"error\""),
                "{}",
                snippet.typescript
            );
        }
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
