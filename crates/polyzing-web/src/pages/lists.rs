//! The lists pages, with lists made from pasted wallets or market URLs (A §9).
//!
//! A list is made from text pasted into one box, a member per line: a wallet (`0x` and 40 hex
//! digits), a market (a condition id, or a `polymarket.com` market URL that the catalogue
//! resolves), a token id or a tag; anything after the first word of a line is the member's label.
//! Every line that does not parse is reported with a pointer (`/paste/<line>`, counting from 0)
//! and nothing is saved until all lines parse. Writes are htmx forms with the CSRF header (see
//! `rules`); the answer is the page again, 200 even for a refusal because htmx does not swap 4xx.

use std::collections::HashSet;

use askama::Template;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::http::header::HeaderName;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::future::join_all;
use polyzing_core::ids::{ListId, TenantId};
use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember, ListName, MemberLabel};
use polyzing_core::rules::compile::MAX_LIST_VALUES;
use polyzing_core::seams::{MarketSearchError, MarketSlug};
use polyzing_store::error::StoreError;
use polyzing_store::rules::StoredList;
use serde::Deserialize;
use url::Url;

use super::login::page;
use super::rules::{
    Applied, NoFields, Notice, PageReply, Stop, apply, limit_text, page_csrf, refusal_text,
    store_failure, unreadable_form,
};
use crate::api::lists::parse_item as api_parse_item;
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::about_blank;

/// Catalogue lookups in flight at once; the catalogue is a network service in milestone 2 and a
/// paste holds up to `MAX_LIST_VALUES` lines.
const LOOKUPS_AT_ONCE: usize = 8;

const HX_REDIRECT: HeaderName = HeaderName::from_static("hx-redirect");

/// This module's routes:
/// - `GET /lists`
/// - `GET /lists/{id}`
/// - `POST /lists`
/// - `POST /lists/{id}/members`
/// - `POST /lists/{id}/members/remove`
/// - `POST /lists/{id}/delete`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/lists", get(index::<S>).post(create::<S>))
        .route("/lists/{id}", get(detail::<S>))
        .route("/lists/{id}/members", post(add::<S>))
        .route("/lists/{id}/members/remove", post(remove::<S>))
        .route("/lists/{id}/delete", post(delete::<S>))
}

// --- Parsing pasted text -----------------------------------------------------------------------

/// A line that did not parse, where, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasteError {
    /// `/paste/<line>`, counting from 0, or `/paste` for the text as a whole.
    pub pointer: String,
    /// What is wrong, for the person who pasted it.
    pub detail: String,
}

/// A pasted line, read but not yet resolved.
#[derive(Debug, PartialEq, Eq)]
enum Pending {
    Ready(ListMember),
    /// A market URL: the catalogue turns its slug into a condition.
    Slug {
        line: usize,
        slug: MarketSlug,
        label: Option<MemberLabel>,
    },
}

fn line_error(line: usize, detail: impl std::fmt::Display) -> PasteError {
    PasteError {
        pointer: format!("/paste/{line}"),
        detail: format!("line {}: {detail}", line + 1),
    }
}

/// One member's text as an item of a `kind` list, or what was expected instead.
fn parse_item(kind: ListKind, text: &str) -> Result<ListItem, String> {
    api_parse_item(kind, text).ok_or_else(|| {
        let expected = match kind {
            ListKind::Wallets => "a wallet address (0x and 40 hex digits)",
            ListKind::Markets => {
                "a market condition id (0x and 64 hex digits) or a polymarket.com market URL"
            }
            ListKind::Tokens => "a token id",
            ListKind::Tags => "a tag",
        };
        format!("{text:?} is not {expected}")
    })
}

/// The market slug in a `polymarket.com` URL: the last path segment of `/event/...` or
/// `/market/...`.
fn slug_from_url(text: &str) -> Result<MarketSlug, String> {
    let with_scheme = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let url = Url::parse(&with_scheme).map_err(|_| format!("{text:?} is not a URL"))?;
    let on_polymarket = matches!(
        url.host_str(),
        Some("polymarket.com" | "www.polymarket.com")
    );
    if !on_polymarket || !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{text:?} is not a polymarket.com URL"));
    }
    let mut segments = url
        .path_segments()
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty());
    let section = segments.next();
    let slug = segments.next_back();
    match (section, slug) {
        (Some("event" | "market"), Some(slug)) => {
            MarketSlug::new(slug).map_err(|_| format!("{slug:?} is not a market slug"))
        }
        _ => Err(format!(
            "{text:?} is not a market URL (polymarket.com/event/...)"
        )),
    }
}

/// Reads `text`, a member a line, as members of a `kind` list. Blank lines and lines starting
/// with `#` are skipped. Every line that does not parse is an error; there is no partial result.
fn parse_paste(kind: ListKind, text: &str) -> Result<Vec<Pending>, Vec<PasteError>> {
    let mut pending = Vec::new();
    let mut errors = Vec::new();
    for (line, raw) in text.lines().enumerate() {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        if pending.len() + errors.len() >= MAX_LIST_VALUES {
            return Err(vec![PasteError {
                pointer: "/paste".to_owned(),
                detail: format!("at most {MAX_LIST_VALUES} members at once"),
            }]);
        }
        // A tag may hold spaces, so a tag line is the whole line and has no label.
        let (token, rest) = if kind == ListKind::Tags {
            (raw, "")
        } else {
            raw.split_once(char::is_whitespace)
                .map_or((raw, ""), |(token, rest)| (token, rest.trim()))
        };
        let label = if rest.is_empty() {
            Ok(None)
        } else {
            rest.parse::<MemberLabel>()
                .map(Some)
                .map_err(|error| line_error(line, format!("the label {rest:?}: {error}")))
        };
        let label = match label {
            Ok(label) => label,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let is_url = kind == ListKind::Markets
            && (token.contains("://") || token.contains("polymarket.com"));
        let read = if is_url {
            slug_from_url(token).map(|slug| Pending::Slug {
                line,
                slug,
                label: label.clone(),
            })
        } else {
            parse_item(kind, token).map(|item| Pending::Ready(ListMember { item, label }))
        };
        match read {
            Ok(read) => pending.push(read),
            Err(detail) => errors.push(line_error(line, detail)),
        }
    }
    if errors.is_empty() {
        Ok(pending)
    } else {
        Err(errors)
    }
}

/// Resolves market URLs through the catalogue and drops repeated members, keeping the first.
async fn resolve<S: WebStore>(
    ctx: &AppCtx<S>,
    pending: Vec<Pending>,
) -> Result<Vec<ListMember>, Vec<PasteError>> {
    // Waves of at most LOOKUPS_AT_ONCE, so the catalogue is never asked 500 things at once.
    let mut lookups = Vec::with_capacity(pending.len());
    for wave in pending.chunks(LOOKUPS_AT_ONCE) {
        let answers = join_all(wave.iter().map(|entry| async move {
            match entry {
                Pending::Ready(_) => None,
                Pending::Slug { slug, .. } => Some(ctx.market_search.by_slug(slug).await),
            }
        }))
        .await;
        lookups.extend(answers);
    }
    let mut members = Vec::new();
    let mut errors = Vec::new();
    for (entry, lookup) in pending.into_iter().zip(lookups) {
        match (entry, lookup) {
            (Pending::Ready(member), _) => members.push(member),
            (Pending::Slug { label, .. }, Some(Ok(Some(hit)))) => members.push(ListMember {
                item: ListItem::Market(hit.condition_id),
                label,
            }),
            (Pending::Slug { line, slug, .. }, Some(Ok(None))) => errors.push(line_error(
                line,
                format!("no market has the slug {}", slug.as_str()),
            )),
            (Pending::Slug { line, .. }, Some(Err(MarketSearchError::NotConfigured))) => {
                errors.push(line_error(
                    line,
                    "market URLs need the market catalogue, which is not running; paste the condition id instead",
                ));
            }
            (Pending::Slug { line, .. }, Some(Err(MarketSearchError::Unavailable))) => {
                errors.push(line_error(
                    line,
                    "the market catalogue is unavailable; try again shortly",
                ));
            }
            (Pending::Slug { line, .. }, None) => {
                errors.push(line_error(line, "the market could not be looked up"));
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut seen = HashSet::new();
    members.retain(|member| seen.insert(member.item.clone()));
    Ok(members)
}

/// Pasted text read and resolved for a `kind` list.
async fn members_from_paste<S: WebStore>(
    ctx: &AppCtx<S>,
    kind: ListKind,
    text: &str,
) -> Result<Vec<ListMember>, Vec<PasteError>> {
    resolve(ctx, parse_paste(kind, text)?).await
}

// --- Pages -------------------------------------------------------------------------------------

struct ListRow {
    id: String,
    name: String,
    kind: &'static str,
    members: usize,
}

struct MemberRow {
    text: String,
    label: Option<String>,
    wallet_page: bool,
}

struct ListDetail {
    id: String,
    name: String,
    kind: &'static str,
    members: Vec<MemberRow>,
}

/// What was typed into the create form, shown again beside its errors.
#[derive(Default)]
struct CreateForm {
    name: String,
    kind: String,
    paste: String,
    errors: Vec<PasteError>,
}

struct IndexView {
    lists: Vec<ListRow>,
    form: CreateForm,
}

struct DetailView {
    list: ListDetail,
    paste: String,
    errors: Vec<PasteError>,
}

enum View {
    Index(IndexView),
    Detail(DetailView),
}

#[derive(Template)]
#[template(path = "lists.html")]
struct ListsPage {
    csrf: String,
    notice: Option<Notice>,
    view: View,
}

fn item_text(item: &ListItem) -> String {
    match item {
        ListItem::Wallet(wallet) => wallet.to_string(),
        ListItem::Market(condition) => condition.to_string(),
        ListItem::Token(token) => token.to_string(),
        ListItem::Tag(tag) => tag.to_string(),
    }
}

fn detail_of(list: &StoredList) -> ListDetail {
    ListDetail {
        id: list.id.to_string(),
        name: list.body.name.to_string(),
        kind: list.body.kind.as_str(),
        members: list
            .members
            .iter()
            .map(|member| MemberRow {
                text: item_text(&member.item),
                label: member.label.as_ref().map(ToString::to_string),
                wallet_page: matches!(member.item, ListItem::Wallet(_)),
            })
            .collect(),
    }
}

async fn index_page<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    form: CreateForm,
    notice: Option<Notice>,
) -> PageReply {
    let lists = ctx.store.lists(tenant).await.map_err(store_failure)?;
    let lists = lists
        .iter()
        .map(|list| ListRow {
            id: list.id.to_string(),
            name: list.body.name.to_string(),
            kind: list.body.kind.as_str(),
            members: list.members.len(),
        })
        .collect();
    let view = View::Index(IndexView { lists, form });
    Ok(page(StatusCode::OK, &ListsPage { csrf, notice, view }))
}

fn detail_page(
    csrf: String,
    list: &StoredList,
    paste: String,
    errors: Vec<PasteError>,
    notice: Option<Notice>,
) -> Response {
    let view = View::Detail(DetailView {
        list: detail_of(list),
        paste,
        errors,
    });
    page(StatusCode::OK, &ListsPage { csrf, notice, view })
}

fn not_found() -> Stop {
    about_blank(StatusCode::NOT_FOUND, None).into()
}

async fn stored_list<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: &str,
) -> Result<StoredList, Stop> {
    let id: ListId = id.parse().map_err(|_| not_found())?;
    ctx.store
        .list(tenant, id)
        .await
        .map_err(store_failure)?
        .ok_or_else(not_found)
}

/// `GET /lists`.
async fn index<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    index_page(&ctx, principal.tenant(), csrf, CreateForm::default(), None).await
}

/// `GET /lists/{id}`.
async fn detail<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let list = stored_list(&ctx, principal.tenant(), &id).await?;
    Ok(detail_page(csrf, &list, String::new(), Vec::new(), None))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateIn {
    name: String,
    kind: String,
    #[serde(default)]
    paste: String,
}

fn kind_named(text: &str) -> Option<ListKind> {
    [
        ListKind::Wallets,
        ListKind::Markets,
        ListKind::Tokens,
        ListKind::Tags,
    ]
    .into_iter()
    .find(|kind| kind.as_str() == text)
}

fn bad_form() -> Stop {
    unreadable_form()
}

/// `POST /lists`: creates the list with the pasted members, or answers with every line that
/// did not parse and saves nothing.
async fn create<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    form: Result<Form<CreateIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let Form(input) = form.map_err(|_| bad_form())?;
    let mut errors = Vec::new();
    let name = input.name.trim().parse::<ListName>().map_err(|error| {
        errors.push(PasteError {
            pointer: "/name".to_owned(),
            detail: format!("the name {error}"),
        });
    });
    let kind = kind_named(&input.kind).ok_or_else(|| {
        errors.push(PasteError {
            pointer: "/kind".to_owned(),
            detail: "choose wallets, markets, tokens or tags".to_owned(),
        });
    });
    let members = match &kind {
        Ok(kind) => members_from_paste(&ctx, *kind, &input.paste).await,
        Err(()) => Ok(Vec::new()),
    };
    let members = members.unwrap_or_else(|paste_errors| {
        errors.extend(paste_errors);
        Vec::new()
    });
    let (Ok(name), Ok(kind), true) = (name, kind, errors.is_empty()) else {
        let form = CreateForm {
            name: input.name,
            kind: input.kind,
            paste: input.paste,
            errors,
        };
        return index_page(&ctx, tenant, csrf, form, None).await;
    };
    // Creating the list and adding its members are two writes: the store has no call that does
    // both. A crash between them leaves an empty list with the chosen name, which the person can
    // fill or delete; a failed add is undone below.
    let now = ctx.clock.now();
    let body = ListBody { name, kind };
    let created = ctx.store.create_list(tenant, &body, now).await;
    let (id, mut revision) = match created {
        Ok(created) => created,
        Err(error) => return create_refused(&ctx, tenant, csrf, input, error).await,
    };
    if !members.is_empty() {
        let limits = ctx.entitlements.limits(tenant);
        match ctx
            .store
            .add_members(tenant, id, &members, &limits, now)
            .await
        {
            Ok(added) => revision = added,
            Err(StoreError::Limit(exceeded)) => {
                // Nothing of the paste is kept: an empty list the person did not ask for would
                // be left behind.
                ctx.store
                    .delete_list(tenant, id, now)
                    .await
                    .map_err(store_failure)?;
                let form = CreateForm {
                    name: input.name,
                    kind: input.kind,
                    paste: input.paste,
                    errors: vec![PasteError {
                        pointer: "/paste".to_owned(),
                        detail: limit_text(exceeded),
                    }],
                };
                return index_page(&ctx, tenant, csrf, form, None).await;
            }
            Err(error) => {
                ctx.store
                    .delete_list(tenant, id, now)
                    .await
                    .map_err(store_failure)?;
                return create_refused(&ctx, tenant, csrf, input, error).await;
            }
        }
    }
    match apply(&ctx, tenant, revision).await {
        Applied::Active => Ok(redirect(&format!("/lists/{id}"))),
        applied => {
            // A redirect would drop what is true: the list exists but is not in effect.
            let list = stored_list(&ctx, tenant, &id.to_string()).await?;
            let notice = applied.notice("");
            Ok(detail_page(
                csrf,
                &list,
                String::new(),
                Vec::new(),
                Some(notice),
            ))
        }
    }
}

/// The create form again for a store refusal, or its problem status when it is not one a person
/// can act on.
async fn create_refused<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    input: CreateIn,
    error: StoreError,
) -> PageReply {
    let Some(text) = refusal_text(&error) else {
        return Err(store_failure(error));
    };
    let form = CreateForm {
        name: input.name,
        kind: input.kind,
        paste: input.paste,
        errors: Vec::new(),
    };
    index_page(ctx, tenant, csrf, form, Some(Notice::error(text))).await
}

/// An htmx redirect: the browser loads `to` as a page.
fn redirect(to: &str) -> Response {
    match to.parse::<axum::http::HeaderValue>() {
        Ok(value) => ([(HX_REDIRECT, value)], StatusCode::OK).into_response(),
        Err(_) => about_blank(StatusCode::INTERNAL_SERVER_ERROR, None),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasteIn {
    #[serde(default)]
    paste: String,
}

/// `POST /lists/{id}/members`: adds the pasted members.
async fn add<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    form: Result<Form<PasteIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let list = stored_list(&ctx, tenant, &id).await?;
    let Form(input) = form.map_err(|_| bad_form())?;
    let members = match members_from_paste(&ctx, list.body.kind, &input.paste).await {
        Ok(members) if members.is_empty() => {
            let notice = Notice::error("Paste at least one member.");
            return Ok(detail_page(
                csrf,
                &list,
                input.paste,
                Vec::new(),
                Some(notice),
            ));
        }
        Ok(members) => members,
        Err(errors) => return Ok(detail_page(csrf, &list, input.paste, errors, None)),
    };
    let limits = ctx.entitlements.limits(tenant);
    let added = ctx
        .store
        .add_members(tenant, list.id, &members, &limits, ctx.clock.now())
        .await;
    let revision = match added {
        Ok(revision) => revision,
        Err(error) => match refusal_text(&error) {
            Some(text) => {
                let notice = Notice::error(text);
                return Ok(detail_page(
                    csrf,
                    &list,
                    input.paste,
                    Vec::new(),
                    Some(notice),
                ));
            }
            None => return Err(store_failure(error)),
        },
    };
    let applied = apply(&ctx, tenant, revision).await;
    let after = stored_list(&ctx, tenant, &id).await?;
    // Pasted members already on the list add no row; count what is new.
    let new = after.members.len().saturating_sub(list.members.len());
    let done = if new == 0 {
        "Nothing new: those members were already on the list.".to_owned()
    } else {
        format!("Added {new} new member(s).")
    };
    let list = after;
    let notice = applied.notice(done);
    Ok(detail_page(
        csrf,
        &list,
        String::new(),
        Vec::new(),
        Some(notice),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberIn {
    member: String,
}

/// `POST /lists/{id}/members/remove`: removes one member.
async fn remove<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    form: Result<Form<MemberIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let list = stored_list(&ctx, tenant, &id).await?;
    let Form(input) = form.map_err(|_| bad_form())?;
    let item = parse_item(list.body.kind, input.member.trim()).map_err(|_| bad_form())?;
    let member = ListMember { item, label: None };
    let removed = ctx
        .store
        .remove_members(tenant, list.id, &[member], ctx.clock.now())
        .await;
    let revision = match removed {
        Ok(revision) => revision,
        Err(error) => match refusal_text(&error) {
            Some(text) => {
                let notice = Notice::error(text);
                return Ok(detail_page(
                    csrf,
                    &list,
                    String::new(),
                    Vec::new(),
                    Some(notice),
                ));
            }
            None => return Err(store_failure(error)),
        },
    };
    let applied = apply(&ctx, tenant, revision).await;
    let list = stored_list(&ctx, tenant, &id).await?;
    Ok(detail_page(
        csrf,
        &list,
        String::new(),
        Vec::new(),
        Some(applied.notice("Removed.")),
    ))
}

/// `POST /lists/{id}/delete`: deletes the list unless a rule references it.
async fn delete<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    form: Result<Form<NoFields>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let list = stored_list(&ctx, tenant, &id).await?;
    let Form(NoFields {}) = form.map_err(|_| bad_form())?;
    match ctx
        .store
        .delete_list(tenant, list.id, ctx.clock.now())
        .await
    {
        Ok(revision) => match apply(&ctx, tenant, revision).await {
            Applied::Active => Ok(redirect("/lists")),
            applied => {
                let notice = applied.notice("");
                index_page(&ctx, tenant, csrf, CreateForm::default(), Some(notice)).await
            }
        },
        Err(StoreError::Conflict) => {
            let notice = Notice::error("A rule references this list; change the rule first.");
            Ok(detail_page(
                csrf,
                &list,
                String::new(),
                Vec::new(),
                Some(notice),
            ))
        }
        Err(error) => match refusal_text(&error) {
            Some(text) => {
                let notice = Notice::error(text);
                Ok(detail_page(
                    csrf,
                    &list,
                    String::new(),
                    Vec::new(),
                    Some(notice),
                ))
            }
            None => Err(store_failure(error)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WALLET: &str = "0x1111111111111111111111111111111111111111";

    fn condition() -> String {
        format!("0x{}", "ab".repeat(32))
    }

    fn ready(parsed: Vec<Pending>) -> Vec<ListMember> {
        parsed
            .into_iter()
            .map(|entry| match entry {
                Pending::Ready(member) => member,
                Pending::Slug { .. } => unreachable!("no URLs pasted"),
            })
            .collect()
    }

    #[test]
    fn wallets_parse_with_labels_and_skip_blank_and_comment_lines() {
        let text = format!("{WALLET} Whale A\n\n# note\n  0x{}  \n", "2".repeat(40));
        let members = ready(parse_paste(ListKind::Wallets, &text).unwrap());
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].label.as_ref().unwrap().as_str(), "Whale A");
        assert_eq!(members[1].label, None);
    }

    #[test]
    fn bad_lines_get_a_pointer_each_counting_from_zero() {
        let text = format!("{WALLET}\nnot-a-wallet\n\n0x123\n");
        let errors = parse_paste(ListKind::Wallets, &text).unwrap_err();
        let pointers: Vec<_> = errors.iter().map(|e| e.pointer.as_str()).collect();
        assert_eq!(pointers, ["/paste/1", "/paste/3"]);
        assert!(errors[0].detail.starts_with("line 2:"), "{errors:?}");
    }

    #[test]
    fn a_label_that_is_too_long_is_an_error_at_its_line() {
        let text = format!("{WALLET} {}", "x".repeat(65));
        let errors = parse_paste(ListKind::Wallets, &text).unwrap_err();
        assert_eq!(errors[0].pointer, "/paste/0");
    }

    #[test]
    fn markets_take_condition_ids_and_market_urls() {
        let text = format!(
            "{}\nhttps://polymarket.com/event/will-it-rain?tid=1\nwww.polymarket.com/market/rain-tomorrow/ \n",
            condition()
        );
        let parsed = parse_paste(ListKind::Markets, &text).unwrap();
        assert!(matches!(parsed[0], Pending::Ready(_)));
        assert!(
            matches!(&parsed[1], Pending::Slug { line: 1, slug, .. } if slug.as_str() == "will-it-rain")
        );
        assert!(
            matches!(&parsed[2], Pending::Slug { line: 2, slug, .. } if slug.as_str() == "rain-tomorrow")
        );
    }

    #[test]
    fn the_last_segment_is_the_market_when_an_event_has_several() {
        let parsed = parse_paste(
            ListKind::Markets,
            "https://polymarket.com/event/election/winner-a",
        )
        .unwrap();
        assert!(matches!(&parsed[0], Pending::Slug { slug, .. } if slug.as_str() == "winner-a"));
    }

    #[test]
    fn other_sites_and_other_pages_are_not_market_urls() {
        for bad in [
            "https://example.com/event/x",
            "https://polymarket.com.evil.example/event/x",
            "https://polymarket.com/",
            "https://polymarket.com/profile/0x1",
            "https://polymarket.com/event/UPPER",
            "ftp://polymarket.com/event/x",
            "0x1234",
            "polymarket.com",
        ] {
            let errors = parse_paste(ListKind::Markets, bad).unwrap_err();
            assert_eq!(errors[0].pointer, "/paste/0", "{bad}");
        }
    }

    #[test]
    fn a_wallet_list_does_not_take_a_url() {
        assert!(parse_paste(ListKind::Wallets, "https://polymarket.com/event/x").is_err());
    }

    #[test]
    fn a_tag_line_is_the_whole_line() {
        let members = ready(parse_paste(ListKind::Tags, "us elections\nsports").unwrap());
        assert_eq!(item_text(&members[0].item), "us elections");
        assert_eq!(members[0].label, None);
    }

    #[test]
    fn nothing_pasted_is_no_members() {
        assert_eq!(parse_paste(ListKind::Wallets, " \n\n").unwrap(), Vec::new());
    }

    #[test]
    fn too_many_lines_are_refused_as_a_whole() {
        let text = (0..=MAX_LIST_VALUES)
            .map(|index| format!("tag{index}\n"))
            .collect::<String>();
        let errors = parse_paste(ListKind::Tags, &text).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].pointer, "/paste");
        let at_the_limit = (0..MAX_LIST_VALUES)
            .map(|i| format!("tag{i}\n"))
            .collect::<String>();
        assert!(parse_paste(ListKind::Tags, &at_the_limit).is_ok());
    }
}
