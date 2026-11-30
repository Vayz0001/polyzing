//! The login page (A §9): the password form once the Owner exists, and a pointer to the setup
//! link before. A browser with a live session goes straight to the inbox. A request with an
//! `Authorization` header is answered as an API-key request, without reading the cookie.
//! `POST /login` (`crate::auth`) renders this page again with what went wrong.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, LOCATION};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use polyzing_store::error::StoreError;

use crate::auth::{default_tenant, refuse_api_key};
use crate::ctx::{AppCtx, WebStore};
use crate::problem::about_blank;
use crate::session;

/// This module's route: `GET /login`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/login", get(show::<S>))
}

/// Whether the Owner exists, and so whether there is anything to log in to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoginState {
    /// The Owner exists: the form is shown.
    SetUp,
    /// Setup has not run: the page points at the setup link.
    NotSetUp,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage<'a> {
    state: LoginState,
    message: Option<&'a str>,
}

/// The login page with `status` and, when given, `message` saying what went wrong.
pub(crate) fn login_page(status: StatusCode, state: LoginState, message: Option<&str>) -> Response {
    page(status, &LoginPage { state, message })
}

/// `template` rendered as an HTML answer with `status`. Auth pages are never cached: they
/// answer for one browser's session, or carry the setup token.
pub(crate) fn page(status: StatusCode, template: &impl Template) -> Response {
    match template.render() {
        Ok(html) => (status, [(CACHE_CONTROL, "no-store")], Html(html)).into_response(),
        Err(error) => {
            tracing::error!(%error, "a page could not be rendered");
            about_blank(StatusCode::INTERNAL_SERVER_ERROR, None)
        }
    }
}

/// `GET /login`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, headers: HeaderMap) -> Response {
    if let Some(answer) = refuse_api_key(&ctx, &headers).await {
        return answer;
    }
    if let Some(token) = session::token_from(&headers) {
        match ctx.store.session(&token.hash(), ctx.clock.now()).await {
            Ok(Some(_)) => {
                return (
                    StatusCode::SEE_OTHER,
                    [(LOCATION, "/"), (CACHE_CONTROL, "no-store")],
                )
                    .into_response();
            }
            Ok(None) => {}
            Err(error) => return unavailable(&error),
        }
    }
    let state = match default_tenant(&*ctx.store).await {
        Ok(Some(tenant)) => match ctx.store.owner_credentials(tenant.id).await {
            Ok(Some(_)) => LoginState::SetUp,
            Ok(None) => LoginState::NotSetUp,
            Err(error) => return unavailable(&error),
        },
        Ok(None) => LoginState::NotSetUp,
        Err(error) => return unavailable(&error),
    };
    login_page(StatusCode::OK, state, None)
}

fn unavailable(error: &StoreError) -> Response {
    tracing::warn!(%error, "login page: the store could not be reached");
    login_page(
        StatusCode::SERVICE_UNAVAILABLE,
        LoginState::SetUp,
        Some("PolyZing cannot check logins right now. Try again shortly."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(state: LoginState, message: Option<&str>) -> String {
        LoginPage { state, message }.render().unwrap()
    }

    #[test]
    fn the_form_posts_the_password_to_login() {
        let html = render(LoginState::SetUp, None);
        assert!(
            html.contains("<form method=\"post\" action=\"/login\">"),
            "{html}"
        );
        assert!(
            html.contains("name=\"password\" type=\"password\""),
            "{html}"
        );
        assert!(!html.contains("role=\"alert\""));
    }

    #[test]
    fn before_setup_the_page_points_at_the_setup_link() {
        let html = render(LoginState::NotSetUp, None);
        assert!(!html.contains("<form"), "{html}");
        assert!(html.contains("polyzing admin setup-url"), "{html}");
    }

    #[test]
    fn messages_are_escaped() {
        let html = render(LoginState::SetUp, Some("<b>Wrong</b>"));
        assert!(html.contains("&#60;b&#62;Wrong&#60;/b&#62;"), "{html}");
    }
}
