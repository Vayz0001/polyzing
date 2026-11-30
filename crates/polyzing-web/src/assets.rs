//! Embedded assets (htmx and its SSE extension, vendored with recorded sha256) served under
//! hashed long-cache names (A §9).
//!
//! A name is `<file>.<first 16 hex of the sha256>.<extension>`, so a changed file gets a new URL
//! and every URL can be cached for good. `assets/SOURCES.md` records where the vendored files
//! come from; tests check the names and hashes against the bytes, SOURCES.md and
//! `templates/base.html`. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::problem::about_blank;

/// One embedded file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asset {
    /// The hashed file name it is served under.
    pub name: &'static str,
    /// The sha256 of [`Self::body`], in lowercase hex.
    pub sha256: &'static str,
    /// Its `Content-Type`.
    pub content_type: &'static str,
    /// The file.
    pub body: &'static [u8],
}

impl Asset {
    /// The URL path it is served at.
    #[must_use]
    pub fn url(&self) -> String {
        format!("/assets/{}", self.name)
    }
}

/// `Content-Type` of scripts.
const JAVASCRIPT: &str = "text/javascript; charset=utf-8";

/// Every embedded asset: htmx, its SSE extension and the stylesheet.
pub const ASSETS: [Asset; 3] = [
    Asset {
        name: "htmx-2.0.11.30612ca7e3d3baf4.js",
        sha256: "30612ca7e3d3baf407481f1798281c4481dcb93390a9722d328ce07290250426",
        content_type: JAVASCRIPT,
        body: include_bytes!("../assets/htmx-2.0.11.js"),
    },
    Asset {
        name: "htmx-ext-sse-2.2.4.3b5992a541619bab.js",
        sha256: "3b5992a541619babefc4c169505af474df5c3039da51e59b96ccf9241ecd61d2",
        content_type: JAVASCRIPT,
        body: include_bytes!("../assets/htmx-ext-sse-2.2.4.js"),
    },
    Asset {
        name: "app.bce5292285e428b1.css",
        sha256: "bce5292285e428b16bca6b166a4c1d88fad717e08a221d0459ac7eb5e9d36b70",
        content_type: "text/css; charset=utf-8",
        body: include_bytes!("../assets/app.css"),
    },
];

/// A hashed name never changes content, so browsers may keep it for a year without asking.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// This module's route: `GET /assets/{file}`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/assets/{file}", get(asset))
}

/// The asset named `file`: 404 for a well-formed name that is not embedded, such as one from an
/// earlier build, and 400 for anything that is not an asset name.
async fn asset(Path(file): Path<String>) -> Response {
    if let Some(asset) = ASSETS.iter().find(|asset| asset.name == file) {
        return (
            [
                (CONTENT_TYPE, asset.content_type),
                (CACHE_CONTROL, IMMUTABLE),
            ],
            asset.body,
        )
            .into_response();
    }
    if is_asset_name(&file) {
        about_blank(StatusCode::NOT_FOUND, Some("No asset has this name."))
    } else {
        about_blank(StatusCode::BAD_REQUEST, Some("This is not an asset name."))
    }
}

/// Whether `file` has the shape of a hashed asset name: a stem of lowercase letters, digits,
/// dots and hyphens, 16 lowercase hex digits, and `js` or `css`.
fn is_asset_name(file: &str) -> bool {
    let mut parts = file.rsplitn(3, '.');
    let (Some(extension), Some(hash), Some(stem)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let stem_ok = stem.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    let hash_ok = hash.len() == 16
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    stem_ok && hash_ok && ["js", "css"].contains(&extension)
}
