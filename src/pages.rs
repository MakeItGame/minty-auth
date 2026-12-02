//! The HTML page and its static assets, compiled into the binary so nothing
//! is loaded from anywhere else.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};

use crate::AppState;

/// The page template. `{{name}}`, `{{name_upper}}`, `{{wordmark}}` and
/// `{{origin}}` are filled in once at start-up by [`render_index`].
pub const INDEX_HTML: &str = include_str!("../assets/index.html");

/// The name shown when the operator doesn't set `NULLSIGN_DISPLAY_NAME`.
pub const DEFAULT_DISPLAY_NAME: &str = "Nullsign";

/// Fills the page template with the display name the operator chose and the
/// origin passkeys are bound to (the page sends visitors there if they opened
/// it at any other address, where passkeys can't work).
pub fn render_index(display_name: &str, origin: &str) -> String {
    let name = escape(display_name);
    let upper = escape(&display_name.to_uppercase());
    // "Minty Auth" becomes MINTY//AUTH; the default becomes NULL//SIGN.
    let wordmark = if display_name == DEFAULT_DISPLAY_NAME {
        "NULL<span class=\"brand-sep\">//</span>SIGN".to_string()
    } else {
        upper.replacen(' ', "<span class=\"brand-sep\">//</span>", 1)
    };
    INDEX_HTML
        .replace("{{wordmark}}", &wordmark)
        .replace("{{name_upper}}", &upper)
        .replace("{{name}}", &name)
        .replace("{{origin}}", &escape(origin))
        .replace("/static/app.css", &versioned("app.css"))
        .replace("/static/app.js", &versioned("app.js"))
        .replace("/static/icon.svg", &versioned("icon.svg"))
}

/// `/static/<name>?v=<content hash>`. A new release changes the URL of every
/// asset it changed, so no browser or CDN (such as Cloudflare) can keep
/// serving an old copy of the script or styles after an update.
fn versioned(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let body = ASSETS
        .iter()
        .find(|asset| asset.name == name)
        .map(|asset| asset.body)
        .unwrap_or_default();
    let hash = Sha256::digest(body);
    let short: String = hash[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("/static/{name}?v={short}")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub struct Asset {
    pub name: &'static str,
    pub content_type: &'static str,
    pub body: &'static [u8],
}

pub const ASSETS: &[Asset] = &[
    Asset {
        name: "app.css",
        content_type: "text/css; charset=utf-8",
        body: include_bytes!("../assets/app.css"),
    },
    Asset {
        name: "app.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_bytes!("../assets/app.js"),
    },
    Asset {
        name: "icon.svg",
        content_type: "image/svg+xml",
        body: include_bytes!("../assets/icon.svg"),
    },
];

/// Every page path serves the same document; the script picks the view.
pub async fn index(State(state): State<Arc<AppState>>) -> Response {
    let mut response = Html(state.index_html.clone()).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

pub async fn asset(Path(file): Path<String>) -> Response {
    match ASSETS.iter().find(|a| a.name == file) {
        Some(asset) => (
            [
                (header::CONTENT_TYPE, asset.content_type),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            asset.body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
