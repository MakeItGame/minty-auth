//! The HTML page and its static assets, compiled into the binary so nothing
//! is loaded from anywhere else.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};

use crate::AppState;

/// The page template. `{{name}}`, `{{name_upper}}`, `{{wordmark}}`,
/// `{{origin}}` and `{{contact}}` are filled in once at start-up by
/// [`render_index`].
pub const INDEX_HTML: &str = include_str!("../assets/index.html");

/// The name shown when the operator doesn't set `NULLSIGN_DISPLAY_NAME`.
pub const DEFAULT_DISPLAY_NAME: &str = "Nullsign";

/// How site owners can reach the operator to have their site added, set with
/// `NULLSIGN_CONTACT`. Shown as a plain link in the footer: nothing is
/// loaded from it and nothing about visitors is sent anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// `mailto:...` or an `https://` URL.
    pub href: String,
    /// What the link says: the address, or the URL without `https://`.
    pub text: String,
}

impl Contact {
    /// Reads `NULLSIGN_CONTACT`: an email address or an `https://` URL.
    /// Blank means no contact line is shown.
    pub fn parse(raw: &str) -> Result<Option<Self>, String> {
        const HELP: &str = "NULLSIGN_CONTACT must be an email address like \
                            admin@example.com or an https:// URL, up to 200 characters";
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        if raw.chars().count() > 200 || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(HELP.to_string());
        }
        if let Some(rest) = raw.strip_prefix("https://") {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            if host.is_empty() || host.contains('@') {
                return Err(HELP.to_string());
            }
            return Ok(Some(Self {
                href: raw.to_string(),
                text: rest.trim_end_matches('/').to_string(),
            }));
        }
        let address = raw.strip_prefix("mailto:").unwrap_or(raw);
        let valid = match address.split_once('@') {
            Some((local, domain)) => {
                !local.is_empty()
                    && !domain.contains('@')
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && !address.contains(['?', '/', ':', '<', '>', '"'])
            }
            None => false,
        };
        if !valid {
            return Err(HELP.to_string());
        }
        Ok(Some(Self {
            href: format!("mailto:{address}"),
            text: address.to_string(),
        }))
    }
}

/// The footer line asking site owners to get in touch, or nothing.
fn contact_html(contact: Option<&Contact>) -> String {
    match contact {
        Some(contact) => format!(
            "<span>Want this sign-in on your site? \
             <a href=\"{}\" rel=\"noreferrer\">{}</a></span>\n  \
             <span class=\"foot-sep\" aria-hidden=\"true\">·</span>\n  ",
            escape(&contact.href),
            escape(&contact.text)
        ),
        None => String::new(),
    }
}

/// Fills the page template with the display name the operator chose and the
/// origin passkeys are bound to (the page sends visitors there if they opened
/// it at any other address, where passkeys can't work), plus the operator's
/// contact line when one is set.
pub fn render_index(display_name: &str, origin: &str, contact: Option<&Contact>) -> String {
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
        .replace("{{contact}}", &contact_html(contact))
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

#[cfg(test)]
mod tests {
    use super::Contact;

    #[test]
    fn contact_accepts_email_and_https() {
        assert_eq!(Contact::parse("  ").unwrap(), None);
        let email = Contact::parse("ops@example.com").unwrap().unwrap();
        assert_eq!(email.href, "mailto:ops@example.com");
        assert_eq!(email.text, "ops@example.com");
        let mailto = Contact::parse("mailto:ops@example.com").unwrap().unwrap();
        assert_eq!(mailto, email);
        let url = Contact::parse("https://example.com/contact/")
            .unwrap()
            .unwrap();
        assert_eq!(url.href, "https://example.com/contact/");
        assert_eq!(url.text, "example.com/contact");
    }

    #[test]
    fn contact_rejects_anything_else() {
        for bad in [
            "javascript:alert(1)",
            "http://example.com",
            "https://",
            "https://user@example.com",
            "not an address",
            "ops@localhost",
            "@example.com",
            "ops@example.com?subject=hi",
            "a@b@example.com",
        ] {
            assert!(Contact::parse(bad).is_err(), "{bad} should be rejected");
        }
    }
}
