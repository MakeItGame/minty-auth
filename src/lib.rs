//! Nullsign: passkey-only single sign-on that collects no metadata.
//!
//! This crate serves the OpenID Connect provider, the sign-up, sign-in and
//! account pages, and the JSON API behind them. There are no cookies.
//! Pending passkey ceremonies, login codes, access tokens and the short
//! account-page grant live in memory only.

pub mod admin;
pub mod db;
pub mod keys;
pub mod memstore;
pub mod sites;
pub mod webauthn;

mod api;
mod oidc;
mod pages;
pub use pages::{Contact, DEFAULT_DISPLAY_NAME};

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod oidc_tests;
#[cfg(test)]
mod testauth;

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
};
use sqlx::PgPool;

use keys::Keys;
use memstore::Expiring;
use oidc::{AccessGrant, AuthRequest, CodeGrant};
use webauthn::RelyingParty;

/// How long a passkey challenge stays valid.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// How long the account page may act after a passkey sign-in, without asking
/// for the passkey again. The grant lives only in server memory and in the
/// open browser tab: it is never a cookie and is gone on reload.
pub const GRANT_TTL: Duration = Duration::from_secs(600);
/// How long a login code may be exchanged at the token endpoint.
pub const CODE_TTL: Duration = Duration::from_secs(60);
/// How long an access token works at UserInfo.
pub const ACCESS_TOKEN_TTL: Duration = Duration::from_secs(oidc::TOKEN_TTL_SECS);
const MAX_PENDING: usize = 10_000;
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Settings read from the environment at start-up.
#[derive(Debug, Clone)]
pub struct Config {
    /// WebAuthn RP ID, a bare host such as `auth.example.com`.
    pub rp_id: String,
    /// The origin pages are served from, such as `https://auth.example.com`.
    pub origin: String,
    /// The OpenID Connect issuer, normally the same as `origin`.
    pub issuer: String,
    /// The name shown on pages and in passkey prompts.
    pub display_name: String,
    /// How site owners can ask to have their site added, shown in the footer.
    pub contact: Option<pages::Contact>,
}

/// What a pending passkey ceremony is for.
#[derive(Debug, Clone)]
pub(crate) enum Ceremony {
    SignUp {
        user_handle: [u8; 32],
    },
    AddPasskey {
        user_handle: [u8; 32],
    },
    SignIn,
    /// Signing in to a site.
    AuthorizeSignIn(Box<AuthRequest>),
    /// Creating an account while signing in to a site.
    AuthorizeSignUp {
        user_handle: [u8; 32],
        request: Box<AuthRequest>,
    },
}

/// Permission for the account page to manage one account's passkeys.
#[derive(Debug, Clone)]
pub(crate) struct Grant {
    pub user_handle: [u8; 32],
}

pub struct AppState {
    pub(crate) db: PgPool,
    pub(crate) rp: RelyingParty,
    pub(crate) ceremonies: Expiring<Ceremony>,
    pub(crate) grants: Expiring<Grant>,
    pub(crate) issuer: String,
    pub(crate) keys: Keys,
    /// Login codes, keyed by the SHA-256 of the code.
    pub(crate) codes: Expiring<CodeGrant>,
    /// Access tokens, keyed by the SHA-256 of the token.
    pub(crate) access_tokens: Expiring<AccessGrant>,
    /// The name shown on pages and in passkey prompts.
    pub(crate) display_name: String,
    /// The page, filled in with `display_name` once at start-up.
    pub(crate) index_html: String,
}

impl AppState {
    pub fn new(db: PgPool, config: &Config, keys: Keys) -> Self {
        Self {
            db,
            rp: RelyingParty::new(&config.rp_id, &config.origin),
            ceremonies: Expiring::new(CHALLENGE_TTL, MAX_PENDING),
            grants: Expiring::new(GRANT_TTL, MAX_PENDING),
            issuer: config.issuer.trim_end_matches('/').to_string(),
            keys,
            codes: Expiring::new(CODE_TTL, MAX_PENDING),
            access_tokens: Expiring::new(ACCESS_TOKEN_TTL, MAX_PENDING),
            display_name: config.display_name.clone(),
            index_html: pages::render_index(
                &config.display_name,
                config.origin.trim_end_matches('/'),
                config.contact.as_ref(),
            ),
        }
    }
}

/// Logs one event. Only the event name and outcome are ever logged: never a
/// user handle, credential ID, address or header.
pub(crate) fn log_event(event: &str, outcome: &str) {
    println!("{event} {outcome}");
}

/// Builds the HTTP router for the service.
pub fn app(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/signup/start", post(api::signup_start))
        .route("/signup/finish", post(api::signup_finish))
        .route("/signin/start", post(api::signin_start))
        .route("/signin/finish", post(api::signin_finish))
        .route("/account/passkeys", get(api::list_passkeys))
        .route("/authorize/check", post(oidc::authorize_check))
        .route(
            "/authorize/signin/start",
            post(oidc::authorize_signin_start),
        )
        .route(
            "/authorize/signin/finish",
            post(oidc::authorize_signin_finish),
        )
        .route(
            "/authorize/signup/start",
            post(oidc::authorize_signup_start),
        )
        .route(
            "/authorize/signup/finish",
            post(oidc::authorize_signup_finish),
        )
        .route("/account/passkeys/start", post(api::add_passkey_start))
        .route("/account/passkeys/finish", post(api::add_passkey_finish))
        .route(
            "/account/passkeys/{id}",
            delete(api::remove_passkey).patch(api::rename_passkey),
        )
        .layer(middleware::from_fn(no_store));

    // Endpoints sites call, from their servers or their browser code.
    let public = Router::new()
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/jwks.json", get(oidc::jwks))
        .route("/token", post(oidc::token))
        .route("/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .layer(middleware::from_fn(oidc::cors));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(pages::index))
        .route("/signup", get(pages::index))
        .route("/account", get(pages::index))
        .route("/authorize", get(pages::index))
        .route("/static/{file}", get(pages::asset))
        .nest("/api", api)
        .merge(public)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

/// The Content Security Policy keeps every page self-contained: nothing is
/// loaded from anywhere else, and nothing can embed the pages.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let set = |headers: &mut axum::http::HeaderMap, name, value: &'static str| {
        headers.insert(name, HeaderValue::from_static(value));
    };
    set(headers, header::CONTENT_SECURITY_POLICY, CSP);
    set(headers, header::REFERRER_POLICY, "no-referrer");
    set(headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(headers, header::X_FRAME_OPTIONS, "DENY");
    set(
        headers,
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=31536000; includeSubDomains",
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    );
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    response
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, http::StatusCode};
    use tower::ServiceExt;

    pub(crate) fn offline_state() -> Arc<AppState> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let config = Config {
            rp_id: "auth.example.com".into(),
            origin: "https://auth.example.com".into(),
            issuer: "https://auth.example.com".into(),
            display_name: pages::DEFAULT_DISPLAY_NAME.into(),
            contact: None,
        };
        Arc::new(AppState::new(pool, &config, Keys::random()))
    }

    #[tokio::test]
    async fn healthz_returns_ok() {
        let response = app(offline_state())
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn pages_send_a_strict_csp_and_load_nothing_external() {
        for path in ["/", "/signup", "/account", "/authorize?client_id=x"] {
            let response = app(offline_state())
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(csp.starts_with("default-src 'self'"));
            assert!(!csp.contains("unsafe"));
        }
        for asset in pages::ASSETS {
            let text = String::from_utf8_lossy(asset.body);
            for banned in [
                "http://",
                "https://",
                "//cdn",
                "fonts.googleapis",
                "@import",
            ] {
                // The SVG namespace is the only absolute URL allowed.
                let cleaned = text.replace("http://www.w3.org/2000/svg", "");
                assert!(
                    !cleaned.contains(banned),
                    "{} references {banned}",
                    asset.name
                );
            }
        }
        let html = pages::render_index("Minty Auth", "https://auth.example.com", None);
        assert!(html.contains("MINTY<span class=\"brand-sep\">//</span>AUTH"));
        assert!(!html.contains("{{"), "every placeholder is filled");
        assert!(
            html.contains(r#"<script src="/static/app.js?v="#),
            "assets are cache-busted by content hash"
        );
        assert!(
            html.contains(r#"<meta name="service-origin" content="https://auth.example.com">"#),
            "the page knows the origin passkeys are bound to"
        );
        assert!(
            !html.contains("Want this sign-in"),
            "no contact line unless set"
        );
        let contact = pages::Contact::parse("ops@example.com").unwrap();
        let html = pages::render_index("Minty Auth", "https://auth.example.com", contact.as_ref());
        assert!(
            html.contains(
                r#"<a href="mailto:ops@example.com" rel="noreferrer">ops@example.com</a>"#
            )
        );
        assert!(!html.contains("{{"), "every placeholder is filled");
        let html = pages::render_index("<b>\"x\"</b>", "https://auth.example.com", None);
        assert!(!html.contains("<b>"), "the name is escaped");
        assert!(!html.contains("<script>"), "no inline scripts");
        assert!(!html.contains("style="), "no inline styles");
    }

    #[tokio::test]
    async fn account_api_needs_a_grant() {
        let response = app(offline_state())
            .oneshot(
                Request::get("/api/account/passkeys")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
