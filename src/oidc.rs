//! The OpenID Connect provider: discovery, keys, the authorization endpoint
//! (with its passkey page), the token endpoint and UserInfo.
//!
//! What a site gets is deliberately small: one ID token with a per-site
//! `sub`, and a 5-minute access token that only works at UserInfo, which
//! returns the same `sub`. There are no refresh tokens, no consent screen
//! and no Nullsign session: every sign-in asks for a passkey.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use percent_encoding::percent_decode_str;
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Url, form_urlencoded};

use crate::api::{
    ApiError, BAD_REQUEST, BUSY, creation_options, insert_error, parse, random_handle,
    request_options, verify_registration, verify_sign_in,
};
use crate::sites::{self, Site};
use crate::{AppState, Ceremony, db, log_event, webauthn};

type Shared = State<Arc<AppState>>;

/// ID tokens and access tokens live this long.
pub const TOKEN_TTL_SECS: u64 = 300;
/// The Authentication Context Class: phishing-resistant (OpenID EAP ACR).
pub const ACR: &str = "phr";
/// Authentication methods (RFC 8176): proof of possession of a key, with
/// user verification on the device making it multi-factor.
pub const AMR: [&str; 2] = ["pop", "mfa"];

const MAX_STATE: usize = 1024;
const MAX_NONCE: usize = 512;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

// ---------- discovery and keys ----------

pub async fn discovery(State(state): Shared) -> Json<Value> {
    let issuer = &state.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks.json"),
        "scopes_supported": ["openid"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr"],
        "acr_values_supported": [ACR],
        "prompt_values_supported": ["none", "login", "create"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
        "service_documentation": "https://github.com/MakeItGame/nullsign/blob/main/docs/connect-a-site.md",
        "op_policy_uri": "https://github.com/MakeItGame/nullsign/blob/main/PRIVACY.md",
    }))
}

pub async fn jwks(State(state): Shared) -> Json<Value> {
    Json(state.keys.jwks())
}

// ---------- authorization requests ----------

/// A checked authorization request, carried through the passkey ceremony.
#[derive(Debug, Clone)]
pub(crate) struct AuthRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub sector_id: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
}

/// Why an authorization request can't go ahead.
#[derive(Debug)]
pub(crate) enum Rejection {
    /// The site or redirect address can't be trusted, so the error is shown
    /// on the Nullsign page and the browser is not sent anywhere.
    Show(&'static str),
    /// The request is from a known site but is wrong: the browser goes back
    /// to the site with an OAuth error.
    Redirect(String),
}

impl From<sqlx::Error> for Rejection {
    fn from(_: sqlx::Error) -> Self {
        log_event("database", "error");
        Rejection::Show("database_unavailable")
    }
}

/// Builds the address that sends the browser back to the site.
fn back_to_site(
    issuer: &str,
    redirect_uri: &str,
    state: Option<&str>,
    params: &[(&str, &str)],
) -> String {
    // The redirect URI was checked against the registered list, so it parses.
    let mut url = Url::parse(redirect_uri).expect("registered redirect URIs are valid");
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in params {
            query.append_pair(name, value);
        }
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        // RFC 9207: tells the site which provider answered.
        query.append_pair("iss", issuer);
    }
    url.into()
}

fn error_redirect(
    issuer: &str,
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Rejection {
    Rejection::Redirect(back_to_site(
        issuer,
        redirect_uri,
        state,
        &[("error", error), ("error_description", description)],
    ))
}

/// The parts of a checked request the page needs.
pub(crate) struct Checked {
    pub request: AuthRequest,
    pub site: Site,
    pub prompt_create: bool,
}

/// Checks an authorization request from its query string.
pub(crate) async fn check_request(state: &AppState, query: &str) -> Result<Checked, Rejection> {
    let mut params: HashMap<String, String> = HashMap::new();
    let mut duplicated = false;
    for (name, value) in form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
        if params
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            duplicated = true;
        }
    }
    let get = |name: &str| {
        params
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    };

    // First make sure the site and its redirect address are known. Until
    // then, nothing may send the browser anywhere.
    let client_id = get("client_id").ok_or(Rejection::Show("unknown_site"))?;
    let site = sites::find(&state.db, client_id)
        .await?
        .ok_or(Rejection::Show("unknown_site"))?;
    let redirect_uri = get("redirect_uri").ok_or(Rejection::Show("bad_redirect_uri"))?;
    if !site.redirect_uris.iter().any(|r| r == redirect_uri) {
        return Err(Rejection::Show("bad_redirect_uri"));
    }

    let issuer = state.issuer.as_str();
    let site_state = get("state");
    // A state too long to echo back is dropped rather than truncated.
    let echo_state = site_state.filter(|s| s.len() <= MAX_STATE);
    let fail = |error: &str, description: &str| {
        error_redirect(issuer, redirect_uri, echo_state, error, description)
    };

    if duplicated {
        return Err(fail(
            "invalid_request",
            "a parameter was given more than once",
        ));
    }
    if site_state.is_some_and(|s| s.len() > MAX_STATE) {
        return Err(fail("invalid_request", "state is too long"));
    }
    if get("request").is_some() {
        return Err(fail(
            "request_not_supported",
            "request objects are not supported",
        ));
    }
    if get("request_uri").is_some() {
        return Err(fail(
            "request_uri_not_supported",
            "request_uri is not supported",
        ));
    }
    if get("response_type") != Some("code") {
        return Err(fail(
            "unsupported_response_type",
            "only response_type=code is supported",
        ));
    }
    if get("response_mode").is_some_and(|m| m != "query") {
        return Err(fail(
            "invalid_request",
            "only response_mode=query is supported",
        ));
    }
    let scope = get("scope").unwrap_or("");
    if !scope.split(' ').any(|s| s == "openid") {
        return Err(fail("invalid_scope", "the openid scope is required"));
    }
    if get("code_challenge_method") != Some("S256") {
        return Err(fail(
            "invalid_request",
            "PKCE is required: send code_challenge_method=S256",
        ));
    }
    let code_challenge = get("code_challenge").unwrap_or("");
    if code_challenge.len() != 43 || B64.decode(code_challenge).is_err() {
        return Err(fail(
            "invalid_request",
            "code_challenge must be the base64url SHA-256 of the code verifier",
        ));
    }
    let nonce = get("nonce");
    if nonce.is_some_and(|n| n.len() > MAX_NONCE) {
        return Err(fail("invalid_request", "nonce is too long"));
    }
    let prompts: Vec<&str> = get("prompt").unwrap_or("").split(' ').collect();
    if prompts.contains(&"none") {
        // There is no Nullsign session, so a silent sign-in is never possible.
        return Err(fail(
            "login_required",
            "Nullsign has no session: every sign-in needs a passkey",
        ));
    }

    Ok(Checked {
        request: AuthRequest {
            client_id: site.client_id.clone(),
            redirect_uri: redirect_uri.to_string(),
            sector_id: site.sector_id.clone(),
            state: site_state.map(str::to_string),
            nonce: nonce.map(str::to_string),
            code_challenge: code_challenge.to_string(),
        },
        prompt_create: prompts.contains(&"create"),
        site,
    })
}

#[derive(Deserialize)]
struct QueryJson {
    query: String,
}

fn rejection_response(rejection: Rejection) -> Response {
    match rejection {
        Rejection::Show(code) => {
            let status = if code == "database_unavailable" {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, Json(json!({ "error": code }))).into_response()
        }
        Rejection::Redirect(url) => Json(json!({ "redirect": url })).into_response(),
    }
}

fn redirect_host(uri: &str) -> String {
    Url::parse(uri)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| u.port().map_or(h.to_string(), |p| format!("{h}:{p}")))
        })
        .unwrap_or_default()
}

/// Called by the page when it opens: says which site is asking, or where to
/// send the browser if the request is wrong.
pub async fn authorize_check(State(state): Shared, body: Bytes) -> Response {
    let Ok(QueryJson { query }) = parse::<QueryJson>(&body) else {
        return BAD_REQUEST.into_response();
    };
    match check_request(&state, &query).await {
        Ok(checked) => {
            let cancel = back_to_site(
                &state.issuer,
                &checked.request.redirect_uri,
                checked.request.state.as_deref(),
                &[
                    ("error", "access_denied"),
                    ("error_description", "the person cancelled the sign-in"),
                ],
            );
            Json(json!({
                "site": checked.site.name,
                "host": redirect_host(&checked.request.redirect_uri),
                "cancel": cancel,
                "create": checked.prompt_create,
            }))
            .into_response()
        }
        Err(rejection) => rejection_response(rejection),
    }
}

pub async fn authorize_signin_start(State(state): Shared, body: Bytes) -> Response {
    let Ok(QueryJson { query }) = parse::<QueryJson>(&body) else {
        return BAD_REQUEST.into_response();
    };
    let checked = match check_request(&state, &query).await {
        Ok(checked) => checked,
        Err(rejection) => return rejection_response(rejection),
    };
    match state
        .ceremonies
        .insert(Ceremony::AuthorizeSignIn(Box::new(checked.request)))
    {
        Ok(challenge) => Json(request_options(&state, &challenge)).into_response(),
        Err(_) => BUSY.into_response(),
    }
}

pub async fn authorize_signup_start(State(state): Shared, body: Bytes) -> Response {
    let Ok(QueryJson { query }) = parse::<QueryJson>(&body) else {
        return BAD_REQUEST.into_response();
    };
    let checked = match check_request(&state, &query).await {
        Ok(checked) => checked,
        Err(rejection) => return rejection_response(rejection),
    };
    let user_handle = random_handle();
    match state.ceremonies.insert(Ceremony::AuthorizeSignUp {
        user_handle,
        request: Box::new(checked.request),
    }) {
        Ok(challenge) => {
            Json(creation_options(&state, &challenge, &user_handle, &[])).into_response()
        }
        Err(_) => BUSY.into_response(),
    }
}

/// What a login code stands for, held in memory under the code's hash.
#[derive(Debug, Clone)]
pub(crate) struct CodeGrant {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    nonce: Option<String>,
    sub: String,
    auth_time: u64,
}

/// Issues a login code for a verified passkey and returns the address that
/// takes the browser back to the site.
fn finish_authorization(
    state: &AppState,
    user_handle: &[u8; 32],
    request: AuthRequest,
) -> Result<String, ApiError> {
    let code = random_token();
    let grant = CodeGrant {
        client_id: request.client_id.clone(),
        redirect_uri: request.redirect_uri.clone(),
        code_challenge: request.code_challenge,
        nonce: request.nonce,
        sub: state.keys.pairwise_sub(&request.sector_id, user_handle),
        auth_time: now_secs(),
    };
    state
        .codes
        .insert_keyed(sha256(code.as_bytes()), grant)
        .map_err(|_| BUSY)?;
    Ok(back_to_site(
        &state.issuer,
        &request.redirect_uri,
        request.state.as_deref(),
        &[("code", &code)],
    ))
}

fn log_refusal(event: &str, err: &ApiError) {
    if err.1 == webauthn::Error::CounterRegression.code() {
        log_event(
            event,
            "refused reason=counter_regression possible_cloned_passkey",
        );
    } else {
        log_event(event, &format!("refused reason={}", err.1));
    }
}

pub async fn authorize_signin_finish(
    State(state): Shared,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let result = async {
        let (user_handle, request) = verify_sign_in(&state, &body, |c| match c {
            Ceremony::AuthorizeSignIn(request) => Some(*request),
            _ => None,
        })
        .await?;
        let client_id = request.client_id.clone();
        finish_authorization(&state, &user_handle, request).map(|url| (url, client_id))
    }
    .await;
    match result {
        Ok((redirect, client_id)) => {
            log_event("authorize", &format!("ok client={client_id}"));
            Ok(Json(json!({ "redirect": redirect })))
        }
        Err(err) => {
            log_refusal("authorize", &err);
            Err(err)
        }
    }
}

pub async fn authorize_signup_finish(
    State(state): Shared,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let result = async {
        let (reg, request) = verify_registration(&state, &body, |c| match c {
            Ceremony::AuthorizeSignUp {
                user_handle,
                request,
            } => Some((user_handle, *request)),
            _ => None,
        })?;
        db::create_account(
            &state.db,
            &reg.user_handle,
            &reg.credential,
            &reg.transports,
        )
        .await
        .map_err(insert_error)?;
        log_event("signup", "ok");
        let client_id = request.client_id.clone();
        finish_authorization(&state, &reg.user_handle, request).map(|url| (url, client_id))
    }
    .await;
    match result {
        Ok((redirect, client_id)) => {
            log_event("authorize", &format!("ok client={client_id} new_account"));
            Ok(Json(json!({ "redirect": redirect })))
        }
        Err(err) => {
            log_refusal("authorize", &err);
            Err(err)
        }
    }
}

// ---------- token endpoint ----------

/// An OAuth error from the token or UserInfo endpoint.
struct OAuthError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
    basic_challenge: bool,
}

const fn oauth(status: StatusCode, error: &'static str, description: &'static str) -> OAuthError {
    OAuthError {
        status,
        error,
        description,
        basic_challenge: false,
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({ "error": self.error, "error_description": self.description })),
        )
            .into_response();
        if self.basic_challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"nullsign\""),
            );
        }
        response
    }
}

impl From<sqlx::Error> for OAuthError {
    fn from(_: sqlx::Error) -> Self {
        log_event("database", "error");
        oauth(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "the server is having trouble",
        )
    }
}

const INVALID_CLIENT: OAuthError = oauth(
    StatusCode::UNAUTHORIZED,
    "invalid_client",
    "client authentication failed",
);
const INVALID_GRANT: OAuthError = oauth(
    StatusCode::BAD_REQUEST,
    "invalid_grant",
    "the code is invalid, expired, already used or was issued to another site",
);

/// What an access token stands for, held in memory under its hash.
#[derive(Debug, Clone)]
pub(crate) struct AccessGrant {
    sub: String,
}

/// Reads `client_id:client_secret` from an HTTP Basic header. Both parts are
/// form-encoded first (RFC 6749 section 2.3.1).
fn basic_credentials(headers: &HeaderMap) -> Option<Result<(String, String), ()>> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decode = || -> Option<(String, String)> {
        let raw = STANDARD.decode(encoded.trim()).ok()?;
        let text = String::from_utf8(raw).ok()?;
        let (id, secret) = text.split_once(':')?;
        let unescape = |s: &str| {
            percent_decode_str(&s.replace('+', " "))
                .decode_utf8()
                .ok()
                .map(|c| c.into_owned())
        };
        Some((unescape(id)?, unescape(secret)?))
    };
    Some(decode().ok_or(()))
}

/// Finds and authenticates the calling site.
async fn authenticate_client(
    state: &AppState,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<Site, OAuthError> {
    let basic_failed = OAuthError {
        basic_challenge: true,
        ..INVALID_CLIENT
    };
    let (client_id, secret, used_basic) = match basic_credentials(headers) {
        Some(Ok((id, secret))) => {
            if form.contains_key("client_secret") {
                return Err(oauth(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "use one client authentication method, not two",
                ));
            }
            if form.get("client_id").is_some_and(|f| *f != id) {
                return Err(basic_failed);
            }
            (id, Some(secret), true)
        }
        Some(Err(())) => return Err(basic_failed),
        None => {
            let id = form.get("client_id").cloned().ok_or(INVALID_CLIENT)?;
            (id, form.get("client_secret").cloned(), false)
        }
    };
    let failed = || OAuthError {
        basic_challenge: used_basic,
        ..INVALID_CLIENT
    };
    let site = sites::find(&state.db, &client_id)
        .await?
        .ok_or_else(failed)?;
    let ok = match (&secret, site.is_public()) {
        (None, true) => true,
        (Some(secret), false) => site.secret_matches(secret),
        // A secret for a public site, or none for a confidential one.
        _ => false,
    };
    if !ok {
        log_event(
            "token",
            &format!("refused reason=invalid_client client={}", site.client_id),
        );
        return Err(failed());
    }
    Ok(site)
}

fn verifier_ok(verifier: &str, challenge: &str) -> bool {
    let valid = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b));
    valid && B64.encode(sha256(verifier.as_bytes())) == challenge
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

pub async fn token(State(state): Shared, headers: HeaderMap, body: Bytes) -> Response {
    no_store(match token_inner(&state, &headers, &body).await {
        Ok(value) => Json(value).into_response(),
        Err(err) => err.into_response(),
    })
}

async fn token_inner(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Value, OAuthError> {
    let mut form: HashMap<String, String> = HashMap::new();
    for (name, value) in form_urlencoded::parse(body) {
        if form.insert(name.into_owned(), value.into_owned()).is_some() {
            return Err(oauth(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "a parameter was given more than once",
            ));
        }
    }
    let site = authenticate_client(state, headers, &form).await?;
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return Err(oauth(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only authorization_code is supported",
        ));
    }
    let code = form.get("code").ok_or(INVALID_GRANT)?;
    // Taking the code makes it single use, even if the rest fails.
    let grant = state
        .codes
        .take(&sha256(code.as_bytes()))
        .ok_or(INVALID_GRANT)?;
    let refuse = |reason: &str| {
        log_event(
            "token",
            &format!("refused reason={reason} client={}", site.client_id),
        );
        INVALID_GRANT
    };
    if grant.client_id != site.client_id {
        return Err(refuse("wrong_client"));
    }
    if form.get("redirect_uri") != Some(&grant.redirect_uri) {
        return Err(refuse("redirect_uri_mismatch"));
    }
    let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
    if !verifier_ok(verifier, &grant.code_challenge) {
        return Err(refuse("pkce_failed"));
    }

    let now = now_secs();
    let mut claims = json!({
        "iss": state.issuer,
        "sub": grant.sub,
        "aud": site.client_id,
        "exp": now + TOKEN_TTL_SECS,
        "iat": now,
        "auth_time": grant.auth_time,
        "acr": ACR,
        "amr": AMR,
    });
    if let Some(nonce) = &grant.nonce {
        claims["nonce"] = json!(nonce);
    }
    let id_token = state.keys.sign_jwt(&claims);

    let access_token = random_token();
    state
        .access_tokens
        .insert_keyed(
            sha256(access_token.as_bytes()),
            AccessGrant { sub: grant.sub },
        )
        .map_err(|_| {
            oauth(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "the server is busy",
            )
        })?;

    log_event("token", &format!("ok client={}", site.client_id));
    Ok(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL_SECS,
        "scope": "openid",
        "id_token": id_token,
    }))
}

// ---------- UserInfo ----------

pub async fn userinfo(State(state): Shared, headers: HeaderMap) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim);
    let grant = token.and_then(|t| state.access_tokens.get(&sha256(t.as_bytes())));
    let response = match grant {
        Some(grant) => Json(json!({ "sub": grant.sub })).into_response(),
        None => {
            let mut response = oauth(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "the access token is missing, invalid or expired",
            )
            .into_response();
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer error=\"invalid_token\""),
            );
            response
        }
    };
    no_store(response)
}

/// Allows sites' browser code to call the public endpoints. These answer
/// the same to everyone and never use cookies.
pub async fn cors(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let preflight = request.method() == axum::http::Method::OPTIONS;
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_verifier_is_checked() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        // RFC 7636 appendix B.
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verifier_ok(verifier, challenge));
        assert!(!verifier_ok("short", challenge));
        assert!(!verifier_ok(&verifier.replace('d', "e"), challenge));
    }

    #[test]
    fn basic_credentials_are_form_decoded() {
        let mut headers = HeaderMap::new();
        let value = format!("Basic {}", STANDARD.encode("my%20id:s%3Acret+x"));
        headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        assert_eq!(
            basic_credentials(&headers),
            Some(Ok(("my id".into(), "s:cret x".into())))
        );
        headers.insert(header::AUTHORIZATION, "Basic !!!".parse().unwrap());
        assert_eq!(basic_credentials(&headers), Some(Err(())));
        headers.remove(header::AUTHORIZATION);
        assert_eq!(basic_credentials(&headers), None);
    }

    #[test]
    fn redirects_keep_existing_query_and_add_iss() {
        let url = back_to_site(
            "https://auth.example.com",
            "https://shop.example/cb?x=1",
            Some("a b&c"),
            &[("code", "abc")],
        );
        assert_eq!(
            url,
            "https://shop.example/cb?x=1&code=abc&state=a+b%26c&iss=https%3A%2F%2Fauth.example.com"
        );
    }
}
