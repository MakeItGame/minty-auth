//! End-to-end tests of the OpenID Connect provider against PostgreSQL: a
//! site sends a browser to `/authorize`, the person uses a passkey, and the
//! site exchanges the code at `/token`.

use std::collections::HashMap;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use http_body_util::BodyExt;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;

use crate::app;
use crate::flow_tests::{
    MARKER_IP, MARKER_LANG, MARKER_UA, ORIGIN, assertion_json, call, db_state, registration_json,
};
use crate::sites::{self, Site};
use crate::testauth::{Algorithm, SoftAuthenticator};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct TestSite {
    client_id: String,
    secret: Option<String>,
    redirect_uri: String,
}

async fn add_site(state: &crate::AppState, host: &str, public: bool) -> TestSite {
    let client_id = sites::new_client_id();
    let secret = (!public).then(sites::new_secret);
    let redirect_uri = format!("https://{host}/callback");
    let site = Site {
        client_id: client_id.clone(),
        name: format!("Test site {host}"),
        redirect_uris: vec![redirect_uri.clone()],
        sector_id: host.to_string(),
        secret_hash: secret.as_deref().map(sites::hash_secret),
        created_on: String::new(),
    };
    sites::insert(&state.db, &site).await.unwrap();
    TestSite {
        client_id,
        secret,
        redirect_uri,
    }
}

fn authorize_query(site: &TestSite, extra: &[(&str, &str)]) -> String {
    let mut url = Url::parse("https://x/authorize").unwrap();
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &site.client_id)
            .append_pair("redirect_uri", &site.redirect_uri)
            .append_pair("scope", "openid profile email")
            .append_pair("state", "state-123")
            .append_pair("nonce", "nonce-456")
            .append_pair("code_challenge", CHALLENGE)
            .append_pair("code_challenge_method", "S256");
        for (k, v) in extra {
            q.append_pair(k, v);
        }
    }
    format!("?{}", url.query().unwrap())
}

fn query_of(url: &str) -> HashMap<String, String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Signs up through the authorization page and returns the redirect URL.
async fn authorize_signup(router: &Router, query: &str, auth: &mut SoftAuthenticator) -> String {
    let (status, options) = call(
        router,
        Method::POST,
        "/api/authorize/signup/start",
        Some(json!({ "query": query })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let body = registration_json(auth, &options);
    let (status, result) = call(
        router,
        Method::POST,
        "/api/authorize/signup/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    result["redirect"].as_str().unwrap().to_string()
}

async fn authorize_signin(
    router: &Router,
    query: &str,
    auth: &mut SoftAuthenticator,
) -> (StatusCode, Value) {
    let (status, options) = call(
        router,
        Method::POST,
        "/api/authorize/signin/start",
        Some(json!({ "query": query })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let body = assertion_json(auth, &options);
    call(
        router,
        Method::POST,
        "/api/authorize/signin/finish",
        Some(body),
        None,
    )
    .await
}

/// Calls the token endpoint the way an OIDC library does.
async fn exchange(
    router: &Router,
    site: &TestSite,
    code: &str,
    verifier: &str,
    basic: bool,
) -> (StatusCode, HeaderMap, Value) {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", &site.redirect_uri)
        .append_pair("code_verifier", verifier);
    let mut request = Request::post("/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-forwarded-for", MARKER_IP)
        .header("user-agent", MARKER_UA);
    match (&site.secret, basic) {
        (Some(secret), true) => {
            let credentials = STANDARD.encode(format!("{}:{secret}", site.client_id));
            request = request.header(header::AUTHORIZATION, format!("Basic {credentials}"));
        }
        (Some(secret), false) => {
            form.append_pair("client_id", &site.client_id)
                .append_pair("client_secret", secret);
        }
        (None, _) => {
            form.append_pair("client_id", &site.client_id);
        }
    }
    send(router, request.body(Body::from(form.finish())).unwrap()).await
}

async fn jwks(router: &Router) -> Value {
    let (status, _, value) = send(
        router,
        Request::get("/jwks.json").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    value
}

/// Verifies an ID token's signature against the JWKS and returns its claims.
fn verify_id_token(token: &str, jwks: &Value) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "ES256");
    let jwk = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == header["kid"])
        .expect("kid is published");
    let mut point = vec![4u8];
    point.extend(B64.decode(jwk["x"].as_str().unwrap()).unwrap());
    point.extend(B64.decode(jwk["y"].as_str().unwrap()).unwrap());
    let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
    let signature = Signature::from_slice(&B64.decode(parts[2]).unwrap()).unwrap();
    key.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("signature verifies");
    serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap()
}

#[tokio::test]
async fn full_sign_in_flow_for_a_confidential_site() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state.clone());
    let shop = add_site(&state, "shop.example", false).await;
    let query = authorize_query(&shop, &[]);

    // The page asks which site this is.
    let (status, info) = call(
        &router,
        Method::POST,
        "/api/authorize/check",
        Some(json!({ "query": query })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["site"], "Test site shop.example");
    assert_eq!(info["host"], "shop.example");
    let cancel = query_of(info["cancel"].as_str().unwrap());
    assert_eq!(cancel["error"], "access_denied");
    assert_eq!(cancel["state"], "state-123");

    // A new person creates an account on the way in.
    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    let redirect = authorize_signup(&router, &query, &mut auth).await;
    assert!(redirect.starts_with(&shop.redirect_uri));
    let params = query_of(&redirect);
    assert_eq!(params["state"], "state-123");
    assert_eq!(params["iss"], ORIGIN);
    let code = params["code"].clone();

    let (status, headers, tokens) = exchange(&router, &shop, &code, VERIFIER, true).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 300);
    assert_eq!(tokens["scope"], "openid");
    assert!(tokens.get("refresh_token").is_none());

    let claims = verify_id_token(tokens["id_token"].as_str().unwrap(), &jwks(&router).await);
    let mut names: Vec<&str> = claims
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "acr",
            "amr",
            "aud",
            "auth_time",
            "exp",
            "iat",
            "iss",
            "nonce",
            "sub"
        ],
        "only these claims, never email or name"
    );
    assert_eq!(claims["iss"], ORIGIN);
    assert_eq!(claims["aud"], shop.client_id.as_str());
    assert_eq!(claims["nonce"], "nonce-456");
    assert_eq!(claims["acr"], "phr");
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        300
    );
    let sub = claims["sub"].as_str().unwrap().to_string();
    let handle: [u8; 32] = auth.user_handle.clone().try_into().unwrap();
    assert_eq!(sub, state.keys.pairwise_sub("shop.example", &handle));

    // UserInfo returns the same sub and nothing else.
    let access = tokens["access_token"].as_str().unwrap();
    let (status, _, info) = send(
        &router,
        Request::get("/userinfo")
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info, json!({ "sub": sub }));

    // Codes are single use.
    let (status, _, error) = exchange(&router, &shop, &code, VERIFIER, true).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "invalid_grant");

    // Signing in again later gives the same sub at this site...
    let (status, result) = authorize_signin(&router, &query, &mut auth).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let code = query_of(result["redirect"].as_str().unwrap())["code"].clone();
    let (status, _, tokens) = exchange(&router, &shop, &code, VERIFIER, false).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "client_secret_post works too: {tokens}"
    );
    let again = verify_id_token(tokens["id_token"].as_str().unwrap(), &jwks(&router).await);
    assert_eq!(again["sub"], sub.as_str());

    // ...and a different sub at another site.
    let blog = add_site(&state, "blog.example", false).await;
    let (status, result) = authorize_signin(&router, &authorize_query(&blog, &[]), &mut auth).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let code = query_of(result["redirect"].as_str().unwrap())["code"].clone();
    let (_, _, tokens) = exchange(&router, &blog, &code, VERIFIER, true).await;
    let other = verify_id_token(tokens["id_token"].as_str().unwrap(), &jwks(&router).await);
    assert_ne!(other["sub"], sub.as_str());
    assert_eq!(other["aud"], blog.client_id.as_str());
}

#[tokio::test]
async fn public_sites_use_pkce_without_a_secret() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state.clone());
    let app_site = add_site(&state, "spa.example", true).await;
    let mut auth = SoftAuthenticator::new(Algorithm::Ed25519);
    let redirect = authorize_signup(&router, &authorize_query(&app_site, &[]), &mut auth).await;
    let code = query_of(&redirect)["code"].clone();

    // Wrong verifier burns the code.
    let (status, _, error) = exchange(
        &router,
        &app_site,
        &code,
        &VERIFIER.replace('d', "e"),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "invalid_grant");
    let (status, _, _) = exchange(&router, &app_site, &code, VERIFIER, false).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a failed exchange uses up the code"
    );

    let (_, result) = authorize_signin(&router, &authorize_query(&app_site, &[]), &mut auth).await;
    let code = query_of(result["redirect"].as_str().unwrap())["code"].clone();
    // A public site may not present a secret.
    let with_secret = TestSite {
        secret: Some("made-up".into()),
        client_id: app_site.client_id.clone(),
        redirect_uri: app_site.redirect_uri.clone(),
    };
    let (status, _, error) = exchange(&router, &with_secret, &code, VERIFIER, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error["error"], "invalid_client");

    let (_, result) = authorize_signin(&router, &authorize_query(&app_site, &[]), &mut auth).await;
    let code = query_of(result["redirect"].as_str().unwrap())["code"].clone();
    let (status, headers, tokens) = exchange(&router, &app_site, &code, VERIFIER, false).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
}

#[tokio::test]
async fn codes_are_bound_to_their_site_and_redirect() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state.clone());
    let shop = add_site(&state, "bound-shop.example", false).await;
    let thief = add_site(&state, "bound-thief.example", false).await;
    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    let redirect = authorize_signup(&router, &authorize_query(&shop, &[]), &mut auth).await;
    let code = query_of(&redirect)["code"].clone();

    let stolen = TestSite {
        redirect_uri: shop.redirect_uri.clone(),
        ..thief
    };
    let (status, _, error) = exchange(&router, &stolen, &code, VERIFIER, true).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "invalid_grant");

    // Wrong secret.
    let (_, result) = authorize_signin(&router, &authorize_query(&shop, &[]), &mut auth).await;
    let code = query_of(result["redirect"].as_str().unwrap())["code"].clone();
    let bad_secret = TestSite {
        secret: Some(sites::new_secret()),
        client_id: shop.client_id.clone(),
        redirect_uri: shop.redirect_uri.clone(),
    };
    let (status, headers, error) = exchange(&router, &bad_secret, &code, VERIFIER, true).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error["error"], "invalid_client");
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
    // A failed client authentication does not use up the code.
    let (status, _, _) = exchange(&router, &shop, &code, VERIFIER, true).await;
    assert_eq!(status, StatusCode::OK);

    // Wrong redirect_uri at the token endpoint.
    let (_, result) = authorize_signin(&router, &authorize_query(&shop, &[]), &mut auth).await;
    let code = query_of(result["redirect"].as_str().unwrap())["code"].clone();
    let moved = TestSite {
        redirect_uri: "https://bound-shop.example/other".into(),
        client_id: shop.client_id.clone(),
        secret: shop.secret.clone(),
    };
    let (status, _, _) = exchange(&router, &moved, &code, VERIFIER, true).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The plain sign-in endpoint does not accept a site's challenge, and the
    // site's endpoint does not accept the account page's.
    let (_, options) = call(
        &router,
        Method::POST,
        "/api/authorize/signin/start",
        Some(json!({ "query": authorize_query(&shop, &[]) })),
        None,
    )
    .await;
    let body = assertion_json(&mut auth, &options);
    let (status, _) = call(
        &router,
        Method::POST,
        "/api/signin/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, options) = call(&router, Method::POST, "/api/signin/start", None, None).await;
    let body = assertion_json(&mut auth, &options);
    let (status, _) = call(
        &router,
        Method::POST,
        "/api/authorize/signin/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn bad_requests_are_refused_safely() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state.clone());
    let site = add_site(&state, "errors.example", false).await;
    let check = |query: String| {
        let router = router.clone();
        async move {
            call(
                &router,
                Method::POST,
                "/api/authorize/check",
                Some(json!({ "query": query })),
                None,
            )
            .await
        }
    };

    // Unknown site or unregistered redirect: shown on the page, no redirect.
    let unknown = TestSite {
        client_id: "nobody-here".into(),
        secret: None,
        redirect_uri: site.redirect_uri.clone(),
    };
    let (status, body) = check(authorize_query(&unknown, &[])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "unknown_site" }));
    let evil = TestSite {
        redirect_uri: "https://evil.example/callback".into(),
        client_id: site.client_id.clone(),
        secret: None,
    };
    let (status, body) = check(authorize_query(&evil, &[])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "bad_redirect_uri" }));
    // Redirect URIs match exactly.
    let sloppy = TestSite {
        redirect_uri: format!("{}/", site.redirect_uri),
        client_id: site.client_id.clone(),
        secret: None,
    };
    let (_, body) = check(authorize_query(&sloppy, &[])).await;
    assert_eq!(body, json!({ "error": "bad_redirect_uri" }));

    // Known site, wrong request: back to the site with an OAuth error.
    let base = authorize_query(&site, &[]);
    for (query, error) in [
        (
            base.replace("code_challenge_method=S256", "code_challenge_method=plain"),
            "invalid_request",
        ),
        (
            base.replace(
                &format!("code_challenge={CHALLENGE}"),
                "code_challenge=short",
            ),
            "invalid_request",
        ),
        (
            base.replace("response_type=code", "response_type=token"),
            "unsupported_response_type",
        ),
        (
            base.replace("scope=openid+profile+email", "scope=profile"),
            "invalid_scope",
        ),
        (
            authorize_query(&site, &[("prompt", "none")]),
            "login_required",
        ),
        (
            authorize_query(&site, &[("request", "x")]),
            "request_not_supported",
        ),
        (
            authorize_query(&site, &[("state", "twice")]),
            "invalid_request",
        ),
        (
            authorize_query(&site, &[("response_mode", "fragment")]),
            "invalid_request",
        ),
    ] {
        let (status, body) = check(query.clone()).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        let redirect = body["redirect"].as_str().unwrap();
        assert!(redirect.starts_with(&site.redirect_uri));
        let params = query_of(redirect);
        assert_eq!(params["error"], error, "{query}");
        assert_eq!(params["iss"], ORIGIN);
    }

    // prompt=create asks the page to show sign-up first.
    let (_, body) = check(authorize_query(&site, &[("prompt", "create")])).await;
    assert_eq!(body["create"], true);

    // Token endpoint basics.
    let (status, _, body) = send(
        &router,
        Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("grant_type=authorization_code&code=x"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_client");
    let (status, headers, body) = send(
        &router,
        Request::get("/userinfo")
            .header(header::AUTHORIZATION, "Bearer nope")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn discovery_describes_the_provider() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);
    let (status, headers, doc) = send(
        &router,
        Request::get("/.well-known/openid-configuration")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(doc["issuer"], ORIGIN);
    assert_eq!(doc["authorization_endpoint"], format!("{ORIGIN}/authorize"));
    assert_eq!(doc["token_endpoint"], format!("{ORIGIN}/token"));
    assert_eq!(doc["jwks_uri"], format!("{ORIGIN}/jwks.json"));
    assert_eq!(doc["subject_types_supported"], json!(["pairwise"]));
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(doc["scopes_supported"], json!(["openid"]));

    let keys = jwks(&router).await;
    let key = &keys["keys"][0];
    assert_eq!(key["kty"], "EC");
    assert_eq!(key["alg"], "ES256");
    assert!(key.get("d").is_none(), "never publish the private key");

    // Browser code on a site may call the token endpoint and UserInfo.
    let (status, headers, _) = send(
        &router,
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/userinfo")
            .header("origin", "https://spa.example")
            .header("access-control-request-method", "GET")
            .header("access-control-request-headers", "authorization")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert!(
        headers[header::ACCESS_CONTROL_ALLOW_HEADERS]
            .to_str()
            .unwrap()
            .contains("authorization")
    );
}

/// The authorization flow stores nothing about the request or the browser,
/// and logs in at a site leave no record in the database.
#[tokio::test]
async fn sign_ins_at_sites_leave_no_trace_in_the_database() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state.clone());
    let site = add_site(&state, "trace.example", false).await;
    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    let query = authorize_query(&site, &[("state", MARKER_LANG)]).replace("state=state-123&", "");
    let redirect = authorize_signup(&router, &query, &mut auth).await;
    let code = query_of(&redirect)["code"].clone();

    let dump = || async {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT row_to_json(a)::text FROM accounts a
             UNION ALL SELECT row_to_json(p)::text FROM passkeys p
             UNION ALL SELECT row_to_json(s)::text FROM sites s",
        )
        .fetch_all(&state.db)
        .await
        .unwrap();
        rows.join("\n")
    };
    // Everything stored about this account and this site, minus the
    // passkey counter, which every sign-in updates.
    let handle_bytes = auth.user_handle.clone();
    let mine = || async {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT row_to_json(a)::text FROM accounts a WHERE user_handle = $1
             UNION ALL SELECT (to_jsonb(p) - 'sign_count')::text FROM passkeys p
                 WHERE user_handle = $1
             UNION ALL SELECT row_to_json(s)::text FROM sites s WHERE client_id = $2",
        )
        .bind(&handle_bytes)
        .bind(&site.client_id)
        .fetch_all(&state.db)
        .await
        .unwrap();
        rows
    };
    let before = mine().await;
    let (_, _, tokens) = exchange(&router, &site, &code, VERIFIER, true).await;
    let (status, result) = authorize_signin(&router, &query, &mut auth).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let all = dump().await;

    let handle: [u8; 32] = auth.user_handle.clone().try_into().unwrap();
    let sub = state.keys.pairwise_sub("trace.example", &handle);
    let code_hash = hex(&Sha256::digest(code.as_bytes()));
    for marker in [
        MARKER_IP,
        MARKER_UA,
        MARKER_LANG,
        "nonce-456",
        sub.as_str(),
        code.as_str(),
        code_hash.as_str(),
        tokens["access_token"].as_str().unwrap(),
    ] {
        assert!(!all.contains(marker), "{marker} reached the database");
    }
    // Apart from the counter, signing in at a site changes nothing stored.
    assert_eq!(before.len(), 3);
    assert_eq!(before, mine().await);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
