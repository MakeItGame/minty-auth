//! End-to-end tests of the passkey API against a real PostgreSQL database.
//!
//! They need `DATABASE_URL`. Without it they are skipped, unless
//! `NULLSIGN_REQUIRE_DB_TESTS` is set (as it is in CI), in which case they fail.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::keys::Keys;
use crate::testauth::{Algorithm, SoftAuthenticator};
use crate::{AppState, Config, app, db};

pub(crate) const RP_ID: &str = "auth.example.com";
pub(crate) const ORIGIN: &str = "https://auth.example.com";

// Every request carries these. None of them may ever reach the database.
pub(crate) const MARKER_IP: &str = "203.0.113.77";
pub(crate) const MARKER_UA: &str = "MarkerBrowser/9.9 (nullsign-metadata-marker)";
pub(crate) const MARKER_LANG: &str = "x-nullsign-marker-lang";
const MARKER_LABEL: &str = "nullsign-label-marker";

pub(crate) async fn db_state() -> Option<Arc<AppState>> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        if std::env::var_os("NULLSIGN_REQUIRE_DB_TESTS").is_some() {
            panic!("DATABASE_URL is required for database tests");
        }
        eprintln!("skipping database test: DATABASE_URL is not set");
        return None;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect to test database");
    db::MIGRATOR.run(&pool).await.expect("migrate");
    let config = Config {
        rp_id: RP_ID.into(),
        origin: ORIGIN.into(),
        issuer: ORIGIN.into(),
        display_name: crate::pages::DEFAULT_DISPLAY_NAME.into(),
        contact: None,
    };
    Some(Arc::new(AppState::new(pool, &config, Keys::random())))
}

pub(crate) async fn call(
    router: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    grant: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("x-forwarded-for", MARKER_IP)
        .header("cf-connecting-ip", MARKER_IP)
        .header("x-real-ip", MARKER_IP)
        .header("user-agent", MARKER_UA)
        .header("accept-language", MARKER_LANG)
        .header("content-type", "application/json");
    if let Some(grant) = grant {
        request = request.header("authorization", format!("Bearer {grant}"));
    }
    let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
    let response = router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

pub(crate) fn challenge_of(options: &Value) -> Vec<u8> {
    B64.decode(options["publicKey"]["challenge"].as_str().unwrap())
        .unwrap()
}

pub(crate) fn registration_json(auth: &mut SoftAuthenticator, options: &Value) -> Value {
    let challenge = challenge_of(options);
    auth.user_handle = B64
        .decode(options["publicKey"]["user"]["id"].as_str().unwrap())
        .unwrap();
    let (client_data, attestation) = auth.create(RP_ID, ORIGIN, &challenge);
    json!({
        "id": B64.encode(&auth.credential_id),
        "rawId": B64.encode(&auth.credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": B64.encode(client_data),
            "attestationObject": B64.encode(attestation),
            "transports": ["internal", "hybrid", MARKER_UA],
        },
        "clientExtensionResults": {},
    })
}

pub(crate) fn assertion_json(auth: &mut SoftAuthenticator, options: &Value) -> Value {
    let challenge = challenge_of(options);
    let assertion = auth.get(RP_ID, ORIGIN, &challenge);
    json!({
        "id": B64.encode(&auth.credential_id),
        "rawId": B64.encode(&auth.credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": B64.encode(assertion.client_data_json),
            "authenticatorData": B64.encode(assertion.authenticator_data),
            "signature": B64.encode(assertion.signature),
            "userHandle": B64.encode(&auth.user_handle),
        },
    })
}

pub(crate) async fn sign_up(router: &Router, auth: &mut SoftAuthenticator) -> String {
    let (status, options) = call(router, Method::POST, "/api/signup/start", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let selection = &options["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["userVerification"], "required");
    assert_eq!(options["publicKey"]["attestation"], "none");
    assert_eq!(options["publicKey"]["rp"]["id"], RP_ID);
    assert_eq!(challenge_of(&options).len(), 32);
    let user_id = B64
        .decode(options["publicKey"]["user"]["id"].as_str().unwrap())
        .unwrap();
    assert_eq!(user_id.len(), 32);

    let body = registration_json(auth, &options);
    let (status, result) = call(router, Method::POST, "/api/signup/finish", Some(body), None).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    result["grant"].as_str().unwrap().to_string()
}

async fn sign_in(router: &Router, auth: &mut SoftAuthenticator) -> (StatusCode, Value) {
    let (status, options) = call(router, Method::POST, "/api/signin/start", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(options["publicKey"]["allowCredentials"], json!([]));
    assert_eq!(options["publicKey"]["userVerification"], "required");
    let body = assertion_json(auth, &options);
    call(router, Method::POST, "/api/signin/finish", Some(body), None).await
}

async fn add_passkey(router: &Router, grant: &str, auth: &mut SoftAuthenticator) -> StatusCode {
    let (status, options) = call(
        router,
        Method::POST,
        "/api/account/passkeys/start",
        None,
        Some(grant),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = registration_json(auth, &options);
    call(
        router,
        Method::POST,
        "/api/account/passkeys/finish",
        Some(body),
        Some(grant),
    )
    .await
    .0
}

async fn list(router: &Router, grant: &str) -> Vec<Value> {
    let (status, value) = call(
        router,
        Method::GET,
        "/api/account/passkeys",
        None,
        Some(grant),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value["passkeys"].as_array().unwrap().clone()
}

#[tokio::test]
async fn full_passkey_lifecycle() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);

    // Sign up with one passkey.
    let mut phone = SoftAuthenticator::new(Algorithm::Es256);
    let grant = sign_up(&router, &mut phone).await;
    let passkeys = list(&router, &grant).await;
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0]["transports"], json!(["hybrid", "internal"]));

    // Sign in with it.
    let (status, result) = sign_in(&router, &mut phone).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let grant = result["grant"].as_str().unwrap().to_string();

    // Add a second passkey with another algorithm, then sign in with it.
    let mut key = SoftAuthenticator::new(Algorithm::Ed25519);
    key.user_handle = phone.user_handle.clone();
    assert_eq!(add_passkey(&router, &grant, &mut key).await, StatusCode::OK);
    // The same passkey can't be registered twice.
    let mut copy = key.clone();
    assert_eq!(
        add_passkey(&router, &grant, &mut copy).await,
        StatusCode::CONFLICT
    );
    let (status, _) = sign_in(&router, &mut key).await;
    assert_eq!(status, StatusCode::OK);

    // Rename it.
    let passkeys = list(&router, &grant).await;
    assert_eq!(passkeys.len(), 2);
    let key_id = B64.encode(&key.credential_id);
    let phone_id = B64.encode(&phone.credential_id);
    let path = format!("/api/account/passkeys/{key_id}");
    let (status, _) = call(
        &router,
        Method::PATCH,
        &path,
        Some(json!({ "nickname": "  Yellow key " })),
        Some(&grant),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &router,
        Method::PATCH,
        &path,
        Some(json!({ "nickname": "x".repeat(65) })),
        Some(&grant),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let renamed = list(&router, &grant).await;
    assert!(renamed.iter().any(|p| p["nickname"] == "Yellow key"));

    // Remove the first passkey: the account stays.
    let (status, result) = call(
        &router,
        Method::DELETE,
        &format!("/api/account/passkeys/{phone_id}"),
        None,
        Some(&grant),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["account_deleted"], false);
    let (status, _) = sign_in(&router, &mut phone).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Remove the last passkey: the account is deleted and the grant dies.
    let (status, result) = call(&router, Method::DELETE, &path, None, Some(&grant)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["account_deleted"], true);
    let (status, _) = call(
        &router,
        Method::GET,
        "/api/account/passkeys",
        None,
        Some(&grant),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, result) = sign_in(&router, &mut key).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(result["error"], "unknown_passkey");
}

#[tokio::test]
async fn every_algorithm_signs_up() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);
    for alg in [Algorithm::Es256, Algorithm::Ed25519, Algorithm::Rs256] {
        let mut auth = SoftAuthenticator::new(alg);
        sign_up(&router, &mut auth).await;
        let (status, _) = sign_in(&router, &mut auth).await;
        assert_eq!(status, StatusCode::OK, "{alg:?}");
    }
}

#[tokio::test]
async fn challenges_are_single_use_and_tied_to_their_ceremony() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);

    let (_, options) = call(&router, Method::POST, "/api/signup/start", None, None).await;
    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    let body = registration_json(&mut auth, &options);
    let (status, _) = call(
        &router,
        Method::POST,
        "/api/signup/finish",
        Some(body.clone()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, result) = call(
        &router,
        Method::POST,
        "/api/signup/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(result["error"], "challenge_expired");

    // A sign-up challenge can't be used to sign in.
    let (_, options) = call(&router, Method::POST, "/api/signup/start", None, None).await;
    let body = assertion_json(&mut auth, &options);
    let (status, result) = call(
        &router,
        Method::POST,
        "/api/signin/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(result["error"], "challenge_expired");

    // A made-up challenge is refused.
    let fake = json!({ "publicKey": { "challenge": B64.encode([5u8; 32]) } });
    let body = assertion_json(&mut auth, &fake);
    let (status, _) = call(
        &router,
        Method::POST,
        "/api/signin/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sign_in_checks_counter_user_handle_and_verification() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);

    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    sign_up(&router, &mut auth).await;
    let (status, _) = sign_in(&router, &mut auth).await;
    assert_eq!(status, StatusCode::OK);

    // A clone with an older counter is refused.
    let mut clone = auth.clone();
    clone.counter -= 1;
    let (status, result) = sign_in(&router, &mut clone).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(result["error"], "counter_regression");

    // A response claiming another account is refused.
    let mut wrong_user = auth.clone();
    wrong_user.user_handle = vec![1u8; 32];
    let (status, _) = sign_in(&router, &mut wrong_user).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // No PIN or biometric: refused.
    let mut unverified = auth.clone();
    unverified.flags &= !0x04;
    let (status, result) = sign_in(&router, &mut unverified).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(result["error"], "user_not_verified");

    // The real one still works.
    let (status, _) = sign_in(&router, &mut auth).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn synced_passkeys_with_zero_counter_keep_working() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);

    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    auth.counts = false;
    auth.flags |= 0x08 | 0x10; // backup eligible, backed up
    sign_up(&router, &mut auth).await;
    for _ in 0..3 {
        let (status, _) = sign_in(&router, &mut auth).await;
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn add_passkey_ceremony_is_bound_to_the_account() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state);

    let mut alice = SoftAuthenticator::new(Algorithm::Es256);
    let alice_grant = sign_up(&router, &mut alice).await;
    let mut bob = SoftAuthenticator::new(Algorithm::Es256);
    let bob_grant = sign_up(&router, &mut bob).await;

    // Alice starts adding a passkey; Bob's grant tries to finish it.
    let (_, options) = call(
        &router,
        Method::POST,
        "/api/account/passkeys/start",
        None,
        Some(&alice_grant),
    )
    .await;
    let mut new_key = SoftAuthenticator::new(Algorithm::Es256);
    let body = registration_json(&mut new_key, &options);
    let (status, _) = call(
        &router,
        Method::POST,
        "/api/account/passkeys/finish",
        Some(body),
        Some(&bob_grant),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Bob can't remove or rename Alice's passkey.
    let alice_id = B64.encode(&alice.credential_id);
    let path = format!("/api/account/passkeys/{alice_id}");
    let (status, _) = call(&router, Method::DELETE, &path, None, Some(&bob_grant)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &router,
        Method::PATCH,
        &path,
        Some(json!({ "nickname": "mine" })),
        Some(&bob_grant),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(list(&router, &alice_grant).await.len(), 1);
}

/// The schema holds exactly the fields PRIVACY.md lists. Adding a column
/// means updating PRIVACY.md and this list in the same pull request.
#[tokio::test]
async fn schema_matches_privacy_page() {
    let Some(state) = db_state().await else {
        return;
    };
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text, data_type::text
         FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name NOT LIKE '\\_sqlx%'
         ORDER BY table_name, column_name",
    )
    .fetch_all(&state.db)
    .await
    .unwrap();
    let expected = [
        ("accounts", "created_on", "date"),
        ("accounts", "user_handle", "bytea"),
        ("passkeys", "backed_up", "boolean"),
        ("passkeys", "backup_eligible", "boolean"),
        ("passkeys", "created_on", "date"),
        ("passkeys", "credential_id", "bytea"),
        ("passkeys", "nickname", "text"),
        ("passkeys", "public_key", "bytea"),
        ("passkeys", "sign_count", "bigint"),
        ("passkeys", "transports", "ARRAY"),
        ("passkeys", "user_handle", "bytea"),
        ("sites", "client_id", "text"),
        ("sites", "created_on", "date"),
        ("sites", "name", "text"),
        ("sites", "redirect_uris", "ARRAY"),
        ("sites", "secret_hash", "bytea"),
        ("sites", "sector_id", "text"),
    ];
    let actual: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|(t, c, d)| (t.as_str(), c.as_str(), d.as_str()))
        .collect();
    assert_eq!(actual, expected);
}

/// Runs every endpoint with identifying request metadata attached, then
/// checks that none of it appears anywhere in the database.
#[tokio::test]
async fn no_request_metadata_reaches_the_database() {
    let Some(state) = db_state().await else {
        return;
    };
    let router = app(state.clone());

    let mut auth = SoftAuthenticator::new(Algorithm::Es256);
    let (_, options) = call(&router, Method::POST, "/api/signup/start", None, None).await;
    let mut body = registration_json(&mut auth, &options);
    // Junk fields a browser or attacker might add are ignored.
    body["label"] = json!(MARKER_LABEL);
    body["clientExtensionResults"] = json!({ "note": MARKER_LABEL });
    let (status, result) = call(
        &router,
        Method::POST,
        "/api/signup/finish",
        Some(body),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let grant = result["grant"].as_str().unwrap().to_string();

    let (status, _) = sign_in(&router, &mut auth).await;
    assert_eq!(status, StatusCode::OK);
    let mut second = SoftAuthenticator::new(Algorithm::Ed25519);
    second.user_handle = auth.user_handle.clone();
    assert_eq!(
        add_passkey(&router, &grant, &mut second).await,
        StatusCode::OK
    );
    list(&router, &grant).await;

    let dump: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(a)::text FROM accounts a
         UNION ALL SELECT row_to_json(p)::text FROM passkeys p",
    )
    .fetch_all(&state.db)
    .await
    .unwrap();
    assert!(!dump.is_empty());
    let all = dump.join("\n");
    for marker in [
        MARKER_IP,
        MARKER_UA,
        "MarkerBrowser",
        MARKER_LANG,
        MARKER_LABEL,
        "nullsign-metadata-marker",
    ] {
        assert!(!all.contains(marker), "{marker} reached the database");
    }
    // The AAGUID (authenticator model) is never stored either: the test
    // authenticator uses 0xAA repeated, which would show up in hex.
    assert!(!all.contains(&"aa".repeat(16)));
}
