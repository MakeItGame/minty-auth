//! JSON API used by the pages. Request bodies are parsed by hand so that
//! error responses never echo anything the browser sent.

use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::db::{self, InsertError, RemoveOutcome};
use crate::webauthn::{self, ALLOWED_ALGS, StoredKey};
use crate::{AppState, CHALLENGE_TTL, Ceremony, Grant, log_event};

type Shared = State<Arc<AppState>>;

/// An error code returned as `{"error": code}`.
#[derive(Debug)]
pub struct ApiError(pub(crate) StatusCode, pub(crate) &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(_: sqlx::Error) -> Self {
        log_event("database", "error");
        ApiError(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
    }
}

impl From<webauthn::Error> for ApiError {
    fn from(err: webauthn::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, err.code())
    }
}

pub(crate) const BAD_REQUEST: ApiError = ApiError(StatusCode::BAD_REQUEST, "bad_request");
pub(crate) const BUSY: ApiError = ApiError(StatusCode::SERVICE_UNAVAILABLE, "busy");
pub(crate) const EXPIRED: ApiError = ApiError(StatusCode::BAD_REQUEST, "challenge_expired");
const NO_GRANT: ApiError = ApiError(StatusCode::UNAUTHORIZED, "sign_in_required");

pub(crate) fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| BAD_REQUEST)
}

fn decode(value: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(value.as_bytes()).map_err(|_| BAD_REQUEST)
}

pub(crate) fn random_handle() -> [u8; 32] {
    let mut handle = [0u8; 32];
    OsRng.fill_bytes(&mut handle);
    handle
}

/// Keeps only the transport hints WebAuthn defines.
fn clean_transports(transports: &[String]) -> Vec<String> {
    const KNOWN: [&str; 6] = ["usb", "nfc", "ble", "smart-card", "hybrid", "internal"];
    let mut out: Vec<String> = KNOWN
        .iter()
        .filter(|known| transports.iter().any(|t| t == *known))
        .map(|t| t.to_string())
        .collect();
    out.dedup();
    out
}

fn grant_from(state: &AppState, headers: &HeaderMap) -> Result<Grant, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(NO_GRANT)?;
    let key: [u8; 32] = B64
        .decode(value.trim().as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(NO_GRANT)?;
    state.grants.get(&key).ok_or(NO_GRANT)
}

fn issue_grant(state: &AppState, user_handle: [u8; 32]) -> Result<String, ApiError> {
    let key = state
        .grants
        .insert(Grant { user_handle })
        .map_err(|_| BUSY)?;
    Ok(B64.encode(key))
}

pub(crate) fn creation_options(
    state: &AppState,
    challenge: &[u8; 32],
    user_handle: &[u8; 32],
    exclude: &[Vec<u8>],
) -> Value {
    let params: Vec<Value> = ALLOWED_ALGS
        .iter()
        .map(|alg| json!({ "type": "public-key", "alg": alg }))
        .collect();
    let exclude: Vec<Value> = exclude
        .iter()
        .map(|id| json!({ "type": "public-key", "id": B64.encode(id) }))
        .collect();
    json!({
        "publicKey": {
            "rp": { "id": state.rp.rp_id(), "name": state.display_name },
            // The page replaces name and displayName with the label the person
            // typed, so the label never reaches the server.
            "user": {
                "id": B64.encode(user_handle),
                "name": state.display_name,
                "displayName": state.display_name,
            },
            "challenge": B64.encode(challenge),
            "pubKeyCredParams": params,
            "timeout": CHALLENGE_TTL.as_millis() as u64,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required",
            },
            "excludeCredentials": exclude,
        }
    })
}

#[derive(Deserialize)]
struct RegistrationJson {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    ty: String,
    response: AttestationJson,
}

#[derive(Deserialize)]
struct AttestationJson {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
    #[serde(default)]
    transports: Vec<String>,
}

#[derive(Deserialize)]
struct AssertionJson {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    ty: String,
    response: AssertionResponseJson,
}

#[derive(Deserialize)]
struct AssertionResponseJson {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(rename = "userHandle")]
    user_handle: Option<String>,
}

/// A verified registration, ready to store.
pub(crate) struct Registered {
    pub user_handle: [u8; 32],
    pub credential: webauthn::NewCredential,
    pub transports: Vec<String>,
}

/// Checks a registration response and consumes its challenge. `expect`
/// decides whether the pending ceremony is the right kind, and returns the
/// account handle plus anything else the ceremony carried.
pub(crate) fn verify_registration<T>(
    state: &AppState,
    body: &Bytes,
    expect: impl FnOnce(Ceremony) -> Option<([u8; 32], T)>,
) -> Result<(Registered, T), ApiError> {
    let reg: RegistrationJson = parse(body)?;
    if reg.ty != "public-key" || reg.id != reg.raw_id {
        return Err(BAD_REQUEST);
    }
    let raw_id = decode(&reg.raw_id)?;
    let client_data = decode(&reg.response.client_data_json)?;
    let attestation = decode(&reg.response.attestation_object)?;

    let challenge = webauthn::client_challenge(&client_data)?;
    let ceremony = state.ceremonies.take(&challenge).ok_or(EXPIRED)?;
    let (user_handle, extra) = expect(ceremony).ok_or(EXPIRED)?;

    let credential = state
        .rp
        .verify_registration(&client_data, &attestation, &challenge)?;
    if credential.id != raw_id {
        return Err(webauthn::Error::CredentialIdMismatch.into());
    }
    Ok((
        Registered {
            user_handle,
            credential,
            transports: clean_transports(&reg.response.transports),
        },
        extra,
    ))
}

pub(crate) fn insert_error(err: InsertError) -> ApiError {
    match err {
        InsertError::Duplicate => ApiError(StatusCode::CONFLICT, "passkey_already_registered"),
        InsertError::NoAccount => ApiError(StatusCode::GONE, "account_deleted"),
        InsertError::Db(err) => err.into(),
    }
}

pub async fn signup_start(State(state): Shared) -> Result<Json<Value>, ApiError> {
    let user_handle = random_handle();
    let challenge = state
        .ceremonies
        .insert(Ceremony::SignUp { user_handle })
        .map_err(|_| BUSY)?;
    Ok(Json(creation_options(
        &state,
        &challenge,
        &user_handle,
        &[],
    )))
}

pub async fn signup_finish(State(state): Shared, body: Bytes) -> Result<Json<Value>, ApiError> {
    let result = async {
        let (reg, ()) = verify_registration(&state, &body, |c| match c {
            Ceremony::SignUp { user_handle } => Some((user_handle, ())),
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
        issue_grant(&state, reg.user_handle)
    }
    .await;
    match result {
        Ok(grant) => {
            log_event("signup", "ok");
            Ok(Json(json!({ "grant": grant })))
        }
        Err(err) => {
            log_event("signup", &format!("refused reason={}", err.1));
            Err(err)
        }
    }
}

pub async fn signin_start(State(state): Shared) -> Result<Json<Value>, ApiError> {
    let challenge = state
        .ceremonies
        .insert(Ceremony::SignIn)
        .map_err(|_| BUSY)?;
    Ok(Json(request_options(&state, &challenge)))
}

pub(crate) fn request_options(state: &AppState, challenge: &[u8; 32]) -> Value {
    json!({
        "publicKey": {
            "challenge": B64.encode(challenge),
            "rpId": state.rp.rp_id(),
            "timeout": CHALLENGE_TTL.as_millis() as u64,
            "userVerification": "required",
            "allowCredentials": [],
        }
    })
}

/// Verifies a sign-in assertion and returns the account's user handle plus
/// whatever `expect` took from the pending ceremony.
pub(crate) async fn verify_sign_in<T>(
    state: &AppState,
    body: &Bytes,
    expect: impl FnOnce(Ceremony) -> Option<T>,
) -> Result<([u8; 32], T), ApiError> {
    let assertion: AssertionJson = parse(body)?;
    if assertion.ty != "public-key" || assertion.id != assertion.raw_id {
        return Err(BAD_REQUEST);
    }
    let raw_id = decode(&assertion.raw_id)?;
    let client_data = decode(&assertion.response.client_data_json)?;
    let auth_data = decode(&assertion.response.authenticator_data)?;
    let signature = decode(&assertion.response.signature)?;
    let user_handle = decode(
        assertion
            .response
            .user_handle
            .as_deref()
            .ok_or(BAD_REQUEST)?,
    )?;

    let challenge = webauthn::client_challenge(&client_data)?;
    let extra = state
        .ceremonies
        .take(&challenge)
        .and_then(expect)
        .ok_or(EXPIRED)?;

    let unknown = ApiError(StatusCode::UNAUTHORIZED, "unknown_passkey");
    let stored = db::find_passkey(&state.db, &raw_id).await?.ok_or(unknown)?;
    if stored.user_handle != user_handle {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unknown_passkey"));
    }

    let verified = state.rp.verify_assertion(
        &client_data,
        &auth_data,
        &signature,
        &challenge,
        StoredKey {
            public_key: &stored.public_key,
            sign_count: stored.sign_count,
            backup_eligible: stored.backup_eligible,
        },
    )?;
    if !db::record_sign_in(&state.db, &raw_id, verified.sign_count, verified.backed_up).await? {
        return Err(webauthn::Error::CounterRegression.into());
    }
    let handle = stored.user_handle.try_into().map_err(|_| BAD_REQUEST)?;
    Ok((handle, extra))
}

pub async fn signin_finish(State(state): Shared, body: Bytes) -> Result<Json<Value>, ApiError> {
    let result = async {
        let (user_handle, ()) = verify_sign_in(&state, &body, |c| match c {
            Ceremony::SignIn => Some(()),
            _ => None,
        })
        .await?;
        issue_grant(&state, user_handle)
    }
    .await;
    match result {
        Ok(grant) => {
            log_event("signin", "ok");
            Ok(Json(json!({ "grant": grant })))
        }
        Err(err) => {
            if err.1 == webauthn::Error::CounterRegression.code() {
                log_event(
                    "signin",
                    "refused reason=counter_regression possible_cloned_passkey",
                );
            } else {
                log_event("signin", &format!("refused reason={}", err.1));
            }
            Err(err)
        }
    }
}

pub async fn list_passkeys(
    State(state): Shared,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let grant = grant_from(&state, &headers)?;
    let passkeys = db::list_passkeys(&state.db, &grant.user_handle).await?;
    if passkeys.is_empty() {
        return Err(ApiError(StatusCode::GONE, "account_deleted"));
    }
    let list: Vec<Value> = passkeys
        .iter()
        .map(|p| {
            json!({
                "id": B64.encode(&p.credential_id),
                "nickname": p.nickname,
                "created_on": p.created_on,
                "synced": p.backed_up,
                "transports": p.transports,
            })
        })
        .collect();
    Ok(Json(json!({ "passkeys": list })))
}

pub async fn add_passkey_start(
    State(state): Shared,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let grant = grant_from(&state, &headers)?;
    let existing: Vec<Vec<u8>> = db::list_passkeys(&state.db, &grant.user_handle)
        .await?
        .into_iter()
        .map(|p| p.credential_id)
        .collect();
    if existing.is_empty() {
        return Err(ApiError(StatusCode::GONE, "account_deleted"));
    }
    let challenge = state
        .ceremonies
        .insert(Ceremony::AddPasskey {
            user_handle: grant.user_handle,
        })
        .map_err(|_| BUSY)?;
    Ok(Json(creation_options(
        &state,
        &challenge,
        &grant.user_handle,
        &existing,
    )))
}

pub async fn add_passkey_finish(
    State(state): Shared,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let result = async {
        let grant = grant_from(&state, &headers)?;
        let (reg, ()) = verify_registration(&state, &body, |c| match c {
            Ceremony::AddPasskey { user_handle } if user_handle == grant.user_handle => {
                Some((user_handle, ()))
            }
            _ => None,
        })?;
        db::add_passkey(
            &state.db,
            &reg.user_handle,
            &reg.credential,
            &reg.transports,
        )
        .await
        .map_err(insert_error)
    }
    .await;
    match result {
        Ok(()) => {
            log_event("passkey_add", "ok");
            Ok(Json(json!({ "ok": true })))
        }
        Err(err) => {
            log_event("passkey_add", &format!("refused reason={}", err.1));
            Err(err)
        }
    }
}

#[derive(Deserialize)]
struct RenameJson {
    nickname: Option<String>,
}

pub async fn rename_passkey(
    State(state): Shared,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let grant = grant_from(&state, &headers)?;
    let credential_id = decode(&id)?;
    let rename: RenameJson = parse(&body)?;
    let nickname = rename
        .nickname
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if let Some(name) = nickname
        && (name.chars().count() > 64 || name.chars().any(char::is_control))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_nickname"));
    }
    if !db::rename_passkey(&state.db, &grant.user_handle, &credential_id, nickname).await? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    log_event("passkey_rename", "ok");
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove_passkey(
    State(state): Shared,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let grant = grant_from(&state, &headers)?;
    let credential_id = decode(&id)?;
    match db::remove_passkey(&state.db, &grant.user_handle, &credential_id).await? {
        RemoveOutcome::NotFound => Err(ApiError(StatusCode::NOT_FOUND, "not_found")),
        RemoveOutcome::Removed => {
            log_event("passkey_remove", "ok");
            Ok(Json(json!({ "account_deleted": false })))
        }
        RemoveOutcome::AccountDeleted => {
            let handle = grant.user_handle;
            state.grants.remove_where(|g| g.user_handle == handle);
            log_event("account_delete", "ok");
            Ok(Json(json!({ "account_deleted": true })))
        }
    }
}
