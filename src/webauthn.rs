//! WebAuthn verification for passkey registration and sign-in.
//!
//! Only what Nullsign needs is implemented: attestation `none` (attestation
//! statements are ignored and never stored), discoverable credentials, user
//! verification always required, and the ES256, EdDSA and RS256 algorithms.
//! The cryptography itself comes from the RustCrypto crates.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ciborium::Value;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// COSE algorithm identifier for ECDSA P-256 with SHA-256.
pub const ALG_ES256: i64 = -7;
/// COSE algorithm identifier for Ed25519.
pub const ALG_EDDSA: i64 = -8;
/// COSE algorithm identifier for RSASSA-PKCS1-v1_5 with SHA-256.
pub const ALG_RS256: i64 = -257;
/// Accepted algorithms, in order of preference.
pub const ALLOWED_ALGS: [i64; 3] = [ALG_EDDSA, ALG_ES256, ALG_RS256];

/// Credential IDs longer than this are rejected (WebAuthn level 3 limit).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// Why a WebAuthn response was rejected. The code is safe to log and to
/// return to the browser: it never contains request data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    WrongType,
    WrongChallenge,
    WrongOrigin,
    CrossOrigin,
    WrongRpId,
    UserNotPresent,
    UserNotVerified,
    BadBackupFlags,
    BackupEligibilityChanged,
    MissingCredential,
    CredentialIdMismatch,
    UnsupportedAlgorithm,
    BadPublicKey,
    BadSignature,
    CounterRegression,
}

impl Error {
    /// Short machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Error::Malformed => "malformed",
            Error::WrongType => "wrong_type",
            Error::WrongChallenge => "wrong_challenge",
            Error::WrongOrigin => "wrong_origin",
            Error::CrossOrigin => "cross_origin",
            Error::WrongRpId => "wrong_rp_id",
            Error::UserNotPresent => "user_not_present",
            Error::UserNotVerified => "user_not_verified",
            Error::BadBackupFlags => "bad_backup_flags",
            Error::BackupEligibilityChanged => "backup_eligibility_changed",
            Error::MissingCredential => "missing_credential",
            Error::CredentialIdMismatch => "credential_id_mismatch",
            Error::UnsupportedAlgorithm => "unsupported_algorithm",
            Error::BadPublicKey => "bad_public_key",
            Error::BadSignature => "bad_signature",
            Error::CounterRegression => "counter_regression",
        }
    }
}

/// The relying party: Nullsign itself.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    rp_id: String,
    origin: String,
    rp_id_hash: [u8; 32],
}

/// A credential that passed registration checks. Only these fields are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    pub id: Vec<u8>,
    /// The COSE public key, exactly as the authenticator sent it.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

/// The result of a verified sign-in assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub sign_count: u32,
    pub backed_up: bool,
}

/// What is stored about a passkey and needed to check an assertion.
#[derive(Debug, Clone, Copy)]
pub struct StoredKey<'a> {
    pub public_key: &'a [u8],
    pub sign_count: u32,
    pub backup_eligible: bool,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    ty: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

impl RelyingParty {
    /// `rp_id` is a bare host such as `auth.example.com`; `origin` is the full
    /// origin pages are served from, such as `https://auth.example.com`.
    pub fn new(rp_id: &str, origin: &str) -> Self {
        Self {
            rp_id: rp_id.to_string(),
            origin: origin.trim_end_matches('/').to_string(),
            rp_id_hash: Sha256::digest(rp_id.as_bytes()).into(),
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Checks a registration (`navigator.credentials.create`) response.
    pub fn verify_registration(
        &self,
        client_data_json: &[u8],
        attestation_object: &[u8],
        expected_challenge: &[u8; 32],
    ) -> Result<NewCredential, Error> {
        self.check_client_data(client_data_json, "webauthn.create", expected_challenge)?;

        // The attestation statement is deliberately ignored: registration asks
        // for attestation "none" and the authenticator model is never stored.
        let auth_data = attestation_auth_data(attestation_object)?;
        let parsed = AuthData::parse(&auth_data)?;
        self.check_flags(&parsed)?;
        let attested = parsed.attested.ok_or(Error::MissingCredential)?;

        let (alg, _) = parse_cose_key(attested.cose_key)?;
        if !ALLOWED_ALGS.contains(&alg) {
            return Err(Error::UnsupportedAlgorithm);
        }

        Ok(NewCredential {
            id: attested.credential_id.to_vec(),
            public_key: attested.cose_key.to_vec(),
            sign_count: parsed.sign_count,
            backup_eligible: parsed.flags & FLAG_BE != 0,
            backed_up: parsed.flags & FLAG_BS != 0,
        })
    }

    /// Checks a sign-in (`navigator.credentials.get`) response against the
    /// stored passkey, including the signature counter.
    pub fn verify_assertion(
        &self,
        client_data_json: &[u8],
        authenticator_data: &[u8],
        signature: &[u8],
        expected_challenge: &[u8; 32],
        stored: StoredKey<'_>,
    ) -> Result<VerifiedAssertion, Error> {
        self.check_client_data(client_data_json, "webauthn.get", expected_challenge)?;

        let parsed = AuthData::parse(authenticator_data)?;
        self.check_flags(&parsed)?;
        let backup_eligible = parsed.flags & FLAG_BE != 0;
        if backup_eligible != stored.backup_eligible {
            return Err(Error::BackupEligibilityChanged);
        }

        let (_, key) = parse_cose_key(stored.public_key)?;
        let mut signed = Vec::with_capacity(authenticator_data.len() + 32);
        signed.extend_from_slice(authenticator_data);
        signed.extend_from_slice(&Sha256::digest(client_data_json));
        key.verify(&signed, signature)?;

        check_counter(stored.sign_count, parsed.sign_count)?;

        Ok(VerifiedAssertion {
            sign_count: parsed.sign_count,
            backed_up: parsed.flags & FLAG_BS != 0,
        })
    }

    fn check_client_data(
        &self,
        raw: &[u8],
        expected_type: &str,
        expected_challenge: &[u8; 32],
    ) -> Result<(), Error> {
        let client_data: ClientData = serde_json::from_slice(raw).map_err(|_| Error::Malformed)?;
        if client_data.ty != expected_type {
            return Err(Error::WrongType);
        }
        let challenge = B64
            .decode(client_data.challenge.as_bytes())
            .map_err(|_| Error::WrongChallenge)?;
        if challenge.as_slice() != expected_challenge.as_slice() {
            return Err(Error::WrongChallenge);
        }
        if client_data.origin != self.origin {
            return Err(Error::WrongOrigin);
        }
        if client_data.cross_origin == Some(true) {
            return Err(Error::CrossOrigin);
        }
        Ok(())
    }

    fn check_flags(&self, auth_data: &AuthData<'_>) -> Result<(), Error> {
        if auth_data.rp_id_hash != self.rp_id_hash {
            return Err(Error::WrongRpId);
        }
        if auth_data.flags & FLAG_UP == 0 {
            return Err(Error::UserNotPresent);
        }
        if auth_data.flags & FLAG_UV == 0 {
            return Err(Error::UserNotVerified);
        }
        if auth_data.flags & FLAG_BS != 0 && auth_data.flags & FLAG_BE == 0 {
            return Err(Error::BadBackupFlags);
        }
        Ok(())
    }
}

/// Reads the challenge from `clientDataJSON` without checking anything else,
/// so the matching pending ceremony can be looked up (and consumed).
pub fn client_challenge(client_data_json: &[u8]) -> Result<[u8; 32], Error> {
    let client_data: ClientData =
        serde_json::from_slice(client_data_json).map_err(|_| Error::Malformed)?;
    let bytes = B64
        .decode(client_data.challenge.as_bytes())
        .map_err(|_| Error::WrongChallenge)?;
    bytes.try_into().map_err(|_| Error::WrongChallenge)
}

/// Signature counter rule: a counter of zero on both sides means the
/// authenticator doesn't count (synced passkeys). Otherwise the counter must
/// go up, or the key may have been cloned.
pub fn check_counter(stored: u32, received: u32) -> Result<(), Error> {
    if stored == 0 && received == 0 {
        return Ok(());
    }
    if received > stored {
        Ok(())
    } else {
        Err(Error::CounterRegression)
    }
}

fn attestation_auth_data(attestation_object: &[u8]) -> Result<Vec<u8>, Error> {
    let value: Value = ciborium::from_reader(attestation_object).map_err(|_| Error::Malformed)?;
    let Value::Map(entries) = value else {
        return Err(Error::Malformed);
    };
    for (key, value) in entries {
        if key.as_text() == Some("authData") {
            return match value {
                Value::Bytes(bytes) => Ok(bytes),
                _ => Err(Error::Malformed),
            };
        }
    }
    Err(Error::Malformed)
}

struct AttestedCredential<'a> {
    credential_id: &'a [u8],
    cose_key: &'a [u8],
}

struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    flags: u8,
    sign_count: u32,
    attested: Option<AttestedCredential<'a>>,
}

impl<'a> AuthData<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < 37 {
            return Err(Error::Malformed);
        }
        let rp_id_hash = &data[..32];
        let flags = data[32];
        let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
        let mut rest = &data[37..];

        let attested = if flags & FLAG_AT != 0 {
            // AAGUID (16 bytes) is skipped and never stored.
            if rest.len() < 18 {
                return Err(Error::Malformed);
            }
            let id_len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
            rest = &rest[18..];
            if id_len == 0 || id_len > MAX_CREDENTIAL_ID_LEN || rest.len() < id_len {
                return Err(Error::Malformed);
            }
            let credential_id = &rest[..id_len];
            rest = &rest[id_len..];

            let before = rest.len();
            let mut reader = rest;
            let _: Value = ciborium::from_reader(&mut reader).map_err(|_| Error::Malformed)?;
            let used = before - reader.len();
            let cose_key = &rest[..used];
            rest = &rest[used..];
            Some(AttestedCredential {
                credential_id,
                cose_key,
            })
        } else {
            None
        };

        if flags & FLAG_ED != 0 {
            // Extension outputs: must be one CBOR map and nothing after it.
            let mut reader = rest;
            let value: Value = ciborium::from_reader(&mut reader).map_err(|_| Error::Malformed)?;
            if !value.is_map() || !reader.is_empty() {
                return Err(Error::Malformed);
            }
        } else if !rest.is_empty() {
            return Err(Error::Malformed);
        }

        Ok(Self {
            rp_id_hash,
            flags,
            sign_count,
            attested,
        })
    }
}

enum PublicKey {
    Es256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rs256(rsa::pkcs1v15::VerifyingKey<Sha256>),
}

impl PublicKey {
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        match self {
            PublicKey::Es256(key) => {
                use p256::ecdsa::signature::Verifier;
                let sig =
                    p256::ecdsa::Signature::from_der(signature).map_err(|_| Error::BadSignature)?;
                key.verify(message, &sig).map_err(|_| Error::BadSignature)
            }
            PublicKey::Ed25519(key) => {
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| Error::BadSignature)?;
                key.verify_strict(message, &sig)
                    .map_err(|_| Error::BadSignature)
            }
            PublicKey::Rs256(key) => {
                use rsa::signature::Verifier;
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| Error::BadSignature)?;
                key.verify(message, &sig).map_err(|_| Error::BadSignature)
            }
        }
    }
}

fn cose_int(entries: &[(Value, Value)], label: i64) -> Option<i64> {
    cose_get(entries, label)
        .and_then(|v| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
}

fn cose_bytes(entries: &[(Value, Value)], label: i64) -> Option<&[u8]> {
    cose_get(entries, label)
        .and_then(|v| v.as_bytes())
        .map(Vec::as_slice)
}

fn cose_get(entries: &[(Value, Value)], label: i64) -> Option<&Value> {
    entries.iter().find_map(|(k, v)| {
        let key = k.as_integer().and_then(|i| i64::try_from(i).ok())?;
        (key == label).then_some(v)
    })
}

fn parse_cose_key(bytes: &[u8]) -> Result<(i64, PublicKey), Error> {
    let value: Value = ciborium::from_reader(bytes).map_err(|_| Error::BadPublicKey)?;
    let Value::Map(entries) = value else {
        return Err(Error::BadPublicKey);
    };
    let kty = cose_int(&entries, 1).ok_or(Error::BadPublicKey)?;
    let alg = cose_int(&entries, 3).ok_or(Error::BadPublicKey)?;

    let key = match (alg, kty) {
        (ALG_ES256, 2) => {
            if cose_int(&entries, -1) != Some(1) {
                return Err(Error::BadPublicKey);
            }
            let x = cose_bytes(&entries, -2).ok_or(Error::BadPublicKey)?;
            let y = cose_bytes(&entries, -3).ok_or(Error::BadPublicKey)?;
            if x.len() != 32 || y.len() != 32 {
                return Err(Error::BadPublicKey);
            }
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(x);
            sec1[33..].copy_from_slice(y);
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| Error::BadPublicKey)?;
            PublicKey::Es256(key)
        }
        (ALG_EDDSA, 1) => {
            if cose_int(&entries, -1) != Some(6) {
                return Err(Error::BadPublicKey);
            }
            let x: [u8; 32] = cose_bytes(&entries, -2)
                .ok_or(Error::BadPublicKey)?
                .try_into()
                .map_err(|_| Error::BadPublicKey)?;
            let key =
                ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| Error::BadPublicKey)?;
            if key.is_weak() {
                return Err(Error::BadPublicKey);
            }
            PublicKey::Ed25519(key)
        }
        (ALG_RS256, 3) => {
            use rsa::traits::PublicKeyParts;
            let n = cose_bytes(&entries, -1).ok_or(Error::BadPublicKey)?;
            let e = cose_bytes(&entries, -2).ok_or(Error::BadPublicKey)?;
            let key = rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(n),
                rsa::BigUint::from_bytes_be(e),
            )
            .map_err(|_| Error::BadPublicKey)?;
            if key.n().bits() < 2048 {
                return Err(Error::BadPublicKey);
            }
            PublicKey::Rs256(rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key))
        }
        (ALG_ES256 | ALG_EDDSA | ALG_RS256, _) => return Err(Error::BadPublicKey),
        _ => return Err(Error::UnsupportedAlgorithm),
    };
    Ok((alg, key))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testauth::{Algorithm, SoftAuthenticator};

    const ORIGIN: &str = "https://auth.example.com";
    const RP_ID: &str = "auth.example.com";

    fn rp() -> RelyingParty {
        RelyingParty::new(RP_ID, ORIGIN)
    }

    fn register(authenticator: &mut SoftAuthenticator) -> NewCredential {
        let challenge = [7u8; 32];
        let (cd, att) = authenticator.create(RP_ID, ORIGIN, &challenge);
        rp().verify_registration(&cd, &att, &challenge).unwrap()
    }

    #[test]
    fn registers_and_signs_in_with_every_algorithm() {
        for alg in [Algorithm::Es256, Algorithm::Ed25519, Algorithm::Rs256] {
            let mut authenticator = SoftAuthenticator::new(alg);
            let credential = register(&mut authenticator);
            assert_eq!(credential.id, authenticator.credential_id);

            let challenge = [9u8; 32];
            let assertion = authenticator.get(RP_ID, ORIGIN, &challenge);
            let verified = rp()
                .verify_assertion(
                    &assertion.client_data_json,
                    &assertion.authenticator_data,
                    &assertion.signature,
                    &challenge,
                    StoredKey {
                        public_key: &credential.public_key,
                        sign_count: credential.sign_count,
                        backup_eligible: credential.backup_eligible,
                    },
                )
                .unwrap();
            assert!(verified.sign_count > credential.sign_count);
        }
    }

    #[test]
    fn registration_rejects_bad_responses() {
        let challenge = [1u8; 32];
        type Tweak = Box<dyn Fn(&mut SoftAuthenticator)>;
        let cases: Vec<(Tweak, &str, &str, Error)> = vec![
            (
                Box::new(|_| {}),
                RP_ID,
                "https://evil.example",
                Error::WrongOrigin,
            ),
            (Box::new(|_| {}), "evil.example", ORIGIN, Error::WrongRpId),
            (
                Box::new(|a| a.flags &= !FLAG_UV),
                RP_ID,
                ORIGIN,
                Error::UserNotVerified,
            ),
            (
                Box::new(|a| a.flags &= !FLAG_UP),
                RP_ID,
                ORIGIN,
                Error::UserNotPresent,
            ),
            (
                Box::new(|a| a.flags = (a.flags | FLAG_BS) & !FLAG_BE),
                RP_ID,
                ORIGIN,
                Error::BadBackupFlags,
            ),
        ];
        for (tweak, rp_id, origin, expected) in cases {
            let mut authenticator = SoftAuthenticator::new(Algorithm::Es256);
            tweak(&mut authenticator);
            let (cd, att) = authenticator.create(rp_id, origin, &challenge);
            assert_eq!(
                rp().verify_registration(&cd, &att, &challenge),
                Err(expected)
            );
        }

        let mut authenticator = SoftAuthenticator::new(Algorithm::Es256);
        let (cd, att) = authenticator.create(RP_ID, ORIGIN, &challenge);
        assert_eq!(
            rp().verify_registration(&cd, &att, &[2u8; 32]),
            Err(Error::WrongChallenge)
        );
        // A get() response is not a create() response.
        let assertion = authenticator.get(RP_ID, ORIGIN, &challenge);
        assert_eq!(
            rp().verify_registration(&assertion.client_data_json, &att, &challenge),
            Err(Error::WrongType)
        );
    }

    #[test]
    fn assertion_rejects_bad_signature_and_counter_regression() {
        let mut authenticator = SoftAuthenticator::new(Algorithm::Es256);
        let credential = register(&mut authenticator);
        let challenge = [3u8; 32];
        let stored = StoredKey {
            public_key: &credential.public_key,
            sign_count: credential.sign_count,
            backup_eligible: credential.backup_eligible,
        };

        let mut assertion = authenticator.get(RP_ID, ORIGIN, &challenge);
        assertion.authenticator_data[36] ^= 0xff;
        assert!(
            rp().verify_assertion(
                &assertion.client_data_json,
                &assertion.authenticator_data,
                &assertion.signature,
                &challenge,
                stored,
            )
            .is_err()
        );

        let assertion = authenticator.get(RP_ID, ORIGIN, &challenge);
        let replayed = StoredKey {
            sign_count: u32::MAX - 1,
            ..stored
        };
        assert_eq!(
            rp().verify_assertion(
                &assertion.client_data_json,
                &assertion.authenticator_data,
                &assertion.signature,
                &challenge,
                replayed,
            ),
            Err(Error::CounterRegression)
        );

        let mut other = SoftAuthenticator::new(Algorithm::Es256);
        let other_key = register(&mut other).public_key;
        let assertion = authenticator.get(RP_ID, ORIGIN, &challenge);
        assert_eq!(
            rp().verify_assertion(
                &assertion.client_data_json,
                &assertion.authenticator_data,
                &assertion.signature,
                &challenge,
                StoredKey {
                    public_key: &other_key,
                    ..stored
                },
            ),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn counter_rules() {
        assert!(check_counter(0, 0).is_ok());
        assert!(check_counter(0, 1).is_ok());
        assert!(check_counter(5, 6).is_ok());
        assert_eq!(check_counter(5, 5), Err(Error::CounterRegression));
        assert_eq!(check_counter(5, 0), Err(Error::CounterRegression));
    }

    #[test]
    fn parses_extensions_after_the_public_key() {
        let mut authenticator = SoftAuthenticator::new(Algorithm::Ed25519);
        authenticator.extensions = true;
        let credential = register(&mut authenticator);
        assert_eq!(credential.id, authenticator.credential_id);
    }

    #[test]
    fn garbage_is_rejected_not_panicking() {
        let challenge = [0u8; 32];
        for bytes in [&b""[..], b"\xa0", b"\xff\xff", b"{}"] {
            assert!(rp().verify_registration(bytes, bytes, &challenge).is_err());
            assert!(client_challenge(bytes).is_err());
        }
        assert!(AuthData::parse(&[0u8; 36]).is_err());
        let mut data = vec![0u8; 37];
        data[32] = FLAG_AT;
        assert!(AuthData::parse(&data).is_err());
    }
}
