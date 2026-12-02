//! A software authenticator for tests. It produces the same bytes a real
//! passkey would, so the full sign-up and sign-in paths can be tested.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ciborium::Value;
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug)]
pub enum Algorithm {
    Es256,
    Ed25519,
    Rs256,
}

#[derive(Clone)]
enum Key {
    Es256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
    Rs256(Box<rsa::RsaPrivateKey>),
}

#[derive(Clone)]
pub struct SoftAuthenticator {
    key: Key,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub counter: u32,
    /// Synced passkeys never count: their counter stays at zero.
    pub counts: bool,
    pub flags: u8,
    pub extensions: bool,
}

pub struct Assertion {
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SoftAuthenticator {
    pub fn new(alg: Algorithm) -> Self {
        let key = match alg {
            Algorithm::Es256 => Key::Es256(p256::ecdsa::SigningKey::random(&mut OsRng)),
            Algorithm::Ed25519 => Key::Ed25519(ed25519_dalek::SigningKey::generate(&mut OsRng)),
            Algorithm::Rs256 => Key::Rs256(Box::new(
                rsa::RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa key"),
            )),
        };
        let mut credential_id = vec![0u8; 16];
        OsRng.fill_bytes(&mut credential_id);
        Self {
            key,
            credential_id,
            user_handle: Vec::new(),
            counter: 0,
            counts: true,
            // UP | UV
            flags: 0x05,
            extensions: false,
        }
    }

    fn cose_key(&self) -> Vec<u8> {
        let int = |i: i64| Value::Integer(i.into());
        let map = match &self.key {
            Key::Es256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                vec![
                    (int(1), int(2)),
                    (int(3), int(-7)),
                    (int(-1), int(1)),
                    (int(-2), Value::Bytes(point.x().unwrap().to_vec())),
                    (int(-3), Value::Bytes(point.y().unwrap().to_vec())),
                ]
            }
            Key::Ed25519(key) => vec![
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (
                    int(-2),
                    Value::Bytes(key.verifying_key().to_bytes().to_vec()),
                ),
            ],
            Key::Rs256(key) => {
                use rsa::traits::PublicKeyParts;
                vec![
                    (int(1), int(3)),
                    (int(3), int(-257)),
                    (int(-1), Value::Bytes(key.n().to_bytes_be())),
                    (int(-2), Value::Bytes(key.e().to_bytes_be())),
                ]
            }
        };
        cbor(&Value::Map(map))
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::Es256(key) => {
                use p256::ecdsa::signature::Signer;
                let sig: p256::ecdsa::Signature = key.sign(message);
                sig.to_der().as_bytes().to_vec()
            }
            Key::Ed25519(key) => {
                use ed25519_dalek::Signer;
                key.sign(message).to_bytes().to_vec()
            }
            Key::Rs256(key) => {
                use rsa::signature::{SignatureEncoding, Signer};
                let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new((**key).clone());
                signer.sign(message).to_vec()
            }
        }
    }

    fn client_data(ty: &str, origin: &str, challenge: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": ty,
            "challenge": B64.encode(challenge),
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    fn next_counter(&mut self) -> u32 {
        if self.counts {
            self.counter += 1;
        }
        self.counter
    }

    fn auth_data_header(&self, rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    /// Returns `(clientDataJSON, attestationObject)`.
    pub fn create(&mut self, rp_id: &str, origin: &str, challenge: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let counter = self.next_counter();
        let mut flags = self.flags | 0x40;
        if self.extensions {
            flags |= 0x80;
        }
        let mut auth_data = self.auth_data_header(rp_id, flags, counter);
        auth_data.extend_from_slice(&[0xAA; 16]); // AAGUID, must be ignored
        auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&self.cose_key());
        if self.extensions {
            auth_data.extend_from_slice(&cbor(&Value::Map(vec![(
                Value::Text("credProtect".into()),
                Value::Integer(2.into()),
            )])));
        }
        let attestation = cbor(&Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]));
        (
            Self::client_data("webauthn.create", origin, challenge),
            attestation,
        )
    }

    pub fn get(&mut self, rp_id: &str, origin: &str, challenge: &[u8]) -> Assertion {
        let counter = self.next_counter();
        let authenticator_data = self.auth_data_header(rp_id, self.flags, counter);
        let client_data_json = Self::client_data("webauthn.get", origin, challenge);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_json));
        Assertion {
            signature: self.sign(&signed),
            client_data_json,
            authenticator_data,
        }
    }
}

fn cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).unwrap();
    out
}
