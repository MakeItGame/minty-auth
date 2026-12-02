//! The two kinds of server keys, both kept outside the database:
//!
//! - The **per-site ID key** (`NULLSIGN_HMAC_KEY_FILE`): 32 bytes that turn an
//!   account and a site into that site's user ID. Generated once by the
//!   operator, backed up offline and never rotated: losing or changing it
//!   gives everyone a new ID at every site.
//! - The **token-signing keys** (`NULLSIGN_KEYS_DIR`): ES256 keys for ID tokens.
//!   Every key in the directory is published at the JWKS endpoint and the
//!   newest one signs. They can be rotated at any time.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use hmac::{Hmac, Mac};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const KEY_SUFFIX: &str = ".es256";

/// One token-signing key and its published key ID.
pub struct TokenKey {
    pub kid: String,
    key: SigningKey,
}

impl TokenKey {
    fn new(key: SigningKey) -> Self {
        let kid = thumbprint(&key);
        Self { kid, key }
    }

    fn public_jwk(&self) -> Value {
        let point = self.key.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": B64.encode(point.x().expect("uncompressed point")),
            "y": B64.encode(point.y().expect("uncompressed point")),
            "kid": self.kid,
            "use": "sig",
            "alg": "ES256",
        })
    }
}

/// The RFC 7638 JWK thumbprint, used as the key ID.
fn thumbprint(key: &SigningKey) -> String {
    let point = key.verifying_key().to_encoded_point(false);
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        B64.encode(point.x().expect("uncompressed point")),
        B64.encode(point.y().expect("uncompressed point")),
    );
    B64.encode(Sha256::digest(canonical.as_bytes()))
}

pub struct Keys {
    /// Oldest first; the last one signs.
    signing: Vec<TokenKey>,
    hmac: [u8; 32],
}

impl Keys {
    /// Loads both keys. Creates the first signing key if the directory has
    /// none. Never creates the per-site ID key: that must be made and backed
    /// up by the operator.
    pub fn load(keys_dir: &Path, hmac_file: &Path) -> Result<Self, String> {
        let hmac = load_hmac_key(hmac_file)?;
        let mut signing = load_signing_keys(keys_dir)?;
        if signing.is_empty() {
            let path = create_signing_key(keys_dir)?;
            println!("created token-signing key {}", path.display());
            signing = load_signing_keys(keys_dir)?;
        }
        Ok(Self { signing, hmac })
    }

    /// Builds keys from values in memory, for tests.
    pub fn from_parts(signing: Vec<SigningKey>, hmac: [u8; 32]) -> Self {
        assert!(!signing.is_empty());
        Self {
            signing: signing.into_iter().map(TokenKey::new).collect(),
            hmac,
        }
    }

    /// Random keys, for tests.
    pub fn random() -> Self {
        let mut hmac = [0u8; 32];
        OsRng.fill_bytes(&mut hmac);
        Self::from_parts(vec![SigningKey::random(&mut OsRng)], hmac)
    }

    fn active(&self) -> &TokenKey {
        self.signing.last().expect("at least one signing key")
    }

    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self
            .signing
            .iter()
            .rev()
            .map(TokenKey::public_jwk)
            .collect();
        json!({ "keys": keys })
    }

    /// Signs `claims` as a compact JWS with ES256.
    pub fn sign_jwt(&self, claims: &Value) -> String {
        let key = self.active();
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": key.kid });
        let signing_input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let signature: Signature = key.key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", B64.encode(signature.to_bytes()))
    }

    /// The user ID a site sees: HMAC-SHA256(key, sector_id || user_handle).
    /// The handle is always 32 bytes and comes last, so the input is
    /// unambiguous.
    pub fn pairwise_sub(&self, sector_id: &str, user_handle: &[u8; 32]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.hmac).expect("any key length");
        mac.update(sector_id.as_bytes());
        mac.update(user_handle);
        B64.encode(mac.finalize().into_bytes())
    }
}

/// Reads the per-site ID key: 32 raw bytes, or base64 / base64url text that
/// decodes to 32 bytes (for example from `openssl rand -base64 32`).
pub fn load_hmac_key(path: &Path) -> Result<[u8; 32], String> {
    let bytes = fs::read(path).map_err(|e| {
        format!(
            "could not read the per-site ID key at {}: {e}. Create it once with \
             `openssl rand -base64 32` and back it up offline.",
            path.display()
        )
    })?;
    parse_hmac_key(&bytes).ok_or_else(|| {
        format!(
            "{} must hold exactly 32 bytes, raw or base64-encoded",
            path.display()
        )
    })
}

fn parse_hmac_key(bytes: &[u8]) -> Option<[u8; 32]> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let text = text.trim();
        let decoded = STANDARD
            .decode(text)
            .ok()
            .or_else(|| B64.decode(text.trim_end_matches('=')).ok());
        if let Some(key) = decoded.and_then(|d| <[u8; 32]>::try_from(d).ok()) {
            return Some(key);
        }
    }
    bytes.try_into().ok()
}

fn load_signing_keys(dir: &Path) -> Result<Vec<TokenKey>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("could not read {}: {e}", dir.display())),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(KEY_SUFFIX) && !n.starts_with('.'))
        })
        .collect();
    // Names start with the creation date, so sorting puts the newest last.
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("could not read {}: {e}", path.display()))?;
            let bytes = B64
                .decode(text.trim())
                .map_err(|_| format!("{} is not a valid key file", path.display()))?;
            let key = SigningKey::from_slice(&bytes)
                .map_err(|_| format!("{} is not a valid P-256 key", path.display()))?;
            Ok(TokenKey::new(key))
        })
        .collect()
}

/// Writes a new signing key to `dir` and returns its path. The server picks
/// it up as the active key on its next start.
pub fn create_signing_key(dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let key = SigningKey::random(&mut OsRng);
    let mut tag = [0u8; 4];
    OsRng.fill_bytes(&mut tag);
    let name = format!("{}-{}{KEY_SUFFIX}", today(), hex(&tag));
    let path = dir.join(&name);
    let tmp = dir.join(format!(".{name}.tmp"));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
    file.write_all(B64.encode(key.to_bytes()).as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    Ok(path)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Today's date (UTC) as YYYYMMDD.
fn today() -> String {
    let days = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86_400) as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}{m:02}{d:02}")
}

/// Converts days since 1970-01-01 to a calendar date (Howard Hinnant's
/// algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{VerifyingKey, signature::Verifier};

    #[test]
    fn dates_are_correct() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_789), (2026, 12, 2));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn hmac_key_accepts_raw_and_base64() {
        let raw = [7u8; 32];
        assert_eq!(parse_hmac_key(&raw), Some(raw));
        let text = format!("{}\n", STANDARD.encode(raw));
        assert_eq!(parse_hmac_key(text.as_bytes()), Some(raw));
        assert_eq!(parse_hmac_key(B64.encode(raw).as_bytes()), Some(raw));
        assert_eq!(parse_hmac_key(b"too short"), None);
        assert_eq!(parse_hmac_key(STANDARD.encode([1u8; 16]).as_bytes()), None);
    }

    #[test]
    fn pairwise_ids_differ_by_site_and_are_stable() {
        let keys = Keys::random();
        let alice = [1u8; 32];
        let bob = [2u8; 32];
        let a1 = keys.pairwise_sub("shop.example", &alice);
        assert_eq!(a1, keys.pairwise_sub("shop.example", &alice));
        assert_ne!(a1, keys.pairwise_sub("blog.example", &alice));
        assert_ne!(a1, keys.pairwise_sub("shop.example", &bob));
        assert_eq!(a1.len(), 43);
        let other = Keys::random();
        assert_ne!(a1, other.pairwise_sub("shop.example", &alice));
    }

    #[test]
    fn jwts_verify_with_the_published_key() {
        let keys = Keys::random();
        let jwt = keys.sign_jwt(&json!({ "sub": "x" }));
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        let jwk = &keys.jwks()["keys"][0];
        assert_eq!(header["kid"], jwk["kid"]);

        let mut point = vec![4u8];
        point.extend(B64.decode(jwk["x"].as_str().unwrap()).unwrap());
        point.extend(B64.decode(jwk["y"].as_str().unwrap()).unwrap());
        let verifying = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let signature = Signature::from_slice(&B64.decode(parts[2]).unwrap()).unwrap();
        let input = format!("{}.{}", parts[0], parts[1]);
        verifying.verify(input.as_bytes(), &signature).unwrap();
    }

    #[test]
    fn key_directory_round_trip_and_rotation() {
        let dir =
            std::env::temp_dir().join(format!("nullsign-keys-{}", hex(&rand::random::<[u8; 8]>())));
        let hmac_file = dir.join("hmac_key");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&hmac_file, STANDARD.encode([9u8; 32])).unwrap();

        let first = Keys::load(&dir, &hmac_file).unwrap();
        assert_eq!(first.signing.len(), 1, "first start creates a key");
        let again = Keys::load(&dir, &hmac_file).unwrap();
        assert_eq!(again.active().kid, first.active().kid, "and reuses it");

        // A rotated key sorts after the first one (same day, so make sure
        // the name sorts later).
        let newer = create_signing_key(&dir).unwrap();
        let renamed = dir.join(format!("99999999-ffffffff{KEY_SUFFIX}"));
        fs::rename(&newer, &renamed).unwrap();
        let rotated = Keys::load(&dir, &hmac_file).unwrap();
        assert_eq!(rotated.signing.len(), 2);
        assert_ne!(rotated.active().kid, first.active().kid);
        assert_eq!(rotated.jwks()["keys"].as_array().unwrap().len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&renamed).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "key files are private");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
