//! Sites (OpenID Connect clients) and their storage.
//!
//! Sites are added only by the operator through the admin commands. A site
//! is either confidential (it has a client secret, kept as a SHA-256 hash) or
//! public (no secret, PKCE only, for apps that run in the browser or on a
//! phone).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use url::Url;

const MAX_REDIRECT_URIS: usize = 20;
const MAX_URI_LEN: usize = 512;

#[derive(Debug, Clone)]
pub struct Site {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub sector_id: String,
    pub secret_hash: Option<Vec<u8>>,
    pub created_on: String,
}

impl Site {
    pub fn is_public(&self) -> bool {
        self.secret_hash.is_none()
    }

    /// Checks a presented client secret in constant time.
    pub fn secret_matches(&self, secret: &str) -> bool {
        match &self.secret_hash {
            Some(hash) => hash_secret(secret).ct_eq(hash).into(),
            None => false,
        }
    }
}

pub fn hash_secret(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

/// A new random client secret: 32 bytes, base64url.
pub fn new_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

/// A new random client ID: 16 bytes, base64url.
pub fn new_client_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Checks a redirect URI for registration. Only HTTPS is allowed, except
/// plain HTTP on `localhost` for development. Redirect URIs are later
/// compared exactly, character for character.
pub fn check_redirect_uri(uri: &str) -> Result<(), String> {
    if uri.len() > MAX_URI_LEN {
        return Err(format!(
            "redirect URI is longer than {MAX_URI_LEN} characters"
        ));
    }
    let parsed = Url::parse(uri).map_err(|e| format!("{uri:?} is not a valid URL: {e}"))?;
    // The URL must already be in the form browsers and libraries send, or
    // the exact comparison would never match.
    if parsed.as_str() != uri {
        return Err(format!(
            "{uri:?} is not in normalized form; register {:?} instead",
            parsed.as_str()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("{uri:?} has no host"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback(host) => {}
        "http" => {
            return Err(format!(
                "{uri:?} must use https (http is allowed only on localhost)"
            ));
        }
        other => {
            return Err(format!(
                "{uri:?} uses scheme {other:?}; only https is allowed"
            ));
        }
    }
    if parsed.fragment().is_some() {
        return Err(format!("{uri:?} must not contain a #fragment"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{uri:?} must not contain a user name or password"));
    }
    Ok(())
}

pub fn check_name(name: &str) -> Result<(), String> {
    let count = name.chars().count();
    if name.trim() != name || !(1..=80).contains(&count) {
        return Err(
            "the site name must be 1 to 80 characters with no leading or trailing spaces".into(),
        );
    }
    if name.chars().any(char::is_control) {
        return Err("the site name must not contain control characters".into());
    }
    Ok(())
}

pub fn check_redirect_uris(uris: &[String]) -> Result<(), String> {
    if uris.is_empty() {
        return Err("give at least one --redirect-uri".into());
    }
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(format!("at most {MAX_REDIRECT_URIS} redirect URIs"));
    }
    for uri in uris {
        check_redirect_uri(uri)?;
    }
    Ok(())
}

/// The default sector for per-site user IDs: the host of the first HTTPS
/// redirect URI, so a site that is removed and added again keeps giving
/// people the same ID. A site with only `localhost` addresses gets a sector of
/// its own, so two development sites never share IDs.
pub fn default_sector(uris: &[String], client_id: &str) -> String {
    uris.iter()
        .filter_map(|u| Url::parse(u).ok())
        .find(|u| u.scheme() == "https")
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| format!("dev:{client_id}"))
}

fn from_row(row: sqlx::postgres::PgRow) -> Site {
    Site {
        client_id: row.get("client_id"),
        name: row.get("name"),
        redirect_uris: row.get("redirect_uris"),
        sector_id: row.get("sector_id"),
        secret_hash: row.get("secret_hash"),
        created_on: row.get("created_on"),
    }
}

const COLUMNS: &str = "client_id, name, redirect_uris, sector_id, secret_hash,
    to_char(created_on, 'YYYY-MM-DD') AS created_on";

pub async fn find(pool: &PgPool, client_id: &str) -> Result<Option<Site>, sqlx::Error> {
    if client_id.is_empty() || client_id.len() > 64 {
        return Ok(None);
    }
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM sites WHERE client_id = $1"))
        .bind(client_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(from_row))
}

pub async fn list(pool: &PgPool) -> Result<Vec<Site>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM sites ORDER BY created_on, name"
    ))
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

pub async fn insert(pool: &PgPool, site: &Site) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sites (client_id, name, redirect_uris, sector_id, secret_hash)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&site.client_id)
    .bind(&site.name)
    .bind(&site.redirect_uris)
    .bind(&site.sector_id)
    .bind(&site.secret_hash)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn remove(pool: &PgPool, client_id: &str) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("DELETE FROM sites WHERE client_id = $1")
        .bind(client_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn set_secret_hash(
    pool: &PgPool,
    client_id: &str,
    secret_hash: Option<&[u8]>,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE sites SET secret_hash = $2 WHERE client_id = $1")
        .bind(client_id)
        .bind(secret_hash)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn set_redirect_uris(
    pool: &PgPool,
    client_id: &str,
    uris: &[String],
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE sites SET redirect_uris = $2 WHERE client_id = $1")
        .bind(client_id)
        .bind(uris)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris_must_be_https_or_localhost() {
        for good in [
            "https://example.com/callback",
            "https://example.com/auth/callback?from=nullsign",
            "http://localhost:3000/callback",
            "http://127.0.0.1:8000/cb",
            "http://[::1]:8000/cb",
        ] {
            assert_eq!(check_redirect_uri(good), Ok(()), "{good}");
        }
        for bad in [
            "http://example.com/callback",
            "https://example.com/callback#x",
            "https://user:pw@example.com/cb",
            "javascript:alert(1)",
            "com.example.app:/callback",
            "https://EXAMPLE.com/callback",
            "https://example.com",
            "not a url",
        ] {
            assert!(check_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sector_defaults_to_the_https_host() {
        let uris = vec![
            "http://localhost:3000/cb".to_string(),
            "https://shop.example.com/cb".to_string(),
        ];
        assert_eq!(default_sector(&uris, "abc"), "shop.example.com");
        let dev = vec!["http://localhost:3000/cb".to_string()];
        assert_eq!(default_sector(&dev, "abc"), "dev:abc");
    }

    #[test]
    fn secrets_are_compared_by_hash() {
        let secret = new_secret();
        let site = Site {
            client_id: new_client_id(),
            name: "Example".into(),
            redirect_uris: vec![],
            sector_id: "example.com".into(),
            secret_hash: Some(hash_secret(&secret)),
            created_on: String::new(),
        };
        assert!(site.secret_matches(&secret));
        assert!(!site.secret_matches("wrong"));
        assert!(!site.is_public());
    }

    #[test]
    fn names_are_checked() {
        assert!(check_name("My Shop").is_ok());
        assert!(check_name("").is_err());
        assert!(check_name(" padded").is_err());
        assert!(check_name("bad\nname").is_err());
        assert!(check_name(&"x".repeat(81)).is_err());
    }
}
