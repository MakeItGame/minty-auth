//! PostgreSQL storage for accounts and passkeys.
//!
//! Every query takes only values that PRIVACY.md allows to be stored. No
//! request data (addresses, headers, labels) is ever passed in here.

use sqlx::{PgPool, Row};

use crate::webauthn::NewCredential;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// A stored passkey, as needed to check a sign-in.
#[derive(Debug, Clone)]
pub struct StoredPasskey {
    pub user_handle: Vec<u8>,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub backup_eligible: bool,
}

/// A passkey as shown on the account page.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PasskeySummary {
    #[serde(skip)]
    pub credential_id: Vec<u8>,
    pub nickname: Option<String>,
    pub created_on: String,
    pub backed_up: bool,
    pub transports: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RemoveOutcome {
    NotFound,
    Removed,
    AccountDeleted,
}

#[derive(Debug)]
pub enum InsertError {
    /// The credential ID is already registered.
    Duplicate,
    /// The account no longer exists.
    NoAccount,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for InsertError {
    fn from(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &err {
            match db.code().as_deref() {
                Some("23505") => return InsertError::Duplicate,
                Some("23503") => return InsertError::NoAccount,
                _ => {}
            }
        }
        InsertError::Db(err)
    }
}

async fn insert_passkey<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user_handle: &[u8],
    credential: &NewCredential,
    transports: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO passkeys
            (credential_id, user_handle, public_key, sign_count, transports,
             backup_eligible, backed_up)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&credential.id)
    .bind(user_handle)
    .bind(&credential.public_key)
    .bind(i64::from(credential.sign_count))
    .bind(transports)
    .bind(credential.backup_eligible)
    .bind(credential.backed_up)
    .execute(executor)
    .await?;
    Ok(())
}

/// Creates an account together with its first passkey.
pub async fn create_account(
    pool: &PgPool,
    user_handle: &[u8; 32],
    credential: &NewCredential,
    transports: &[String],
) -> Result<(), InsertError> {
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO accounts (user_handle) VALUES ($1)")
        .bind(user_handle.as_slice())
        .execute(&mut *tx)
        .await?;
    insert_passkey(&mut *tx, user_handle, credential, transports).await?;
    tx.commit().await?;
    Ok(())
}

/// Adds another passkey to an existing account.
pub async fn add_passkey(
    pool: &PgPool,
    user_handle: &[u8; 32],
    credential: &NewCredential,
    transports: &[String],
) -> Result<(), InsertError> {
    insert_passkey(pool, user_handle, credential, transports).await?;
    Ok(())
}

pub async fn find_passkey(
    pool: &PgPool,
    credential_id: &[u8],
) -> Result<Option<StoredPasskey>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT user_handle, public_key, sign_count, backup_eligible
         FROM passkeys WHERE credential_id = $1",
    )
    .bind(credential_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| StoredPasskey {
        user_handle: row.get("user_handle"),
        public_key: row.get("public_key"),
        sign_count: u32::try_from(row.get::<i64, _>("sign_count")).unwrap_or(u32::MAX),
        backup_eligible: row.get("backup_eligible"),
    }))
}

/// Records a sign-in's counter and backup state. Returns false if another
/// sign-in raced ahead with an equal or higher counter, which is treated as a
/// counter regression.
pub async fn record_sign_in(
    pool: &PgPool,
    credential_id: &[u8],
    sign_count: u32,
    backed_up: bool,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE passkeys SET sign_count = $2, backed_up = $3
         WHERE credential_id = $1 AND (sign_count < $2 OR (sign_count = 0 AND $2 = 0))",
    )
    .bind(credential_id)
    .bind(i64::from(sign_count))
    .bind(backed_up)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn list_passkeys(
    pool: &PgPool,
    user_handle: &[u8],
) -> Result<Vec<PasskeySummary>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT credential_id, nickname, to_char(created_on, 'YYYY-MM-DD') AS created_on,
                backed_up, transports
         FROM passkeys WHERE user_handle = $1
         ORDER BY created_on, credential_id",
    )
    .bind(user_handle)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| PasskeySummary {
            credential_id: row.get("credential_id"),
            nickname: row.get("nickname"),
            created_on: row.get("created_on"),
            backed_up: row.get("backed_up"),
            transports: row.get("transports"),
        })
        .collect())
}

/// Sets or clears a passkey's nickname. Returns false if the passkey isn't
/// on this account.
pub async fn rename_passkey(
    pool: &PgPool,
    user_handle: &[u8],
    credential_id: &[u8],
    nickname: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE passkeys SET nickname = $3 WHERE user_handle = $1 AND credential_id = $2",
    )
    .bind(user_handle)
    .bind(credential_id)
    .bind(nickname)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Removes a passkey. Removing the last one deletes the account.
pub async fn remove_passkey(
    pool: &PgPool,
    user_handle: &[u8],
    credential_id: &[u8],
) -> Result<RemoveOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Lock the account so two concurrent removals can't both see "one left".
    let account = sqlx::query("SELECT 1 FROM accounts WHERE user_handle = $1 FOR UPDATE")
        .bind(user_handle)
        .fetch_optional(&mut *tx)
        .await?;
    if account.is_none() {
        return Ok(RemoveOutcome::NotFound);
    }
    let removed = sqlx::query("DELETE FROM passkeys WHERE user_handle = $1 AND credential_id = $2")
        .bind(user_handle)
        .bind(credential_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if removed == 0 {
        return Ok(RemoveOutcome::NotFound);
    }
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_handle = $1")
        .bind(user_handle)
        .fetch_one(&mut *tx)
        .await?;
    let outcome = if remaining == 0 {
        sqlx::query("DELETE FROM accounts WHERE user_handle = $1")
            .bind(user_handle)
            .execute(&mut *tx)
            .await?;
        RemoveOutcome::AccountDeleted
    } else {
        RemoveOutcome::Removed
    };
    tx.commit().await?;
    Ok(outcome)
}

pub async fn account_exists(pool: &PgPool, user_handle: &[u8]) -> Result<bool, sqlx::Error> {
    let found = sqlx::query("SELECT 1 FROM accounts WHERE user_handle = $1")
        .bind(user_handle)
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}
