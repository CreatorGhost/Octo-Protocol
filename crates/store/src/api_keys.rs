//! Per-wallet API key storage.
//!
//! Only the SHA-256 hash and a short display prefix are persisted; the plaintext key is shown
//! once at creation and never stored. Queries select an explicit column list so new columns
//! (including secret-adjacent ones) are never silently pulled into the `ApiKey` model.
//!
//! # Stored vs. returned representation
//!
//! Callers pass the raw credential to [`derive_key_representation`], which validates the
//! encoding and returns the canonical `(prefix, key_hash)` pair. The `prefix` is a short,
//! non-secret display identifier persisted alongside the hash; the `key_hash` is the SHA-256
//! digest used for lookup and revocation. The raw credential itself is never persisted or
//! logged — only these derived values cross the store boundary.

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::ApiKey;

/// Columns mapped by [`ApiKey`] — keep in sync with `crates/store/src/models.rs`.
const API_KEY_COLUMNS: &str =
    "id, wallet_id, prefix, key_hash, created_at, scopes, last_used_at, expires_at";

/// Error returned by API-key store operations.
///
/// Rotation races (duplicate key hash or a second active key for the same wallet) are mapped to
/// [`ApiKeyError::Conflict`] so callers can surface a conflict response instead of an internal
/// error. Raw key material is never included in any error.
#[derive(Debug)]
pub enum ApiKeyError {
    /// A uniqueness or one-active-key constraint was violated by a concurrent rotation.
    Conflict,
    /// Any other database error.
    Database(sqlx::Error),
}

impl From<sqlx::Error> for ApiKeyError {
    fn from(err: sqlx::Error) -> Self {
        if is_rotation_conflict(&err) {
            ApiKeyError::Conflict
        } else {
            ApiKeyError::Database(err)
        }
    }
}

impl std::fmt::Display for ApiKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiKeyError::Conflict => f.write_str("api key rotation conflict"),
            ApiKeyError::Database(err) => write!(f, "api key store error: {err}"),
        }
    }
}

impl std::error::Error for ApiKeyError {}

/// Detect unique-index and one-active-key constraint violations from a Postgres error.
fn is_rotation_conflict(err: &sqlx::Error) -> bool {
    let sqlx::Error::Database(db_err) = err else {
        return false;
    };
    // 23505 = unique_violation, 23514 = check_violation (active-key invariant).
    matches!(db_err.code().as_deref(), Some("23505") | Some("23514"))
}

/// Insert a freshly minted key (hash + prefix only) and return the stored row.
///
/// Returns [`ApiKeyError::Conflict`] when a concurrent rotation collides on the key hash or
/// violates the one-active-key invariant.
pub async fn create(
    pool: &PgPool,
    wallet_id: Uuid,
    prefix: &str,
    key_hash: &str,
    scopes: &[String],
    expires_at: Option<DateTime<Utc>>,
) -> Result<ApiKey, ApiKeyError> {
    let sql = format!(
        "INSERT INTO api_keys (wallet_id, prefix, key_hash, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, $5) RETURNING {API_KEY_COLUMNS}"
    );
    sqlx::query_as::<_, ApiKey>(&sql)
        .bind(wallet_id)
        .bind(prefix)
        .bind(key_hash)
        .bind(scopes)
        .bind(expires_at)
        .fetch_one(pool)
        .await
        .map_err(ApiKeyError::from)
}

/// Look up a key by its hash, ignoring revoked/expired rows.
pub async fn find_by_hash(pool: &PgPool, key_hash: &str) -> sqlx::Result<Option<ApiKey>> {
    let sql = format!(
        "SELECT {API_KEY_COLUMNS} FROM api_keys \
         WHERE key_hash = $1 AND revoked_at IS NULL \
         AND (expires_at IS NULL OR expires_at > now())"
    );
    sqlx::query_as::<_, ApiKey>(&sql)
        .bind(key_hash)
        .fetch_optional(pool)
        .await
}

/// Look up a key from a raw credential, rejecting malformed encodings before lookup.
pub async fn find_by_raw_key(pool: &PgPool, raw_key: &str) -> sqlx::Result<Option<ApiKey>> {
    let repr = match derive_key_representation(raw_key) {
        Ok(repr) => repr,
        Err(_) => return Ok(None),
    };
    find_by_hash(pool, &repr.key_hash).await
}

/// List every key for a wallet, newest first.
pub async fn list_for_wallet(pool: &PgPool, wallet_id: Uuid) -> sqlx::Result<Vec<ApiKey>> {
    let sql = format!(
        "SELECT {API_KEY_COLUMNS} FROM api_keys WHERE wallet_id = $1 ORDER BY created_at DESC"
    );
    sqlx::query_as::<_, ApiKey>(&sql)
        .bind(wallet_id)
        .fetch_all(pool)
        .await
}

/// Record a successful use of the key.
pub async fn touch_last_used(pool: &PgPool, id: Uuid) -> sqlx::Result<ApiKey> {
    let sql = format!(
        "UPDATE api_keys SET last_used_at = now() WHERE id = $1 RETURNING {API_KEY_COLUMNS}"
    );
    sqlx::query_as::<_, ApiKey>(&sql)
        .bind(id)
        .fetch_one(pool)
        .await
}
