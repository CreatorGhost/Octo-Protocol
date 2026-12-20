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

/// Length of the display prefix derived from a raw key.
const PREFIX_LEN: usize = 8;

/// Canonical `(prefix, key_hash)` derived from a raw API key credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRepresentation {
    pub prefix: String,
    pub key_hash: String,
}

/// Error returned when a raw key cannot be canonicalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The raw key was empty or contained characters outside the allowed encoding.
    Malformed,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Malformed => write!(f, "malformed API key encoding"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Validate a raw API key and derive its canonical prefix and hash.
///
/// This is the single source of truth for key representation: create, lookup, list, and
/// revoke all derive the same `prefix` and `key_hash` from the same raw credential. Malformed
/// encodings are rejected before any lookup occurs. The raw credential is never returned,
/// persisted, or logged.
pub fn derive_key_representation(raw_key: &str) -> Result<KeyRepresentation, KeyError> {
    if raw_key.is_empty() || !raw_key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(KeyError::Malformed);
    }

    let prefix: String = raw_key.chars().take(PREFIX_LEN).collect();
    let key_hash = hex_encode(&Sha256::digest(raw_key.as_bytes()));

    Ok(KeyRepresentation { prefix, key_hash })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Insert a freshly minted key (hash + prefix only) and return the stored row.
pub async fn create(
    pool: &PgPool,
    wallet_id: Uuid,
    prefix: &str,
    key_hash: &str,
    scopes: &[String],
    expires_at: Option<DateTime<Utc>>,
) -> sqlx::Result<ApiKey> {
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
