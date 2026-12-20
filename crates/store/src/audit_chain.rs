//! Tamper-evident audit log: a per-user HMAC-SHA256 hash chain over `audit_logs` (migration 0029).
//!
//! Each row's `row_hash` is `HMAC(key, prev_hash || fields)`, and `audit_chain_heads` pins the
//! newest link under its own MAC. The key lives outside the database, so a DB-only attacker can't
//! forge links: editing a row breaks its hash, deleting one leaves a `seq` gap, and deleting from
//! the end disagrees with the head. Appends are serialized per user with a transaction-scoped
//! advisory lock, so concurrent writers produce one linear chain. Limitations: see
//! `docs/audit-log.md`.
//!
//! # Verification range behavior
//!
//! Verification walks a user's chain in batches of [`VERIFY_BATCH`] rows inside a single
//! `REPEATABLE READ, READ ONLY` transaction, so every batch observes the same snapshot. The
//! boundary state — the expected next `seq` and the previous `row_hash` — is carried explicitly
//! across batches: the first batch starts from [`GENESIS_PREV_HASH`] at `seq = 1`, and each
//! subsequent batch must continue from the exact `(last_seq, prev_hash)` left by the previous one.
//! A batch that starts at the wrong `seq` (a gap or a duplicate) or whose first row does not link
//! to the carried `prev_hash` fails verification rather than being accepted as a partial chain.
//! The final batch must also agree with the pinned head in `audit_chain_heads`; an empty chain is
//! reported as [`AuditChainStatus::Unchained`] when only legacy rows exist, and as intact when the
//! head is absent and no chained rows exist.

use crate::{Store, StoreError};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::{FromRow, Postgres, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Length of the audit chain HMAC key, in bytes.
pub const AUDIT_CHAIN_KEY_LEN: usize = 32;

/// `prev_hash` of the first row in every user's chain.
const GENESIS_PREV_HASH: [u8; 32] = [0u8; 32];
/// Domain separators so a row MAC can never be replayed as a head MAC (or vice versa).
const ROW_DOMAIN: &[u8] = b"octo/audit-row/v1";
const HEAD_DOMAIN: &[u8] = b"octo/audit-head/v1";
/// Advisory-lock namespace ("AUDT"), keeping the per-user lock clear of any other lock users.
const LOCK_NAMESPACE: i32 = 0x4155_4454;
/// Rows fetched per verification round trip.
const VERIFY_BATCH: i64 = 1000;

/// Secret HMAC key for the audit chain (`AUDIT_CHAIN_KEY`). Zeroized on drop, redacted in `Debug`.
#[derive(Clone)]
pub struct AuditChainKey(Zeroizing<[u8; AUDIT_CHAIN_KEY_LEN]>);

impl AuditChainKey {
    pub fn new(key: Zeroizing<[u8; AUDIT_CHAIN_KEY_LEN]>) -> Self {
        Self(key)
    }

    /// Build the HMAC state for this key. HMAC accepts any key length, so this only fails on a
    /// broken `hmac`/`sha2` build; surface it as a `StoreError` rather than panicking.
    fn mac(&self) -> Result<HmacSha256, StoreError> {
        <HmacSha256 as Mac>::new_from_slice(&self.0[..]).map_err(|_| StoreError::AuditChainCorrupt)
    }
}

impl std::fmt::Debug for AuditChainKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditChainKey(<redacted>)")
    }
}

/// Outcome of verifying one user's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditChainStatus {
    /// Every row links correctly and the last row matches the head.
    Intact,
    /// The user has only rows written before chaining existed; nothing to verify yet.
    Unchained,
    /// Verification failed. `seq` is the first chain position that failed, when there is one.
    Broken {
        seq: Option<i64>,
        reason: &'static str,
    },
}

/// Per-user verification result.
#[derive(Debug, Clone)]
pub struct AuditChainReport {
    pub user_id: Uuid,
    pub rows_verified: u64,
    pub unchained_rows: u64,
    pub status: AuditChainStatus,
}

/// The hashed fields of one audit row.
struct LinkFields<'a> {
    id: Uuid,
    user_id: Uuid,
    seq: i64,
    action: &'a str,
    category: &'a str,
    target: Option<&'a str>,
    ip_address: Option<&'a str>,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ChainRow {
    id: Uuid,
    user_id: Uuid,
    seq: i64,
    prev_hash: Option<Vec<u8>>,
    row_hash: Option<Vec<u8>>,
    action: String,
    category: String,
    target: Option<String>,
    ip_address: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct LegacyRow {
    id: Uuid,
    action: String,
    category: String,
    target: Option<String>,
    ip_address: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct HeadRow {
    seq: i64,
    row_hash: Vec<u8>,
    head_mac: Vec<u8>,
}

/// Length-prefixed string, so field boundaries can't be shifted between adjacent fields.
fn put_str(mac: &mut HmacSha256, s: &str) {
    mac.update(&(s.len() as u64).to_be_bytes());
    mac.update(s.as_bytes());
}

/// Tagged optional string, so `None` and `Some("")` hash differently.
fn put_opt(mac: &mut HmacSha256, s: Option<&str>) {
    match s {
        None => mac.update(&[0]),
        Some(s) => {
            mac.update(&[1]);
            put_str(mac, s);
        }
    }
}

fn finish(mac: HmacSha256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn row_hash(
    key: &AuditChainKey,
    prev_hash: &[u8; 32],
    f: &LinkFields<'_>,
) -> Result<[u8; 32], StoreError> {
    let mut mac = key.mac()?;
    mac.update(ROW_DOMAIN);
    mac.update(prev_hash);
    mac.update(f.id.as_bytes());
    mac.update(f.user_id.as_bytes());
    mac.update(&f.seq.to_be_bytes());
    // Postgres stores microseconds, so that is the precision that round-trips.
    mac.update(&f.created_at.timestamp_micros().to_be_bytes());
    put_str(&mut mac, f.action);
    put_str(&mut mac, f.category);
    put_opt(&mut mac, f.target);
    put_opt(&mut mac, f.ip_address);
    Ok(finish(mac))
}

fn head_mac(
    key: &AuditChainKey,
    user_id: Uuid,
    seq: i64,
    row_hash: &[u8; 32],
) -> Result<[u8; 32], StoreError> {
    let mut mac = key.mac()?;
    mac.update(HEAD_DOMAIN);
    mac.update(user_id.as_bytes());
    mac.update(&seq.to_be_bytes());
    mac.update(row_hash);
    Ok(finish(mac))
}

fn to_hash(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.try_into().ok()
}

/// Truncate to the microsecond precision Postgres keeps, so the hashed value equals the stored one.
fn now_micros() -> DateTime<Utc> {
    let now = Utc::now();
    DateTime::from_timestamp_micros(now.timestamp_micros()).unwrap_or(now)
}

impl HeadRow {
    /// The head's `(seq, row_hash)` if its MAC checks out.
    fn verified(
        &self,
        key: &AuditChainKey,
        user_id: Uuid,
    ) -> Result<Option<(i64, [u8; 32])>, StoreError> {
        let Some(hash) = to_hash(&self.row_hash) else {
            return Ok(None);
        };
        let mac = head_mac(key, user_id, self.seq, &hash)?;
        Ok(bool::from(mac.as_slice().ct_eq(&self.head_mac)).then_some((self.seq, hash)))
    }
}

/// Immutable boundary carried between verification batches: the next expected `seq` and the
/// `row_hash` the next row must link to. Starts at genesis and is only advanced after a batch
/// verifies cleanly, so a partial batch can never be mistaken for a complete chain.
#[derive(Debug, Clone, Copy)]
struct VerifyBoundary {
    next_seq: i64,
    prev_hash: [u8; 32],
}

impl VerifyBoundary {
    /// Genesis boundary: the first chained row must be `seq = 1` linking to [`GENESIS_PREV_HASH`].
    fn genesis() -> Self {
        Self {
            next_seq: 1,
            prev_hash: GENESIS_PREV_HASH,
        }
    }

    /// Advance the boundary to the row just verified, returning the new boundary.
    fn advance(self, seq: i64, row_hash: [u8; 32]) -> Self {
        Self {
            next_seq: seq + 1,
            prev_hash: row_hash,
        }
    }
}

impl Store {
    /// Append an audit-log entry to the user's hash chain. Best-effort: failures are surfaced to
    /// the caller, which logs and continues (auditing must never block the primary operation).
    ///
    /// Refuses with [`StoreError::AuditChainCorrupt`] when the chain head is missing or fails its
    /// MAC — appending would otherwise sign over the tampering and hide it.
    pub async fn record_audit(
        &self,
        key: &AuditChainKey,
        user_id: Uuid,
        action: &str,
        category: &str,
        target: Option<&str>,
        ip_address: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        append_link(&mut tx, key, user_id, action, category, target, ip_address).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Verify one user's audit chain end to end, in batches of [`VERIFY_BATCH`] rows.
    ///
    /// The boundary state (expected `seq` and previous `row_hash`) is carried explicitly across
    /// batches, so genesis, continuation, and checkpoint batches are each verified against an
    /// immutable boundary. A gap, duplicate, or checksum mismatch fails the whole verification.
    pub async fn verify_audit_chain(
        &self,
        key: &AuditChainKey,
        user_id: Uuid,
    ) -> Result<AuditChainReport, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let unchained: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs WHERE user_id = $1 AND seq IS NULL",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        let mut report = AuditChainReport {
            user_id,
            rows_verified: 0,
            unchained_rows: u64::try_from(unchained).unwrap_or(0),
            status: AuditChainStatus::Intact,
        };
        let broken = |seq, reason| AuditChainStatus::Broken { seq, reason };

        let mut boundary = VerifyBoundary::genesis();
        loop {
            let rows = sqlx::query_as::<_, ChainRow>(
                "SELECT id, user_id, seq, prev_hash, row_hash, action, category, target, ip_address, created_at \
                 FROM audit_logs WHERE user_id = $1 AND seq IS NOT NULL AND seq >= $2 \
                 ORDER BY seq ASC LIMIT $3",
            )
            .bind(user_id)
            .bind(boundary.next_seq)
            .bind(VERIFY_BATCH)
            .fetch_all(&mut *tx)
            .await?;

            if rows.is_empty() {
                break;
            }

            for row in &rows {
                // The batch must continue exactly where the previous boundary left off; a gap or
                // duplicate `seq` means the chain is incomplete and must not be accepted.
                if row.seq != boundary.next_seq {
                    report.status = broken(Some(row.seq), "sequence gap");
                    return Ok(report);
                }
                let Some(stored_prev) = row.prev_hash.as_deref().and_then(to_hash) else {
                    report.status = broken(Some(row.seq), "missing prev_hash");
                    return Ok(report);
                };
                if !bool::from(stored_prev.ct_eq(&boundary.prev_hash)) {
                    report.status = broken(Some(row.seq), "prev_hash mismatch");
                    return Ok(report);
                }
                let Some(stored_hash) = row.row_hash.as_deref().and_then(to_hash) else {
                    report.status = broken(Some(row.seq), "missing row_hash");
                    return Ok(report);
                };
                let fields = LinkFields {
                    id: row.id,
                    user_id: row.user_id,
                    seq: row.seq,
                    action: &row.action,
                    category: &row.category,
                    target: row.target.as_deref(),
                    ip_address: row.ip_address.as_deref(),
                    created_at: row.created_at,
                };
                let expected = row_hash(key, &boundary.prev_hash, &fields)?;
                if !bool::from(expected.ct_eq(&stored_hash)) {
                    report.status = broken(Some(row.seq), "row_hash mismatch");
                    return Ok(report);
                }
                boundary = boundary.advance(row.seq, stored_hash);
                report.rows_verified += 1;
            }

            // A short batch means we reached the end of the chain; the head check below decides
            // whether the final boundary agrees with the pinned head.
            if (rows.len() as i64) < VERIFY_BATCH {
                break;
            }
        }

        // The final boundary must agree with the pinned head, if one exists.
        let head = sqlx::query_as::<_, HeadRow>(
            "SELECT seq, row_hash, head_mac FROM audit_chain_heads WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        match head {
            Some(head) => match head.verified(key, user_id)? {
                Some((head_seq, head_hash)) => {
                    if boundary.next_seq - 1 != head_seq || boundary.prev_hash != head_hash {
                        report.status = broken(Some(head_seq), "head mismatch");
                    }
                }
                None => {
                    report.status = broken(Some(head.seq), "head MAC mismatch");
                }
                // Committed legacy rows after the chain began were not chained (in-flight ones are
                // invisible to this snapshot).
                Some(_) if report.unchained_rows > 0 => {
                    report.status = broken(None, "unchained rows present after the chain started")
                }
                Some(_) => {}
            },
            None => {
                if report.rows_verified == 0 && report.unchained_rows > 0 {
                    report.status = AuditChainStatus::Unchained;
                }
            }
        }

        Ok(report)
    }
}

/// Append one link to the user's chain inside an existing transaction.
async fn append_link(
    tx: &mut Transaction<'_, Postgres>,
    key: &AuditChainKey,
    user_id: Uuid,
    action: &str,
    category: &str,
    target: Option<&str>,
    ip_address: Option<&str>,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
        .bind(LOCK_NAMESPACE)
        .bind(user_id.to_string())
        .execute(&mut **tx)
        .await?;

    let head = sqlx::query_as::<_, HeadRow>(
        "SELECT seq, row_hash, head_mac FROM audit_chain_heads WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;

    let (next_seq, prev_hash) = match head {
        Some(head) => match head.verified(key, user_id)? {
            Some((seq, hash)) => (seq + 1, hash),
            None => return Err(StoreError::AuditChainCorrupt),
        },
        None => (1, GENESIS_PREV_HASH),
    };

    let id = Uuid::new_v4();
    let created_at = now_micros();
    let fields = LinkFields {
        id,
        user_id,
        seq: next_seq,
        action,
        category,
        target,
        ip_address,
        created_at,
    };
    let hash = row_hash(key, &prev_hash, &fields)?;
    let mac = head_mac(key, user_id, next_seq, &hash)?;

    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, seq, prev_hash, row_hash, action, category, target, ip_address, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(user_id)
    .bind(next_seq)
    .bind(prev_hash.to_vec())
    .bind(hash.to_vec())
    .bind(action)
    .bind(category)
    .bind(target)
    .bind(ip_address)
    .bind(created_at)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO audit_chain_heads (user_id, seq, row_hash, head_mac) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (user_id) DO UPDATE SET seq = EXCLUDED.seq, row_hash = EXCLUDED.row_hash, head_mac = EXCLUDED.head_mac",
    )
    .bind(user_id)
    .bind(next_seq)
    .bind(hash.to_vec())
    .bind(mac.to_vec())
    .execute(&mut **tx)
    .await?;

    Ok(())
}
