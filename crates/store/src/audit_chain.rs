//! Tamper-evident audit log: a per-user HMAC-SHA256 hash chain over `audit_logs` (migration 0029).
//!
//! Each row's `row_hash` is `HMAC(key, prev_hash || fields)`, and `audit_chain_heads` pins the
//! newest link under its own MAC. The key lives outside the database, so a DB-only attacker can't
//! forge links: editing a row breaks its hash, deleting one leaves a `seq` gap, and deleting from
//! the end disagrees with the head. Appends are serialized per user with a transaction-scoped
//! advisory lock, so concurrent writers produce one linear chain. Limitations: see
//! `docs/audit-log.md`.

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

        let mut last_seq = 0i64;
        let mut prev = GENESIS_PREV_HASH;
        loop {
            let rows = sqlx::query_as::<_, ChainRow>(
                "SELECT id, user_id, seq, prev_hash, row_hash, action, category, target,
                        ip_address, created_at
                 FROM audit_logs
                 WHERE user_id = $1 AND seq > $2
                 ORDER BY seq
                 LIMIT $3",
            )
            .bind(user_id)
            .bind(last_seq)
            .bind(VERIFY_BATCH)
            .fetch_all(&mut *tx)
            .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let expected = last_seq + 1;
                if row.seq != expected {
                    report.status = broken(Some(expected), "sequence gap");
                    return Ok(report);
                }
                let Some(stored_prev) = row.prev_hash.as_deref().and_then(to_hash) else {
                    report.status = broken(Some(row.seq), "missing prev_hash");
                    return Ok(report);
                };
                if stored_prev != prev {
                    report.status = broken(Some(row.seq), "prev_hash mismatch");
                    return Ok(report);
                }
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
                let expected_hash = row_hash(key, &prev, &fields)?;
                let Some(stored_hash) = row.row_hash.as_deref().and_then(to_hash) else {
                    report.status = broken(Some(row.seq), "missing row_hash");
                    return Ok(report);
                };
                if stored_hash != expected_hash {
                    report.status = broken(Some(row.seq), "row_hash mismatch");
                    return Ok(report);
                }
                prev = stored_hash;
                last_seq = row.seq;
                report.rows_verified += 1;
            }
        }

        let head = sqlx::query_as::<_, HeadRow>(
            "SELECT seq, row_hash, head_mac FROM audit_chain_heads WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        match head {
            None if report.rows_verified == 0 => report.status = AuditChainStatus::Unchained,
            None => report.status = broken(None, "missing chain head"),
            Some(head) if report.rows_verified == 0 => {
                report.status = broken(Some(head.seq), "chain head has no rows");
            }
            Some(head) => match head.verified(key, user_id)? {
                None => report.status = broken(Some(head.seq), "head MAC mismatch"),
                Some((seq, hash)) if seq != last_seq || hash != prev => {
                    report.status = broken(Some(seq), "head disagrees with chain")
                }
                // Committed legacy rows after the chain began were not chained (in-flight ones are
                // invisible to this snapshot).
                Some(_) if report.unchained_rows > 0 => {
                    report.status = broken(None, "unchained rows present after the chain started")
                }
                Some(_) => {}
            },
        }
        tx.commit().await?;
        Ok(report)
    }

    /// Verify every user represented by an audit row or a pinned chain head.
    pub async fn verify_all_audit_chains(
        &self,
        key: &AuditChainKey,
    ) -> Result<Vec<AuditChainReport>, StoreError> {
        let users = sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM audit_logs UNION SELECT user_id FROM audit_chain_heads ORDER BY user_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut reports = Vec::with_capacity(users.len());
        for user_id in users {
            reports.push(self.verify_audit_chain(key, user_id).await?);
        }
        Ok(reports)
    }
}

/// Take the per-user append lock (transaction-scoped; re-entrant within one transaction).
async fn lock_chain(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
        .bind(LOCK_NAMESPACE)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Append one row to the user's chain inside the caller's transaction.
pub(crate) async fn append_link(
    tx: &mut Transaction<'_, Postgres>,
    key: &AuditChainKey,
    user_id: Uuid,
    action: &str,
    category: &str,
    target: Option<&str>,
    ip_address: Option<&str>,
) -> Result<(), StoreError> {
    lock_chain(tx, user_id).await?;
    let (tip_seq, prev) = chain_tip(tx, key, user_id).await?;
    let seq = tip_seq
        .checked_add(1)
        .ok_or(StoreError::AuditChainCorrupt)?;
    let id = Uuid::new_v4();
    let created_at = now_micros();
    let hash = row_hash(
        key,
        &prev,
        &LinkFields {
            id,
            user_id,
            seq,
            action,
            category,
            target,
            ip_address,
            created_at,
        },
    )?;
    sqlx::query(
        "INSERT INTO audit_logs
             (id, user_id, action, category, target, ip_address, created_at,
              seq, prev_hash, row_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(user_id)
    .bind(action)
    .bind(category)
    .bind(target)
    .bind(ip_address)
    .bind(created_at)
    .bind(seq)
    .bind(prev.as_slice())
    .bind(hash.as_slice())
    .execute(&mut **tx)
    .await?;
    write_head(tx, key, user_id, seq, &hash).await
}

/// Null `target` and `ip_address` on every row of a deleted user's chain and re-link it.
///
/// Each row is checked against its existing hash first, so a tampered chain is refused with
/// [`StoreError::AuditChainCorrupt`] instead of being re-signed (which would launder the edit).
/// Requires `users.deleted_at` to be set already: the append-only trigger checks it (0032).
pub(crate) async fn anonymise_chain(
    tx: &mut Transaction<'_, Postgres>,
    key: &AuditChainKey,
    user_id: Uuid,
) -> Result<u64, StoreError> {
    lock_chain(tx, user_id).await?;
    let (tip_seq, tip_hash) = chain_tip(tx, key, user_id).await?;

    let mut last_seq = 0i64;
    let mut old_prev = GENESIS_PREV_HASH;
    let mut new_prev = GENESIS_PREV_HASH;
    loop {
        let rows = sqlx::query_as::<_, ChainRow>(
            "SELECT id, user_id, seq, prev_hash, row_hash, action, category, target,
                    ip_address, created_at
             FROM audit_logs
             WHERE user_id = $1 AND seq > $2
             ORDER BY seq
             LIMIT $3",
        )
        .bind(user_id)
        .bind(last_seq)
        .bind(VERIFY_BATCH)
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            let linked = row.prev_hash.as_deref().and_then(to_hash) == Some(old_prev);
            if row.seq != last_seq + 1 || !linked {
                return Err(StoreError::AuditChainCorrupt);
            }
            let mut fields = LinkFields {
                id: row.id,
                user_id: row.user_id,
                seq: row.seq,
                action: &row.action,
                category: &row.category,
                target: row.target.as_deref(),
                ip_address: row.ip_address.as_deref(),
                created_at: row.created_at,
            };
            let old_hash = row_hash(key, &old_prev, &fields)?;
            if row.row_hash.as_deref().and_then(to_hash) != Some(old_hash) {
                return Err(StoreError::AuditChainCorrupt);
            }
            fields.target = None;
            fields.ip_address = None;
            let new_hash = row_hash(key, &new_prev, &fields)?;
            sqlx::query(
                "UPDATE audit_logs
                 SET target = NULL, ip_address = NULL, prev_hash = $2, row_hash = $3
                 WHERE id = $1",
            )
            .bind(row.id)
            .bind(new_prev.as_slice())
            .bind(new_hash.as_slice())
            .execute(&mut **tx)
            .await?;
            old_prev = old_hash;
            new_prev = new_hash;
            last_seq = row.seq;
        }
    }
    // The walk must end exactly at the MAC-verified head, or rows were cut off the end.
    if last_seq != tip_seq || old_prev != tip_hash {
        return Err(StoreError::AuditChainCorrupt);
    }
    if last_seq > 0 {
        write_head(tx, key, user_id, last_seq, &new_prev).await?;
    }
    // Stray unchained rows carry no hash to break; scrub them too.
    let stray = sqlx::query(
        "UPDATE audit_logs SET target = NULL, ip_address = NULL
         WHERE user_id = $1 AND seq IS NULL AND (target IS NOT NULL OR ip_address IS NOT NULL)",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(u64::try_from(last_seq).unwrap_or(0) + stray)
}

/// The `(seq, row_hash)` to append after. Starts a new chain (adopting pre-0026 rows) when the
/// user has none, and refuses to extend a chain whose head is missing or forged.
async fn chain_tip(
    tx: &mut Transaction<'_, Postgres>,
    key: &AuditChainKey,
    user_id: Uuid,
) -> Result<(i64, [u8; 32]), StoreError> {
    let head = sqlx::query_as::<_, HeadRow>(
        "SELECT seq, row_hash, head_mac FROM audit_chain_heads WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(head) = head {
        return head
            .verified(key, user_id)?
            .ok_or(StoreError::AuditChainCorrupt);
    }

    let chained: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_logs WHERE user_id = $1 AND seq IS NOT NULL)",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    if chained {
        return Err(StoreError::AuditChainCorrupt);
    }
    adopt_legacy_rows(tx, key, user_id).await
}

/// Chain a user's pre-0026 rows in `(created_at, id)` order. Runs once, when their chain starts.
async fn adopt_legacy_rows(
    tx: &mut Transaction<'_, Postgres>,
    key: &AuditChainKey,
    user_id: Uuid,
) -> Result<(i64, [u8; 32]), StoreError> {
    let legacy = sqlx::query_as::<_, LegacyRow>(
        "SELECT id, action, category, target, ip_address, created_at
         FROM audit_logs
         WHERE user_id = $1 AND seq IS NULL
         ORDER BY created_at, id
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut seq = 0i64;
    let mut prev = GENESIS_PREV_HASH;
    for row in &legacy {
        seq += 1;
        let hash = row_hash(
            key,
            &prev,
            &LinkFields {
                id: row.id,
                user_id,
                seq,
                action: &row.action,
                category: &row.category,
                target: row.target.as_deref(),
                ip_address: row.ip_address.as_deref(),
                created_at: row.created_at,
            },
        )?;
        sqlx::query("UPDATE audit_logs SET seq = $2, prev_hash = $3, row_hash = $4 WHERE id = $1")
            .bind(row.id)
            .bind(seq)
            .bind(prev.as_slice())
            .bind(hash.as_slice())
            .execute(&mut **tx)
            .await?;
        prev = hash;
    }
    Ok((seq, prev))
}

/// Upsert the user's chain head to `(seq, row_hash)` under a fresh head MAC.
async fn write_head(
    tx: &mut Transaction<'_, Postgres>,
    key: &AuditChainKey,
    user_id: Uuid,
    seq: i64,
    row_hash: &[u8; 32],
) -> Result<(), StoreError> {
    let mac = head_mac(key, user_id, seq, row_hash)?;
    sqlx::query(
        "INSERT INTO audit_chain_heads (user_id, seq, row_hash, head_mac, updated_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (user_id) DO UPDATE
         SET seq = EXCLUDED.seq, row_hash = EXCLUDED.row_hash,
             head_mac = EXCLUDED.head_mac, updated_at = now()",
    )
    .bind(user_id)
    .bind(seq)
    .bind(row_hash.as_slice())
    .bind(mac.as_slice())
    .execute(&mut **tx)
    .await?;
    Ok(())
}
