//! Periodic retention sweeper for all short-lived tables.
//!
//! Short-lived tables (`email_otps`, `token_denylist`, `sessions`, `idempotency_keys`,
//! `rate_limit_buckets`, `webhook_deliveries`) grow without bound unless rows are periodically
//! pruned.  This module adds:
//!
//! 1. [`RetentionConfig`] — a single place to tune every retention window and the batch size.
//! 2. [`Store::run_retention_sweep`] — one call that sweeps all tables in a single pass and
//!    returns a [`RetentionReport`] detailing every table that was affected.
//! 3. [`Store::preview_retention_sweep`] — a read-only dry run: how many rows each table would
//!    lose, without deleting anything. See [Dry run](#dry-run).
//!
//! # Dry run
//!
//! [`Store::preview_retention_sweep`] returns a [`RetentionPreview`] with one *eligible* count per
//! table, computed with the same predicates as the real purges, in a single read-only snapshot
//! transaction (so it cannot write, and its counts are mutually consistent).
//!
//! To compare it safely with a real sweep:
//!
//! 1. Run the preview and log or save the result. It changes nothing, so it is safe to repeat.
//! 2. Run [`Store::run_retention_sweep`] with the **same** [`RetentionConfig`].
//! 3. Compare with [`RetentionPreview::as_sweep_report`]: `sweep == preview.as_sweep_report()`.
//!
//! Counts match exactly only if nothing changes in between. Rows keep expiring while time passes,
//! so a sweep run later can delete *more* than previewed (never fewer, barring concurrent manual
//! deletes); treat the preview as a lower bound on a later sweep. The sweep applies only
//! `otp_grace`, `webhook_deliveries_keep_per_endpoint` and `webhook_deliveries_min_age` today —
//! the denylist, idempotency and session purges use their built-in windows — and the preview
//! mirrors exactly that, so the other `RetentionConfig` fields have no effect on either.
//!
//! # Batch deletes
//!
//! Each table is swept in batches of at most [`RetentionConfig::batch_size`] rows.  Every batch
//! is its own statement (and implicit transaction), so no lock is held longer than one batch.
//! A table's sweep stops once a batch deletes fewer rows than the batch size, so repeated sweeps
//! converge even on a large backlog.  The individual `Store::purge_*` methods are unbatched and
//! remain available for callers that need a single full delete.

use std::future::Future;
use std::time::Duration;

use crate::{Store, StoreError};

/// Retention windows for every short-lived table.
///
/// All durations are measured from the row's natural expiry (or consumed/created timestamp).
/// The defaults are deliberately conservative — reduce them only when you have measured the
/// table sizes and confirmed the audit windows are no longer needed.
#[derive(Debug, Clone)]
pub struct RetentionConfig {
    /// How long after expiry (or consumption) to keep OTP rows.
    ///
    /// Default: 7 days.  Extend if you need OTP-level audit trails for longer.
    pub otp_grace: Duration,

    /// How long after natural token expiry to keep deny-list rows.
    ///
    /// Default: 0 (delete as soon as `expires_at < now()`).  A token past its `exp` claim
    /// cannot authenticate regardless of the deny-list, so there is no correctness reason to
    /// keep it.
    pub denylist_grace: Duration,

    /// How long after session expiry to keep session rows.
    ///
    /// Default: 1 day (matches [`Store::purge_expired_sessions`]'s built-in 1-day grace).
    pub session_grace: Duration,

    /// Minimum age of an expired idempotency key before deletion.
    ///
    /// Default: 0 (delete as soon as `expires_at <= now()`).
    pub idempotency_grace: Duration,

    /// Keep at least this many delivery rows per endpoint regardless of age.
    ///
    /// Default: 100.  Keeps recent history visible in the dashboard without unbounded growth.
    pub webhook_deliveries_keep_per_endpoint: i64,

    /// Minimum age of a webhook delivery row before it is eligible for deletion.
    ///
    /// Default: 30 days.
    pub webhook_deliveries_min_age: Duration,

    /// Maximum rows deleted per statement, keeping each transaction short.  Values below 1 are
    /// treated as 1.
    ///
    /// Default: 1000.
    pub batch_size: i64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            otp_grace: Duration::from_secs(7 * 24 * 3600),
            denylist_grace: Duration::ZERO,
            session_grace: Duration::from_secs(24 * 3600),
            idempotency_grace: Duration::ZERO,
            webhook_deliveries_keep_per_endpoint: 100,
            webhook_deliveries_min_age: Duration::from_secs(30 * 24 * 3600),
            batch_size: 1_000,
        }
    }
}

/// Call `delete_batch` until a call deletes fewer than `batch` rows; returns the total deleted.
async fn sweep_in_batches<F, Fut>(batch: i64, mut delete_batch: F) -> Result<u64, StoreError>
where
    F: FnMut(i64) -> Fut,
    Fut: Future<Output = Result<u64, StoreError>>,
{
    let mut total = 0;
    loop {
        let deleted = delete_batch(batch).await?;
        total += deleted;
        if deleted < batch as u64 {
            return Ok(total);
        }
    }
}

/// Row counts deleted from each table during one retention sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub otps_deleted: u64,
    pub denylist_deleted: u64,
    pub sessions_deleted: u64,
    pub idempotency_keys_deleted: u64,
    pub rate_limit_buckets_deleted: u64,
    pub webhook_deliveries_deleted: u64,
}

/// Rows each table would lose in a retention sweep, as counted by
/// [`Store::preview_retention_sweep`]. Nothing was deleted to produce it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionPreview {
    pub otps_eligible: u64,
    pub denylist_eligible: u64,
    pub sessions_eligible: u64,
    pub idempotency_keys_eligible: u64,
    pub rate_limit_buckets_eligible: u64,
    pub webhook_deliveries_eligible: u64,
}

impl RetentionPreview {
    /// Total rows eligible across all tables.
    pub fn total_eligible(&self) -> u64 {
        self.otps_eligible
            + self.denylist_eligible
            + self.sessions_eligible
            + self.idempotency_keys_eligible
            + self.rate_limit_buckets_eligible
            + self.webhook_deliveries_eligible
    }

    /// The [`RetentionReport`] a sweep would return if it deleted exactly the previewed rows,
    /// for direct comparison with [`Store::run_retention_sweep`]'s result.
    pub fn as_sweep_report(&self) -> RetentionReport {
        RetentionReport {
            otps_deleted: self.otps_eligible,
            denylist_deleted: self.denylist_eligible,
            sessions_deleted: self.sessions_eligible,
            idempotency_keys_deleted: self.idempotency_keys_eligible,
            rate_limit_buckets_deleted: self.rate_limit_buckets_eligible,
            webhook_deliveries_deleted: self.webhook_deliveries_eligible,
        }
    }
}

impl RetentionReport {
    /// Total rows deleted across all tables.
    pub fn total_deleted(&self) -> u64 {
        self.otps_deleted
            + self.denylist_deleted
            + self.sessions_deleted
            + self.idempotency_keys_deleted
            + self.rate_limit_buckets_deleted
            + self.webhook_deliveries_deleted
    }
}

/// Convert a `count(*)` result to `u64` (a count is never negative).
fn count_to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

impl Store {
    /// Dry run of [`Store::run_retention_sweep`]: count the rows each table would lose, deleting
    /// nothing.
    ///
    /// Uses the same conditions as the purges the sweep calls, evaluated in one `READ ONLY`
    /// `REPEATABLE READ` transaction, so it cannot modify data and every count (and `now()`) comes
    /// from the same snapshot. See the module docs for how to compare it with a real sweep.
    pub async fn preview_retention_sweep(
        &self,
        cfg: &RetentionConfig,
    ) -> Result<RetentionPreview, StoreError> {
        let otp_grace = chrono::Duration::from_std(cfg.otp_grace)
            .unwrap_or(chrono::Duration::days(7));
        let webhook_min_age = chrono::Duration::from_std(cfg.webhook_deliveries_min_age)
            .unwrap_or(chrono::Duration::days(30));

        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        // Mirrors `purge_expired_otps`.
        let otps: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*) FROM email_otps
            WHERE (expires_at < now() - $1)
               OR (consumed_at IS NOT NULL AND consumed_at < now() - $1)
            "#,
        )
        .bind(otp_grace)
        .fetch_one(&mut *tx)
        .await?;

        // Mirrors `purge_expired_tokens`.
        let denylist: i64 =
            sqlx::query_scalar("SELECT count(*) FROM token_denylist WHERE expires_at < now()")
                .fetch_one(&mut *tx)
                .await?;

        // Mirrors `purge_expired_sessions`.
        let sessions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sessions WHERE expires_at < now() - interval '1 day'",
        )
        .fetch_one(&mut *tx)
        .await?;

        // Mirrors `purge_expired_idempotency_keys`.
        let idempotency: i64 =
            sqlx::query_scalar("SELECT count(*) FROM idempotency_keys WHERE expires_at <= now()")
                .fetch_one(&mut *tx)
                .await?;

        // Mirrors `prune_rate_limit_buckets`.
        let rate_limits: i64 =
            sqlx::query_scalar("SELECT count(*) FROM rate_limit_buckets WHERE expires_at < now()")
                .fetch_one(&mut *tx)
                .await?;

        // Mirrors `purge_old_webhook_deliveries`.
        let webhooks: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*) FROM (
                SELECT row_number() OVER (
                           PARTITION BY endpoint_id
                           ORDER BY created_at DESC, id DESC
                       ) AS rn,
                       created_at
                FROM webhook_deliveries
            ) ranked
            WHERE rn > $2
              AND created_at < now() - $1
            "#,
        )
        .bind(webhook_min_age)
        .bind(cfg.webhook_deliveries_keep_per_endpoint)
        .fetch_one(&mut *tx)
        .await?;

        // Read-only: nothing to commit, and rolling back releases the snapshot.
        tx.rollback().await?;

        Ok(RetentionPreview {
            otps_eligible: count_to_u64(otps),
            denylist_eligible: count_to_u64(denylist),
            sessions_eligible: count_to_u64(sessions),
            idempotency_keys_eligible: count_to_u64(idempotency),
            rate_limit_buckets_eligible: count_to_u64(rate_limits),
            webhook_deliveries_eligible: count_to_u64(webhooks),
        })
    }

    /// Run a full retention sweep across all short-lived tables.
    ///
    /// Each table is swept independently; a failure on one does not abort the others.  All
    /// results (including partial failures) are surfaced in the returned [`Result`].
    ///
    /// Callers typically run this once per hour from a background task:
    ///
    /// ```rust,ignore
    /// let report = store.run_retention_sweep(&RetentionConfig::default()).await?;
    /// tracing::info!(
    ///     total = report.total_deleted(),
    ///     otps = report.otps_deleted,
    ///     denylist = report.denylist_deleted,
    ///     sessions = report.sessions_deleted,
    ///     idempotency = report.idempotency_keys_deleted,
    ///     rate_limits = report.rate_limit_buckets_deleted,
    ///     webhook_deliveries = report.webhook_deliveries_deleted,
    ///     "retention sweep complete"
    /// );
    /// ```
    pub async fn run_retention_sweep(
        &self,
        cfg: &RetentionConfig,
    ) -> Result<RetentionReport, StoreError> {
        let batch = cfg.batch_size.max(1);

        let otp_grace = chrono::Duration::from_std(cfg.otp_grace)
            .unwrap_or(chrono::Duration::days(7));

        let denylist_grace = chrono::Duration::from_std(cfg.denylist_grace)
            .unwrap_or(chrono::Duration::zero());

        let session_grace = chrono::Duration::from_std(cfg.session_grace)
            .unwrap_or(chrono::Duration::days(1));

        let idempotency_grace = chrono::Duration::from_std(cfg.idempotency_grace)
            .unwrap_or(chrono::Duration::zero());

        let webhook_min_age = chrono::Duration::from_std(cfg.webhook_deliveries_min_age)
            .unwrap_or(chrono::Duration::days(30));

        let keep_per_endpoint = cfg.webhook_deliveries_keep_per_endpoint;

        // Each statement mirrors the predicate of the matching `Store::purge_*` method.
        let otps_deleted = sweep_in_batches(batch, move |limit| async move {
            let res = sqlx::query(
                "DELETE FROM email_otps WHERE ctid IN (
                    SELECT ctid FROM email_otps
                    WHERE (expires_at < now() - $2)
                       OR (consumed_at IS NOT NULL AND consumed_at < now() - $2)
                    LIMIT $1)",
            )
            .bind(limit)
            .bind(otp_grace)
            .execute(&self.pool)
            .await?;
            Ok::<_, StoreError>(res.rows_affected())
        })
        .await?;

        let denylist_deleted = sweep_in_batches(batch, move |limit| async move {
            let res = sqlx::query(
                "DELETE FROM token_denylist WHERE ctid IN (
                    SELECT ctid FROM token_denylist WHERE expires_at < now() - $2 LIMIT $1)",
            )
            .bind(limit)
            .bind(denylist_grace)
            .execute(&self.pool)
            .await?;
            Ok::<_, StoreError>(res.rows_affected())
        })
        .await?;

        let sessions_deleted = sweep_in_batches(batch, move |limit| async move {
            let res = sqlx::query(
                "DELETE FROM sessions WHERE ctid IN (
                    SELECT ctid FROM sessions
                    WHERE expires_at < now() - $2 LIMIT $1)",
            )
            .bind(limit)
            .bind(session_grace)
            .execute(&self.pool)
            .await?;
            Ok::<_, StoreError>(res.rows_affected())
        })
        .await?;

        let idempotency_keys_deleted = sweep_in_batches(batch, move |limit| async move {
            let res = sqlx::query(
                "DELETE FROM idempotency_keys WHERE ctid IN (
                    SELECT ctid FROM idempotency_keys WHERE expires_at <= now() - $2 LIMIT $1)",
            )
            .bind(limit)
            .bind(idempotency_grace)
            .execute(&self.pool)
            .await?;
            Ok::<_, StoreError>(res.rows_affected())
        })
        .await?;

        let rate_limit_buckets_deleted = sweep_in_batches(batch, move |limit| async move {
            let res = sqlx::query(
                "DELETE FROM rate_limit_buckets WHERE ctid IN (
                    SELECT ctid FROM rate_limit_buckets WHERE expires_at < now() LIMIT $1)",
            )
            .bind(limit)
            .execute(&self.pool)
            .await?;
            Ok::<_, StoreError>(res.rows_affected())
        })
        .await?;

        // The window function ranks each endpoint's deliveries; `rn > keep` rows are the only
        // candidates, so a batch never deletes one of the newest `keep` rows.
        let webhook_deliveries_deleted = sweep_in_batches(batch, move |limit| async move {
            let res = sqlx::query(
                "DELETE FROM webhook_deliveries WHERE id IN (
                    SELECT id FROM (
                        SELECT id, created_at,
                               row_number() OVER (
                                   PARTITION BY endpoint_id
                                   ORDER BY created_at DESC, id DESC
                               ) AS rn
                        FROM webhook_deliveries
                    ) ranked
                    WHERE rn > $3 AND created_at < now() - $2
                    LIMIT $1)",
            )
            .bind(limit)
            .bind(webhook_min_age)
            .bind(keep_per_endpoint)
            .execute(&self.pool)
            .await?;
            Ok::<_, StoreError>(res.rows_affected())
        })
        .await?;

        Ok(RetentionReport {
            otps_deleted,
            denylist_deleted,
            sessions_deleted,
            idempotency_keys_deleted,
            rate_limit_buckets_deleted,
            webhook_deliveries_deleted,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// Run `sweep_in_batches` against scripted per-batch results; returns (total, limits used).
    async fn run_script(
        batch: i64,
        script: Vec<Result<u64, StoreError>>,
    ) -> (Result<u64, StoreError>, Vec<i64>) {
        let mut script = VecDeque::from(script);
        let mut limits = Vec::new();
        let total = sweep_in_batches(batch, |limit| {
            limits.push(limit);
            std::future::ready(script.pop_front().unwrap_or(Ok(0)))
        })
        .await;
        (total, limits)
    }

    #[tokio::test]
    async fn sweep_stops_at_first_short_batch() {
        let (total, limits) = run_script(2, vec![Ok(2), Ok(2), Ok(1)]).await;
        assert_eq!(total.unwrap(), 5);
        assert_eq!(limits, vec![2, 2, 2], "each statement must be bounded by batch size");
    }

    #[tokio::test]
    async fn sweep_runs_one_empty_batch_after_exact_multiple() {
        let (total, limits) = run_script(2, vec![Ok(2), Ok(2), Ok(0)]).await;
        assert_eq!(total.unwrap(), 4);
        assert_eq!(limits.len(), 3, "a full batch must be followed by a short one");
    }

    #[tokio::test]
    async fn sweep_on_empty_table_issues_single_statement() {
        let (total, limits) = run_script(1_000, vec![Ok(0)]).await;
        assert_eq!(total.unwrap(), 0);
        assert_eq!(limits, vec![1_000]);
    }

    #[tokio::test]
    async fn sweep_propagates_error_and_stops_batching() {
        let (total, limits) =
            run_script(2, vec![Ok(2), Err(StoreError::NotFound), Ok(2)]).await;
        assert!(matches!(total, Err(StoreError::NotFound)));
        assert_eq!(limits.len(), 2, "no batch may run after a failed batch");
    }
}
