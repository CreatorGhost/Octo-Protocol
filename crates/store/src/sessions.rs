//! Login sessions: creation, validation, extension, revocation, and retention sweep.
//!
//! Session lifetime has two independent bounds:
//! - **Absolute expiry** (`expires_at`): fixed when the session is created. It is never
//!   extended by activity, so a session can never outlive its absolute lifetime.
//! - **Sliding activity** (`last_seen_at`): bumped on authenticated requests (at most once a
//!   minute) and on token refresh. It records activity only and never changes `expires_at`.

use uuid::Uuid;

use crate::error::StoreError;
use crate::models::Session;
use crate::Store;

/// Explicit column list for the `sessions` table, matching the [`Session`] model.
/// Kept in sync with the model so queries don't silently widen when migrations add columns.
const SESSION_COLUMNS: &str = "id, user_id, user_agent_hash, created_at, last_seen_at, expires_at, revoked_at";

impl Store {
    /// Open a login session. Its id goes into the JWT's `sid` claim.
    pub async fn create_session(
        &self,
        user_id: Uuid,
        user_agent_hash: Option<&str>,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<Session, StoreError> {
        let query = format!(
            "INSERT INTO sessions (user_id, user_agent_hash, expires_at)
             VALUES ($1, $2, $3) RETURNING {SESSION_COLUMNS}"
        );
        let row = sqlx::query_as::<_, Session>(&query)
            .bind(user_id)
            .bind(user_agent_hash)
            .bind(expires_at)
            .fetch_one(&self.pool)
            .await?;
        Ok(row)
    }

    /// Record activity on a live session (token refresh). Only `last_seen_at` is updated; the
    /// absolute `expires_at` is left untouched so activity can never extend session lifetime.
    /// Returns `false` when the session is not the user's, is revoked, or has already expired.
    pub async fn extend_session(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        _expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, StoreError> {
        let res = sqlx::query(
            "UPDATE sessions SET last_seen_at = now()
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()",
        )
        .bind(session_id)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// One-round-trip check run on every authenticated request: the user still exists at
    /// `session_epoch`, the token hash is not deny-listed, and (for tokens that carry one) the
    /// session is live. Also bumps the session's `last_seen_at`, at most once a minute; this
    /// activity timestamp never changes the absolute `expires_at`.
    ///
    /// A token whose `session_epoch` predates the user's current epoch is treated exactly like a
    /// revoked credential: the check returns `false` and any stale session row is revoked so it
    /// no longer appears as live.
    pub async fn is_session_valid(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_epoch: i32,
        session_id: Option<Uuid>,
    ) -> Result<bool, StoreError> {
        let valid: bool = sqlx::query_scalar(
            r#"
            WITH touched AS (
                UPDATE sessions SET last_seen_at = now()
                WHERE id = $4 AND user_id = $2 AND revoked_at IS NULL
                  AND last_seen_at < now() - interval '60 seconds'
                RETURNING 1
            ),
            stale AS (
                UPDATE sessions SET revoked_at = now()
                WHERE id = $4 AND user_id = $2 AND revoked_at IS NULL
                  AND EXISTS (
                      SELECT 1 FROM users
                      WHERE id = $2 AND session_epoch <> $3 AND deleted_at IS NULL
                  )
                RETURNING 1
            )
            SELECT EXISTS (
                SELECT 1 FROM users WHERE id = $2 AND session_epoch = $3 AND deleted_at IS NULL
            )
               AND NOT EXISTS (
                   SELECT 1 FROM token_denylist WHERE token_hash = $1 AND expires_at > now()
               )
               AND ($4::uuid IS NULL OR EXISTS (
                   SELECT 1 FROM sessions
                   WHERE id = $4 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
               ))
            "#,
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_epoch)
        .bind(session_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(valid)
    }

    /// A user's live (unrevoked, unexpired) sessions, most recently used first. Capped at 100.
    ///
    /// Sessions created before the user's current `session_epoch` are revoked first so stale
    /// rows are never reported as live.
    pub async fn list_active_sessions(&self, user_id: Uuid) -> Result<Vec<Session>, StoreError> {
        sqlx::query(
            "UPDATE sessions SET revoked_at = now()
             WHERE user_id = $1 AND revoked_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM users
                   WHERE id = $1 AND session_epoch > 0 AND deleted_at IS NULL
               )
               AND created_at < (
                   SELECT updated_at FROM users WHERE id = $1
               )",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        let query = format!(
            "SELECT {SESSION_COLUMNS} FROM sessions
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
             ORDER BY last_seen_at DESC, id
             LIMIT 100"
        );
        let rows = sqlx::query_as::<_, Session>(&query)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    /// Revoke one of the user's sessions. Scoped by `user_id`, so another user's session id
    /// matches nothing; returns `false` in that case (and when already revoked).
    pub async fn revoke_session(
        &self,
        user_id: Uuid,
        session_id: Uuid,
    ) -> Result<bool, StoreError> {
        let res = sqlx::query(
            "UPDATE sessions SET revoked_at = now()
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Revoke every session except `keep` (all of them when `None`), and bump `session_epoch` so
    /// tokens that predate session tracking (no `sid`) die too. Returns
    /// `(new_epoch, sessions_revoked)`; the caller must re-issue its token under the new epoch.
    pub async fn revoke_other_sessions(
        &self,
        user_id: Uuid,
        keep: Option<Uuid>,
    ) -> Result<(i32, u64), StoreError> {
        let mut tx = self.pool.begin().await?;
        let epoch: i32 = sqlx::query_scalar(
            "UPDATE users SET session_epoch = session_epoch + 1, updated_at = now()
             WHERE id = $1 RETURNING session_epoch",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::NotFound)?;
        let revoked = revoke_sessions_except(&mut tx, user_id, keep).await?;
        tx.commit().await?;
        Ok((epoch, revoked))
    }

    /// Delete sessions that expired more than a day ago (kept briefly for incident review).
    pub async fn purge_expired_sessions(&self) -> Result<u64, StoreError> {
        self.purge_expired_sessions_older_than(chrono::Duration::days(1)).await
    }

    /// Delete sessions whose `expires_at` is more than `grace` in the past.
    pub async fn purge_expired_sessions_older_than(
        &self,
        grace: chrono::Duration,
    ) -> Result<u64, StoreError> {
        let res = sqlx::query("DELETE FROM sessions WHERE expires_at < now() - $1")
            .bind(grace)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

/// Revoke all of a user's live sessions except `keep`, inside the caller's transaction.
///
/// `pub(crate)` so that [`crate::users`] (which calls this inside `change_password`) can use it.
pub(crate) async fn revoke_sessions_except(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> Result<u64, StoreError> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2)",
    )
    .bind(user_id)
    .bind(keep)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};

    /// Last-seen updates must never move the absolute `expires_at` boundary, even when the
    /// session is exactly at its expiry boundary.
    #[sqlx::test]
    async fn last_seen_update_preserves_absolute_expiry(pool: sqlx::PgPool) {
        let store = Store { pool };
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(user_id)
            .bind(format!("{user_id}@example.com"))
            .execute(&store.pool)
            .await
            .unwrap();

        let absolute_expiry = Utc::now() + Duration::hours(1);
        let session = store
            .create_session(user_id, None, absolute_expiry)
            .await
            .unwrap();

        // Activity update must not extend the absolute expiry.
        let extended = store
            .extend_session(user_id, session.id, absolute_expiry + Duration::hours(1))
            .await
            .unwrap();
        assert!(extended);

        let after: chrono::DateTime<Utc> =
            sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = $1")
                .bind(session.id)
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(after, absolute_expiry);

        // Exact boundary: a session expiring exactly now is not live and cannot be touched.
        let boundary = Utc::now();
        let boundary_session = store
            .create_session(user_id, None, boundary)
            .await
            .unwrap();
        let touched = store
            .extend_session(user_id, boundary_session.id, boundary + Duration::hours(1))
            .await
            .unwrap();
        assert!(!touched);

        let boundary_after: chrono::DateTime<Utc> =
            sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = $1")
                .bind(boundary_session.id)
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(boundary_after, boundary);
    }
}
