//! Wallet management: creation, polling backoff, streaming, and key rotation.

use uuid::Uuid;

use crate::error::StoreError;
use crate::models::Wallet;
use crate::{NewClientWallet, NewWallet, Store};

impl Store {
    /// Create a master wallet. Fails with [`StoreError::Conflict`] if the account already exists.
    pub async fn create_wallet(&self, new: NewWallet<'_>) -> Result<Wallet, StoreError> {
        sqlx::query_as::<_, Wallet>(
            r#"
            INSERT INTO wallets
                (network, stellar_account_g, sealed_ciphertext, sealed_nonce, sealed_salt,
                 sealed_scheme, label, user_id, description, custody)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'server')
            RETURNING *
            "#,
        )
        .bind(new.network)
        .bind(new.stellar_account_g)
        .bind(new.sealed_ciphertext)
        .bind(new.sealed_nonce)
        .bind(new.sealed_salt)
        .bind(new.sealed_scheme)
        .bind(new.label)
        .bind(new.user_id)
        .bind(new.description)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::from_sqlx_conflict)
    }

    /// Attach a gas-tank fee account to a client-custody wallet: stores the tank's sealed seed
    /// and public account. The tank only ever holds fee float — never customer funds.
    ///
    /// `sealed_scheme` must be written alongside the seed: the `wallets_gas_tank_has_seed` CHECK
    /// requires it, and key rotation (`bin/migrate-keys`) needs the tag to know how to open it.
    ///
    /// Archived wallets are rejected: attaching a tank to an archived wallet would implicitly
    /// reactivate it, so the predicate includes `archived_at IS NULL`.
    pub async fn set_gas_tank(
        &self,
        wallet_id: Uuid,
        gas_tank_account_g: &str,
        sealed_ciphertext: &[u8],
        sealed_nonce: &[u8],
        sealed_salt: &[u8],
        sealed_scheme: i16,
    ) -> Result<Wallet, StoreError> {
        sqlx::query_as::<_, Wallet>(
            r#"
            UPDATE wallets
            SET gas_tank_account_g = $2, sealed_ciphertext = $3, sealed_nonce = $4,
                sealed_salt = $5, sealed_scheme = $6, updated_at = now()
            WHERE id = $1 AND custody = 'client' AND gas_tank_account_g IS NULL
              AND archived_at IS NULL
            RETURNING *
            "#,
        )
        .bind(wallet_id)
        .bind(gas_tank_account_g)
        .bind(sealed_ciphertext)
        .bind(sealed_nonce)
        .bind(sealed_salt)
        .bind(sealed_scheme)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::Conflict) // already has a tank, archived, or not a client wallet
    }

    /// Create a non-custodial wallet: no seed is stored; the server can never sign for it.
    pub async fn create_client_wallet(
        &self,
        new: NewClientWallet<'_>,
    ) -> Result<Wallet, StoreError> {
        sqlx::query_as::<_, Wallet>(
            r#"
            INSERT INTO wallets
                (network, stellar_account_g, label, user_id, description, custody,
                 encrypted_backup)
            VALUES ($1, $2, $3, $4, $5, 'client', $6)
            RETURNING *
            "#,
        )
        .bind(new.network)
        .bind(new.stellar_account_g)
        .bind(new.label)
        .bind(new.user_id)
        .bind(new.description)
        .bind(new.encrypted_backup)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::from_sqlx_conflict)
    }

    /// List a user's wallets (most recent first), with optional cursor-based pagination.
    ///
    /// Fetching `limit + 1` rows lets the caller detect whether a next page exists without a
    /// separate COUNT query — the same pattern used by `list_sponsored_transactions`.
    pub async fn list_wallets_for_user(
        &self,
        user_id: Uuid,
        limit: i64,
        before_id: Option<Uuid>,
    ) -> Result<Vec<Wallet>, StoreError> {
        let rows = sqlx::query_as::<_, Wallet>(
            r#"
            SELECT * FROM wallets
            WHERE user_id = $1
              AND ($2::uuid IS NULL OR (created_at, id) < (
                  SELECT created_at, id FROM wallets WHERE id = $2
              ))
            ORDER BY created_at DESC, id DESC
            LIMIT $3
            "#,
        )
        .bind(user_id)
        .bind(before_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Paginated version of [`list_wallets_for_user`]: returns at most `limit` rows, newest first.
    /// Pass the last page's final wallet id as `before_id` to fetch the next page.
    pub async fn list_wallets_for_user_page(
        &self,
        user_id: Uuid,
        limit: i64,
        before_id: Option<Uuid>,
    ) -> Result<Vec<Wallet>, StoreError> {
        let rows = sqlx::query_as::<_, Wallet>(
            r#"
            SELECT * FROM wallets
            WHERE user_id = $1
              AND ($2::uuid IS NULL OR (created_at, id) < (
                    SELECT created_at, id FROM wallets WHERE id = $2
                  ))
            ORDER BY created_at DESC, id DESC
            LIMIT $3
            "#,
        )
        .bind(user_id)
        .bind(before_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// List all wallets (used by the ingest supervisor to fan out poll loops).
    pub async fn list_wallets(&self) -> Result<Vec<Wallet>, StoreError> {
        let rows = sqlx::query_as::<_, Wallet>("SELECT * FROM wallets ORDER BY created_at")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    /// Wallets on `network` that are due for an ingest poll, given activity-based backoff.
    ///
    /// A dev/production database accumulates wallets that never see another deposit. Polling all
    /// of them on the same short cycle spends the concurrency budget on dead accounts and delays
    /// the ones that are actually transacting. Idleness is measured by `ingest_cursor.updated_at`,
    /// which is only bumped when a record is actually processed:
    ///
    /// - active (last activity < `active_after_secs`): every tick
    /// - idle: at most once per `idle_interval_secs`
    /// - dormant (last activity older than `dormant_after_secs`): at most once per
    ///   `dormant_interval_secs`
    ///
    /// A wallet with no cursor row has never been polled, so it is always due.
    ///
    /// Unbounded; prefer [`Store::wallets_due_for_poll_page`] when the wallet count can be large.
    pub async fn wallets_due_for_poll(
        &self,
        network: &str,
        active_after_secs: i64,
        idle_interval_secs: i64,
        dormant_after_secs: i64,
        dormant_interval_secs: i64,
    ) -> Result<Vec<Wallet>, StoreError> {
        // `LIMIT NULL` is "no limit" in Postgres, so this is the paged query's full result.
        self.wallets_due_for_poll_page(
            network,
            active_after_secs,
            idle_interval_secs,
            dormant_after_secs,
            dormant_interval_secs,
            None,
            None,
        )
        .await
    }

    /// One keyset page of [`Store::wallets_due_for_poll`], ordered by `id`, with the exact same
    /// backoff filter. Pass the last row's id as `after_id` for the next page; `limit = None`
    /// returns everything. Paging on the unique primary key means no wallet is skipped or
    /// returned twice across page boundaries within one pass.
    #[allow(clippy::too_many_arguments)]
    pub async fn wallets_due_for_poll_page(
        &self,
        network: &str,
        active_after_secs: i64,
        idle_interval_secs: i64,
        dormant_after_secs: i64,
        dormant_interval_secs: i64,
        limit: Option<i64>,
        after_id: Option<Uuid>,
    ) -> Result<Vec<Wallet>, StoreError> {
        let rows = sqlx::query_as::<_, Wallet>(
            r#"
            SELECT w.* FROM wallets w
            LEFT JOIN ingest_cursor c ON c.wallet_id = w.id
            WHERE w.network = $1
              -- Paused wallets are never polled; their cursor waits untouched for a resume.
              AND w.ingest_paused = false
              -- Archived wallets are terminal: never polled again.
              AND w.archived_at IS NULL
            "#,
        )
        .bind(network)
        .bind(active_after_secs)
        .bind(idle_interval_secs)
        .bind(dormant_after_secs)
        .bind(dormant_interval_secs)
        .bind(limit)
        .bind(after_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Archive a wallet. Archiving is a terminal lifecycle transition: once `archived_at` is set
    /// the wallet is excluded from polling and from all mutating updates, and no update path may
    /// clear `archived_at` implicitly. Returns [`StoreError::NotFound`] if the wallet does not
    /// exist and [`StoreError::Conflict`] if it is already archived.
    pub async fn archive_wallet(&self, wallet_id: Uuid) -> Result<Wallet, StoreError> {
        let archived = sqlx::query_as::<_, Wallet>(
            r#"
            UPDATE wallets
            SET archived_at = now(), updated_at = now()
            WHERE id = $1 AND archived_at IS NULL
            RETURNING *
            "#,
        )
        .bind(wallet_id)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(wallet) = archived {
            return Ok(wallet);
        }

        // Distinguish "already archived" (conflict) from "does not exist" (not found).
        let exists: Option<(Option<chrono::DateTime<chrono::Utc>>,)> =
            sqlx::query_as("SELECT archived_at FROM wallets WHERE id = $1")
                .bind(wallet_id)
                .fetch_optional(&self.pool)
                .await?;

        match exists {
            Some(_) => Err(StoreError::Conflict),
            None => Err(StoreError::NotFound),
        }
    }

    /// Update a wallet's mutable metadata (label, description). Archived wallets are immutable:
    /// the predicate includes `archived_at IS NULL` so a concurrent archive transition can never
    /// be overwritten or implicitly cleared by an update. Returns [`StoreError::Conflict`] when
    /// the wallet is archived or missing.
    pub async fn update_wallet_metadata(
        &self,
        wallet_id: Uuid,
        label: Option<&str>,
        description: Option<&str>,
    ) -> Result<Wallet, StoreError> {
        sqlx::query_as::<_, Wallet>(
            r#"
            UPDATE wallets
            SET label = COALESCE($2, label),
                description = COALESCE($3, description),
                updated_at = now()
            WHERE id = $1 AND archived_at IS NULL
            RETURNING *
            "#,
        )
        .bind(wallet_id)
        .bind(label)
        .bind(description)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::Conflict)
    }
}
