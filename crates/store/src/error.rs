//! Store error type.

use thiserror::Error;

/// Errors from the persistence layer.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying database error.
    #[error("database error")]
    Database(#[from] sqlx::Error),

    /// A migration failed to apply.
    #[error("migration error")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Another process is applying migrations and did not finish within the wait budget.
    #[error(
        "migrations are held by another process; gave up after {0:?}. Wait for the migrating \
         process (`octo-server --migrate-only`) to finish, then retry"
    )]
    MigrationLockTimeout(std::time::Duration),

    /// A uniqueness constraint was violated (e.g. duplicate on-chain tx, or idempotency key).
    /// Callers use this to make inserts idempotent without leaking DB internals.
    #[error("conflict: record already exists")]
    Conflict,

    /// A requested row was not found.
    #[error("not found")]
    NotFound,

    /// The daily sponsorship budget would be exceeded by this request.
    #[error("daily sponsorship budget exceeded")]
    BudgetExceeded,

    /// An OTP was wrong, expired, already used, over the attempt limit, or tx-hash mismatched.
    #[error("invalid or expired code")]
    InvalidOtp,

    /// A Stellar memo ID cannot be negative.
    #[error("memo id must be nonnegative")]
    InvalidMemoId,

    /// The wallet has been archived and no longer accepts write operations.
    #[error("wallet is archived")]
    WalletArchived,

    /// An address with this `customer_ref` already exists on the wallet.
    #[error("customer_ref already in use for this wallet")]
    DuplicateCustomerRef,

    /// The audit hash chain for a user is malformed, so it must not be extended.
    #[error("audit chain is corrupt")]
    AuditChainCorrupt,
}

impl StoreError {
    /// Map a raw sqlx error to [`StoreError::Conflict`] when it is a unique-violation, otherwise
    /// pass it through. Lets callers treat "already inserted" as a benign no-op.
    pub(crate) fn from_sqlx_conflict(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(ref dbe) = err {
            // Postgres unique_violation = SQLSTATE 23505.
            if dbe.code().as_deref() == Some("23505") {
                // A duplicate customer reference gets its own actionable error.
                if dbe.constraint() == Some("idx_addresses_wallet_customer_ref") {
                    return StoreError::DuplicateCustomerRef;
                }
                return StoreError::Conflict;
            }
        }
        StoreError::Database(err)
    }

    /// Map a raw sqlx error to [`StoreError::Conflict`] when it is a unique-violation or an
    /// active-key constraint violation, otherwise pass it through. Used by API-key rotation so
    /// concurrent replacement races surface as a conflict instead of an internal error, without
    /// ever exposing raw key material.
    pub(crate) fn from_sqlx_api_key_conflict(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(ref dbe) = err {
            // Postgres unique_violation = SQLSTATE 23505.
            if dbe.code().as_deref() == Some("23505") {
                return StoreError::Conflict;
            }
            // Postgres check_violation = SQLSTATE 23514, used by the one-active-key invariant.
            if dbe.code().as_deref() == Some("23514") {
                return StoreError::Conflict;
            }
        }
        StoreError::Database(err)
    }
}
