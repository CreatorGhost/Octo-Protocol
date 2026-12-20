//! Address allocation (muxed-id counter bump + insert, all-or-nothing).

use uuid::Uuid;

use crate::error::StoreError;
use crate::models::Address;
use crate::{NewAddress, Store};

impl Store {
    /// Atomically allocate the next muxed id for `wallet_id` and insert the address row.
    ///
    /// The counter bump and the insert happen in one transaction with a row lock, so two
    /// concurrent callers always get distinct, gap-free-enough ids and never collide.
    ///
    /// Idempotency: when `customer_ref` is `Some`, the `(wallet_id, customer_ref)` pair is the
    /// allocation key. A repeated request for the same pair returns the existing address
    /// unchanged (same muxed id, derived address, and metadata) instead of consuming another
    /// derived id, so lost-response retries are safe. Concurrent retries race on the unique
    /// `(wallet_id, customer_ref)` constraint; the loser rolls back its counter bump and maps
    /// to the winner's allocation. Requests without a `customer_ref` are not deduplicated.
    ///
    /// `customer_ref` is unique per wallet (enforced by the database unique constraint).
    /// Concurrent allocations of the same reference race on that constraint: exactly one
    /// caller wins and the others receive [`StoreError::Conflict`].
    pub async fn allocate_address(
        &self,
        wallet_id: Uuid,
        muxed_address_for: impl FnOnce(i64) -> Result<String, ()>,
        customer_ref: Option<&str>,
        metadata: serde_json::Value,
    ) -> Result<Address, StoreError> {
        let mut muxed_address_for = Some(muxed_address_for);
        let mut rows = self
            .allocate_addresses(
                wallet_id,
                |id| match muxed_address_for.take() {
                    Some(derive) => derive(id),
                    None => Err(()),
                },
                vec![NewAddress {
                    customer_ref,
                    metadata,
                }],
            )
            .await?;
        rows.pop().ok_or(StoreError::NotFound)
    }

    /// Allocate one address per entry in `new`, all-or-nothing.
    ///
    /// One `UPDATE ... RETURNING` reserves a contiguous block of muxed ids under the wallet's row
    /// lock, so concurrent batches serialize and never overlap; any failed insert (e.g. a
    /// duplicate `customer_ref`) rolls back the whole batch, counter bump included.
    ///
    /// Idempotency: entries with a `customer_ref` are keyed by `(wallet_id, customer_ref)`. If
    /// the pair already exists, the existing address is returned as-is (no new id is consumed
    /// and the stored derivation/ownership is preserved). If a concurrent request wins the
    /// race, the unique-constraint conflict is mapped to the existing allocation.
    ///
    /// `customer_ref` uniqueness is scoped per wallet and enforced by the database unique
    /// constraint rather than a pre-check, so concurrent allocations of the same reference are
    /// race-safe: exactly one caller wins and the rest receive [`StoreError::Conflict`].
    pub async fn allocate_addresses(
        &self,
        wallet_id: Uuid,
        mut muxed_address_for: impl FnMut(i64) -> Result<String, ()>,
        new: Vec<NewAddress<'_>>,
    ) -> Result<Vec<Address>, StoreError> {
        if new.is_empty() {
            return Ok(Vec::new());
        }
        let count = i64::try_from(new.len()).map_err(|_| StoreError::NotFound)?;
        let mut tx = self.pool.begin().await?;

        // Reserve ids [first_id, first_id + count) and hold the row lock until commit.
        let first_id: i64 = sqlx::query_scalar(
            "UPDATE wallets SET next_muxed_id = next_muxed_id + $2, updated_at = now()
             WHERE id = $1 RETURNING next_muxed_id - $2",
        )
        .bind(wallet_id)
        .bind(count)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::NotFound)?;

        let mut addresses = Vec::with_capacity(new.len());
        for (muxed_id, item) in (first_id..).zip(new) {
            // Idempotent retry: return the existing allocation for this wallet/reference pair.
            if let Some(customer_ref) = item.customer_ref {
                let existing = sqlx::query_as::<_, Address>(
                    "SELECT * FROM addresses WHERE wallet_id = $1 AND customer_ref = $2",
                )
                .bind(wallet_id)
                .bind(customer_ref)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(address) = existing {
                    addresses.push(address);
                    continue;
                }
            }

            // Derive the muxed address for this id via the caller-provided closure (wallet-core).
            let muxed_address = muxed_address_for(muxed_id).map_err(|_| StoreError::NotFound)?;
            let inserted = sqlx::query_as::<_, Address>(
                r#"
                INSERT INTO addresses (wallet_id, muxed_id, muxed_address, customer_ref, metadata)
                VALUES ($1, $2, $3, $4, $5)
                RETURNING *
                "#,
            )
            .bind(wallet_id)
            .bind(muxed_id)
            .bind(&muxed_address)
            .bind(item.customer_ref)
            .bind(item.metadata)
            .fetch_one(&mut *tx)
            .await;

            match inserted {
                Ok(address) => addresses.push(address),
                Err(err) => {
                    // A concurrent request may have created the same wallet/reference pair.
                    // Roll back our reservation and return the winner's allocation.
                    if let Some(customer_ref) = item.customer_ref {
                        if let Some(address) = sqlx::query_as::<_, Address>(
                            "SELECT * FROM addresses WHERE wallet_id = $1 AND customer_ref = $2",
                        )
                        .bind(wallet_id)
                        .bind(customer_ref)
                        .fetch_optional(&self.pool)
                        .await?
                        {
                            tx.rollback().await?;
                            return Ok(vec![address]);
                        }
                    }
                    return Err(StoreError::from_sqlx_conflict(err));
                }
            }
        }

        tx.commit().await?;

        // Recheck ownership and canonical reference after allocation so a concurrent winner's
        // reference data is never assigned to or leaked to this caller.
        for address in &addresses {
            if address.wallet_id != wallet_id {
                return Err(StoreError::Conflict);
            }
            if let Some(expected_ref) = address.customer_ref.as_deref() {
                let canonical = self
                    .address_by_customer_ref(wallet_id, expected_ref)
                    .await?;
                match canonical {
                    Some(row) if row.id == address.id => {}
                    _ => return Err(StoreError::Conflict),
                }
            }
        }

        Ok(addresses)
    }

    /// List addresses for a wallet (most recent first), with optional cursor-based pagination.
    pub async fn list_addresses(
        &self,
        wallet_id: Uuid,
        limit: i64,
        before_id: Option<Uuid>,
    ) -> Result<Vec<Address>, StoreError> {
        let rows = sqlx::query_as::<_, Address>(
            r#"
            SELECT * FROM addresses
            WHERE wallet_id = $1
              AND ($2::uuid IS NULL OR (created_at, id) < (
                  SELECT created_at, id FROM addresses WHERE id = $2
              ))
            ORDER BY created_at DESC, id DESC
            LIMIT $3
            "#,
        )
        .bind(wallet_id)
        .bind(before_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Paginated version of [`list_addresses`]: returns at most `limit` rows, newest first.
    /// Pass the last page's final address id as `before_id` to fetch the next page.
    pub async fn list_addresses_page(
        &self,
        wallet_id: Uuid,
        limit: i64,
        before_id: Option<Uuid>,
    ) -> Result<Vec<Address>, StoreError> {
        let rows = sqlx::query_as::<_, Address>(
            r#"
            SELECT * FROM addresses
            WHERE wallet_id = $1
              AND ($2::uuid IS NULL OR (created_at, id) < (
                    SELECT created_at, id FROM addresses WHERE id = $2
                  ))
            ORDER BY created_at DESC, id DESC
            LIMIT $3
            "#,
        )
        .bind(wallet_id)
        .bind(before_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Fetch an address by id.
    pub async fn get_address(&self, id: Uuid) -> Result<Option<Address>, StoreError> {
        let row = sqlx::query_as::<_, Address>("SELECT * FROM addresses WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    /// Find a wallet's address by the integrator's `customer_ref` (unique per wallet, indexed).
    pub async fn address_by_customer_ref(
        &self,
        wallet_id: Uuid,
        customer_ref: &str,
    ) -> Result<Option<Address>, StoreError> {
        let row = sqlx::query_as::<_, Address>(
            "SELECT * FROM addresses WHERE wallet_id = $1 AND customer_ref = $2",
        )
        .bind(wallet_id)
        .bind(customer_ref)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Bulk form of [`Store::address_by_customer_ref`]: the addresses in `wallet_id` whose
    /// `customer_ref` is one of `customer_refs`, in no particular order.
    ///
    /// Scoped to the wallet exactly like the single lookup, so a reference that exists only on
    /// another wallet is simply absent from the result. References with no address are omitted;
    /// callers match results back to their inputs by `customer_ref`. `customer_ref` is unique per
    /// wallet, so there is at most one row per input. Callers must bound `customer_refs`.
    pub async fn addresses_by_customer_refs(
        &self,
        wallet_id: Uuid,
        customer_refs: &[String],
    ) -> Result<Vec<Address>, StoreError> {
        let rows = sqlx::query_as::<_, Address>(
            "SELECT * FROM addresses WHERE wallet_id = $1 AND customer_ref = ANY($2)",
        )
        .bind(wallet_id)
        .bind(customer_refs)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Find the address for a given `(wallet_id, muxed_id)`, if any.
    pub async fn address_by_muxed_id(
        &self,
        wallet_id: Uuid,
        muxed_id: i64,
    ) -> Result<Option<Address>, StoreError> {
        let row = sqlx::query_as::<_, Address>(
            "SELECT * FROM addresses WHERE wallet_id = $1 AND muxed_id = $2",
        )
        .bind(wallet_id)
        .bind(muxed_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }
}
