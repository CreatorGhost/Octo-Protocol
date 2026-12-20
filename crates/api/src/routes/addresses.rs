//! Address endpoints: generate a customer deposit address (singly or in an atomic batch), list
//! them with pagination or look one up by `customer_ref`.
//!
//! Each address is returned in **both** forms — the muxed `M...` (default) and the
//! `G...` + numeric `memo_id` fallback for senders that don't support muxed (see
//! `docs/deposit-model.md`).
//!
//! # Accepted `customer_ref` syntax
//!
//! `customer_ref` is an opaque caller identifier. The same validator is applied on create
//! (single and batch) and on lookup so that a reference can never be persisted under one
//! normalization and matched under another. A reference is accepted only when it:
//!
//! - is non-empty and at most [`CUSTOMER_REF_MAX`] characters long;
//! - contains only ASCII alphanumerics and the separators `-`, `_`, `.`, `:`;
//! - has no leading or trailing whitespace, no internal whitespace, and no control characters;
//! - does not start or end with a separator, and contains no repeated separators (`--`, `..`, ...).
//!
//! Anything else is rejected with the stable `400 Bad Request` envelope before any persistence or
//! matching happens. Accepted values are stored verbatim (no case folding or trimming).

use crate::auth::{authorize_wallet, authorize_wallet_scope};
use crate::error::{ApiError, ApiResult, Envelope};
use crate::json::parse_optional;
use crate::state::AppState;
use crate::validation::{clean_optional, CUSTOMER_REF_MAX};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use octo_store::NewAddress;
use octo_wallet_core::encode_muxed;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Request body for creating an address.
#[derive(Debug, Default, Deserialize)]
pub struct CreateAddressRequest {
    /// Opaque caller reference for their own user; unique per wallet.
    #[serde(default)]
    pub customer_ref: Option<String>,
    /// Arbitrary metadata echoed back in webhooks.
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

/// Hard cap on addresses per batch request: bounds lock hold time and per-request DB work.
pub const MAX_BATCH_ADDRESSES: usize = 100;

/// Request body for `POST /v1/wallets/{id}/addresses/batch`.
#[derive(Debug, Default, Deserialize)]
pub struct BatchCreateAddressRequest {
    #[serde(default)]
    pub addresses: Vec<CreateAddressRequest>,
}

/// Addresses created by one batch, in request order.
#[derive(Debug, Serialize)]
pub struct BatchAddressResponse {
    pub data: Vec<AddressView>,
}

/// Query for `list_addresses`: pagination, or an exact `customer_ref` lookup.
#[derive(Debug, Default, Deserialize)]
pub struct AddressListParams {
    /// Maximum rows to return (default 50, max 200).
    pub limit: Option<i64>,
    /// Cursor: return rows created before this id (exclusive).
    pub before: Option<Uuid>,
    /// Return only the address carrying this reference (zero or one row).
    pub customer_ref: Option<String>,
}

/// Hard cap on references per bulk lookup: bounds the query size and the response.
pub const MAX_LOOKUP_REFERENCES: usize = 100;

/// Request body for `POST /v1/wallets/{id}/addresses/lookup`.
#[derive(Debug, Default, Deserialize)]
pub struct LookupAddressesRequest {
    #[serde(default)]
    pub customer_refs: Vec<String>,
}

/// Result for one requested reference.
#[derive(Debug, Serialize)]
pub struct AddressLookupResult {
    /// The reference as requested (trimmed), so results can be matched to inputs.
    pub customer_ref: String,
    /// `true` when this wallet has an address carrying the reference.
    pub found: bool,
    /// The address, or `null` when `found` is `false`.
    pub address: Option<AddressView>,
}

/// One result per requested reference, in request order.
#[derive(Debug, Serialize)]
pub struct AddressLookupResponse {
    pub data: Vec<AddressLookupResult>,
}

/// An address in both deposit forms.
#[derive(Debug, Serialize)]
pub struct AddressView {
    pub id: Uuid,
    pub customer_ref: Option<String>,
    /// Default form handed to customers.
    pub muxed_address: String,
    /// Fallback for `G...`+memo senders (same id as the muxed address).
    pub base_address: String,
    pub memo_id: i64,
    pub metadata: serde_json::Value,
    /// Lifetime total (stroops) of confirmed deposits credited to this address. Historical
    /// bookkeeping, not a live balance — deposits to any address land in the wallet's single
    /// master account (the point of muxed addresses is that there is nothing to sweep), so this
    /// will not match a per-address on-chain balance query.
    pub received_stroops: i64,
}

/// Paginated list response for addresses.
#[derive(Debug, Serialize)]
pub struct AddressListResponse {
    pub data: Vec<AddressView>,
    /// UUID of the last row in this page, or null if there are no more rows.
    pub next_cursor: Option<Uuid>,
}

/// Characters permitted inside a `customer_ref` besides ASCII alphanumerics.
const CUSTOMER_REF_SEPARATORS: [char; 4] = ['-', '_', '.', ':'];

/// Shared validator for `customer_ref` on every create and lookup path.
///
/// Returns the canonical (verbatim) reference on success, or the stable bad-request envelope on
/// failure. See the module docs for the accepted syntax.
pub fn validate_customer_ref(field: &str, raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(ApiError::BadRequest(format!("{field} must not be empty")));
    }
    if value.chars().count() > CUSTOMER_REF_MAX {
        return Err(ApiError::BadRequest(format!(
            "{field} must be at most {CUSTOMER_REF_MAX} characters"
        )));
    }
    let mut prev_sep = false;
    for (idx, ch) in value.chars().enumerate() {
        if ch.is_ascii_alphanumeric() {
            prev_sep = false;
            continue;
        }
        if CUSTOMER_REF_SEPARATORS.contains(&ch) {
            if idx == 0 || prev_sep {
                return Err(ApiError::BadRequest(format!(
                    "{field} must not start with or repeat separators"
                )));
            }
            prev_sep = true;
            continue;
        }
        return Err(ApiError::BadRequest(format!(
            "{field} contains an unsupported character"
        )));
    }
    if prev_sep {
        return Err(ApiError::BadRequest(format!(
            "{field} must not end with a separator"
        )));
    }
    Ok(Some(value.to_string()))
}

/// `POST /v1/wallets/{id}/addresses`
pub async fn create_address(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Envelope<AddressView>>)> {
    // Authorize via login JWT (wallet owner) or API key (key's wallet).
    authorize_wallet_scope(&headers, &state, wallet_id, "write").await?;
    let req: CreateAddressRequest = parse_optional(&body)?;
    let customer_ref = validate_customer_ref("customer_ref", req.customer_ref.as_deref())?;

    // Fetch the wallet to learn its base G... account (the muxed addresses encode it).
    let wallet = state.store().get_wallet(wallet_id).await?;
    if wallet.is_archived() {
        return Err(ApiError::Forbidden("wallet is archived".into()));
    }
    let base = wallet.stellar_account_g.clone();

    let metadata = req.metadata.unwrap_or_else(|| serde_json::json!({}));

    // allocate_address bumps the muxed-id counter atomically and derives the M... via this closure.
    let address = state
        .store()
        .allocate_address(
            wallet_id,
            |id| {
                // muxed_id is a positive i64 from the counter; encode needs u64.
                let id_u64 = u64::try_from(id).map_err(|_| ())?;
                encode_muxed(&base, id_u64).map_err(|_| ())
            },
            customer_ref.as_deref(),
            metadata,
        )
        .await?; // duplicate customer_ref -> 409

    if let Some(uid) = wallet.user_id {
        crate::audit::record(
            &state,
            uid,
            "generated a deposit address",
            crate::audit::category::ADDRESS,
            wallet.label.as_deref(),
            &headers,
        )
        .await;
    }

    // A brand-new address has no deposits yet, so this is always 0 — no query needed.
    let view = AddressView {
        id: address.id,
        customer_ref: address.customer_ref,
        muxed_address: address.muxed_address,
        base_address: wallet.stellar_account_g,
        memo_id: address.muxed_id,
        metadata: address.metadata,
        received_stroops: 0,
    };
    let (status, json) = Envelope::created(view);
    Ok((status, json))
}

/// `POST /v1/wallets/{id}/addresses/batch` — allocate up to [`MAX_BATCH_ADDRESSES`] addresses
/// atomically: either every address is created or none is.
pub async fn create_addresses_batch(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Envelope<BatchAddressResponse>>)> {
    authorize_wallet_scope(&headers, &state, wallet_id, "write").await?;
    let req: BatchCreateAddressRequest = parse_optional(&body)?;
    if req.addresses.is_empty() {
        return Err(ApiError::BadRequest("addresses must contain at least one entry".into()));
    }
    if req.addresses.len() > MAX_BATCH_ADDRESSES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_BATCH_ADDRESSES} addresses may be allocated per request"
        )));
    }

    // Validate everything up front so a bad entry fails the batch before any id is reserved.
    let mut seen = std::collections::HashSet::new();
    let mut items = Vec::with_capacity(req.addresses.len());
    for (i, entry) in req.addresses.into_iter().enumerate() {
        let customer_ref = validate_customer_ref(
            &format!("addresses[{i}].customer_ref"),
            entry.customer_ref.as_deref(),
        )?;
        if let Some(r) = &customer_ref {
            if !seen.insert(r.clone()) {
                return Err(ApiError::ConflictWith(format!(
                    "addresses[{i}].customer_ref duplicates an earlier entry in this batch"
                )));
            }
        }
        items.push((customer_ref, entry.metadata.unwrap_or_else(|| serde_json::json!({}))));
    }

    let wallet = state.store().get_wallet(wallet_id).await?;
    if wallet.is_archived() {
        return Err(ApiError::Forbidden("wallet is archived".into()));
    }
    let base = wallet.stellar_account_g.clone();

    // One transaction: contiguous id block under the wallet row lock, rolled back on any failure.
    let addresses = state
        .store()
        .allocate_addresses(
            wallet_id,
            |id| {
                let id_u64 = u64::try_from(id).map_err(|_| ())?;
                encode_muxed(&base, id_u64).map_err(|_| ())
            },
            items
                .iter()
                .map(|(customer_ref, metadata)| NewAddress {
                    customer_ref: customer_ref.as_deref(),
                    metadata: metadata.clone(),
                })
                .collect(),
        )
        .await?; // duplicate customer_ref -> 409, nothing persisted

    if let Some(uid) = wallet.user_id {
        crate::audit::record(
            &state,
            uid,
            "generated deposit addresses",
            crate::audit::category::ADDRESS,
            wallet.label.as_deref(),
            &headers,
        )
        .await;
    }

    let data = addresses
        .into_iter()
        .map(|address| AddressView {
            id: address.id,
            customer_ref: address.customer_ref,
            muxed_address: address.muxed_address,
            base_address: wallet.stellar_account_g.clone(),
            memo_id: address.muxed_id,
            metadata: address.metadata,
            received_stroops: 0,
        })
        .collect();
    let (status, json) = Envelope::created(BatchAddressResponse { data });
    Ok((status, json))
}

/// `POST /v1/wallets/{id}/addresses/lookup` — look up up to [`MAX_LOOKUP_REFERENCES`] deposit
/// addresses by `customer_ref` in one request.
///
/// Read-only (any credential that can list addresses may call it; it is a `POST` only so the
/// references travel in the body, not the URL). Each reference follows the single
/// `?customer_ref=` lookup: exact match, scoped to this wallet, trimmed and validated the same
/// way, and an unknown reference is reported as `found: false` rather than failing the batch.
/// A malformed reference, an empty list, or too many references fails the whole request with
/// `400` before anything is queried. Repeated references are allowed and answered each time.
pub async fn lookup_addresses(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Envelope<AddressLookupResponse>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let req: LookupAddressesRequest = parse_optional(&body)?;
    if req.customer_refs.is_empty() {
        return Err(ApiError::BadRequest(
            "customer_refs must contain at least one entry".into(),
        ));
    }
    if req.customer_refs.len() > MAX_LOOKUP_REFERENCES {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_LOOKUP_REFERENCES} customer_refs may be looked up per request"
        )));
    }

    // Validate everything up front so one bad entry fails the request before any query runs.
    let mut refs = Vec::with_capacity(req.customer_refs.len());
    for (i, raw) in req.customer_refs.iter().enumerate() {
        let field = format!("customer_refs[{i}]");
        let cleaned = clean_optional(&field, Some(raw), CUSTOMER_REF_MAX)?
            .ok_or_else(|| ApiError::BadRequest(format!("{field} must not be empty")))?;
        refs.push(cleaned);
    }

    let wallet = state.store().get_wallet(wallet_id).await?;
    let base = wallet.stellar_account_g.clone();

    let mut distinct = refs.clone();
    distinct.sort_unstable();
    distinct.dedup();
    let rows = state
        .store()
        .addresses_by_customer_refs(wallet_id, &distinct)
        .await?;

    let ids: Vec<Uuid> = rows.iter().map(|a| a.id).collect();
    let totals: std::collections::HashMap<Uuid, i64> = state
        .store()
        .sum_deposits_for_addresses(&ids)
        .await
        .map_err(|_| ApiError::Internal)?
        .into_iter()
        .collect();

    let by_ref: std::collections::HashMap<String, AddressView> = rows
        .into_iter()
        .filter_map(|a| {
            let customer_ref = a.customer_ref.clone()?;
            let view = AddressView {
                id: a.id,
                customer_ref: a.customer_ref,
                muxed_address: a.muxed_address,
                base_address: base.clone(),
                memo_id: a.muxed_id,
                metadata: a.metadata,
                received_stroops: totals.get(&a.id).copied().unwrap_or(0),
            };
            Some((customer_ref, view))
        })
        .collect();

    let data = refs
        .into_iter()
        .map(|customer_ref| {
            let address = by_ref.get(&customer_ref).map(|v| AddressView {
                id: v.id,
                customer_ref: v.customer_ref.clone(),
                muxed_address: v.muxed_address.clone(),
                base_address: v.base_address.clone(),
                memo_id: v.memo_id,
                metadata: v.metadata.clone(),
                received_stroops: v.received_stroops,
            });
            AddressLookupResult {
                found: address.is_some(),
                customer_ref,
                address,
            }
        })
        .collect();

    Ok(Envelope::ok(AddressLookupResponse { data }))
}

/// `GET /v1/wallets/{id}/addresses` — paginated list, or exact `customer_ref` lookup.
pub async fn list_addresses(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    Query(params): Query<AddressListParams>,
) -> ApiResult<Json<Envelope<AddressListResponse>>> {
    authorize_wallet_scope(&headers, &state, wallet_id, "read").await?;
    let customer_ref = validate_customer_ref("customer_ref", params.customer_ref.as_deref())?;

    let wallet = state.store().get_wallet(wallet_id).await?;
    let base = wallet.stellar_account_g.clone();

    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let rows = state
        .store()
        .list_addresses(wallet_id, customer_ref.as_deref(), params.before, limit)
        .await?;

    let next_cursor = if rows.len() as i64 == limit {
        rows.last().map(|a| a.id)
    } else {
        None
    };
    let data = rows
        .into_iter()
        .map(|address| AddressView {
            id: address.id,
            customer_ref: address.customer_ref,
            muxed_address: address.muxed_address,
            base_address: base.clone(),
            memo_id: address.muxed_id,
            metadata: address.metadata,
            received_stroops: address.received_stroops,
        })
        .collect();
    Ok(Json(Envelope::ok(AddressListResponse { data, next_cursor })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn customer_ref_accepts_valid_syntax() {
        let cases = [
            ("a", true),
            ("user-123", true),
            ("user_123", true),
            ("user.123", true),
            ("user:123", true),
            ("A1-b2_c3.d4:e5", true),
            ("0", true),
        ];
        for (input, ok) in cases {
            let res = validate_customer_ref("customer_ref", Some(input));
            assert_eq!(res.is_ok(), ok, "input {input:?}");
        }
    }

    #[test]
    fn customer_ref_rejects_malformed_syntax() {
        let cases = [
            ("", false),
            (" ", false),
            (" user", false),
            ("user ", false),
            ("us er", false),
            ("user\t1", false),
            ("user\n1", false),
            ("user\u{0}1", false),
            ("user\u{7f}1", false),
            ("-user", false),
            ("user-", false),
            ("user--1", false),
            ("user..1", false),
            ("user__1", false),
            ("user::1", false),
            ("user/1", false),
            ("user\\1", false),
            ("user 1", false),
            ("üser", false),
            ("用户", false),
            ("user@1", false),
        ];
        for (input, ok) in cases {
            let res = validate_customer_ref("customer_ref", Some(input));
            assert_eq!(res.is_ok(), ok, "input {input:?}");
        }
    }

    #[test]
    fn customer_ref_enforces_boundary_lengths() {
        let max = "a".repeat(CUSTOMER_REF_MAX);
        assert!(validate_customer_ref("customer_ref", Some(&max)).is_ok());
        let too_long = "a".repeat(CUSTOMER_REF_MAX + 1);
        assert!(validate_customer_ref("customer_ref", Some(&too_long)).is_err());
    }

    #[test]
    fn customer_ref_none_is_allowed() {
        assert!(validate_customer_ref("customer_ref", None).unwrap().is_none());
    }
}
