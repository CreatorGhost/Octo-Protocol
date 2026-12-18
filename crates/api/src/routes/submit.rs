//! Non-custodial submit endpoint: relay a client-signed transaction to Horizon.
//!
//! The private key never touches the server — the client builds and signs locally (dashboard or
//! SDK) and Octo validates, submits, and records history. Authorization to *move funds* is the
//! user's own ed25519 signature (checked by the network); the API credential only authorizes use
//! of Octo's relay + bookkeeping.

use crate::auth::{authorize_wallet, authorize_wallet_scope, require_login};
use crate::error::{internal, ApiError, ApiResult, Envelope};
use crate::json::parse_optional;
use crate::state::AppState;
use crate::submit_validation::validate_signed_xdr;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use octo_wallet_core::compute_inner_tx_hash;
use serde::{Deserialize, Serialize};
use crate::signing_policy::MIN_BASE_FEE_STROOPS;
use uuid::Uuid;

/// Withdrawal-OTP TTL. Matches the signup OTP's 10-minute window.
const WITHDRAW_OTP_TTL_MINUTES: i64 = 10;

/// Stroops (1e-7) as a trimmed decimal string, matching Horizon's own asset precision.
fn format_amount(stroops: i64) -> String {
    let s = format!("{:.7}", stroops as f64 / 10_000_000.0);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

#[derive(Debug, Default, Deserialize)]
pub struct SubmitSignedRequest {
    /// Base64 XDR of the client-signed v1 `TransactionEnvelope`.
    pub transaction_xdr: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SubmitSignedResponse {
    pub status: String,
    pub stellar_tx_hash: Option<String>,
    /// Human-readable reason when `status == "failed"` (from Horizon result codes).
    pub detail: Option<String>,
}

/// Map common Stellar result codes to human-readable explanations.
fn explain_code(code: &str) -> String {
    match code {
        "op_underfunded" => "Insufficient balance to cover this amount.".into(),
        "op_low_reserve" => {
            "Not enough XLM to satisfy the base reserve (each trustline/subentry reserves 0.5 XLM)."
                .into()
        }
        "op_no_destination" => "The destination account does not exist on this network.".into(),
        "op_no_trust" => {
            "The destination has no trustline for this asset — they must add one first.".into()
        }
        "op_no_issuer" => "The asset issuer does not exist on this network.".into(),
        "op_invalid_limit" => "The trust limit is invalid.".into(),
        "op_line_full" => "The destination's trustline limit would be exceeded.".into(),
        "tx_bad_seq" => {
            "Stale sequence number — refresh signing info and rebuild the transaction.".into()
        }
        "tx_bad_auth" => {
            "Signature verification failed — the transaction was not signed by this wallet's key."
                .into()
        }
        "tx_insufficient_fee" => "The network fee was too low; rebuild with a higher fee.".into(),
        other => format!("Transaction failed ({other})."),
    }
}

/// Result of `relay_signed_transaction`: the response plus the payment destination (for audit
/// logging / withdrawal emails), when the transaction was a Payment/PathPayment.
pub struct RelayOutcome {
    pub response: SubmitSignedResponse,
    pub destination: Option<String>,
    pub amount_stroops: Option<i64>,
    pub asset_code: Option<String>,
}

/// Best-effort write of a withdrawal history row; idempotent per tx hash (see the store call).
async fn record_withdrawal(
    state: &AppState,
    wallet_id: Uuid,
    wallet: &octo_store::Wallet,
    p: &crate::submit_validation::PaymentSummary,
    tx_hash: &str,
    status: &str,
    ledger: Option<i64>,
) {
    let row = octo_store::NewWithdrawalTransaction {
        wallet_id,
        asset_code: &p.asset_code,
        asset_issuer: p.asset_issuer.as_deref(),
        amount_stroops: p.amount_stroops,
        source_account: &wallet.stellar_account_g,
        destination_account: &p.destination,
        stellar_tx_hash: Some(tx_hash),
        status,
        ledger,
        max_time: p.max_time,
    };
    if let Err(e) = state.store().record_withdrawal_transaction(row).await {
        tracing::warn!(wallet = %wallet_id, error = ?e, "failed to record withdrawal history");
    }
}

/// Core relay logic shared by `submit_signed` and the withdrawal OTP `confirm` endpoint: validate,
/// allowlist-check, submit to Horizon, and record history. Callers handle auth and OTP gating.
pub async fn relay_signed_transaction(
    state: &AppState,
    wallet_id: Uuid,
    wallet: &octo_store::Wallet,
    signed_xdr: &str,
) -> ApiResult<RelayOutcome> {
    // Hold the account lock across validation, the Horizon submit, and persistence.
    // This makes concurrent withdrawal requests observe the post-submit sequence.
    let _sequence_guard = state.sequence_lock(wallet.stellar_account_g.clone()).await;
    // Pure validation: v1 envelope, ≥1 signature, source == this wallet, op allowlist.
    let payment = validate_signed_xdr(signed_xdr, &wallet.stellar_account_g)?;

    // Withdrawal allowlist: if the wallet has opted in, a Payment/PathPayment destination must be
    // pre-approved. Checked BEFORE anything touches Horizon, so a blocked send never reaches the
    // network. Off by default (see migration 0013) — enabling this can never retroactively lock a
    // wallet out of an address it already used.
    if let Some(p) = &payment {
        let allowlist_enabled = state
            .store()
            .get_withdrawal_allowlist_config(wallet_id)
            .await
            .map_err(internal)?
            .is_some_and(|c| c.enabled);
        if allowlist_enabled {
            let base_destination = octo_wallet_core::to_base_account(&p.destination)
                .map_err(|_| ApiError::BadRequest("destination is not a valid address".into()))?;
            let ok = state
                .store()
                .is_address_whitelisted(wallet_id, &base_destination)
                .await
                .map_err(internal)?;
            if !ok {
                return Err(ApiError::Forbidden(
                    "destination is not on this wallet's withdrawal allowlist".into(),
                ));
            }
        }
    }

    // Compute the canonical tx hash up-front so the response/record always reference it, even
    // when Horizon submission errors out at the transport layer.
    let precomputed_hash = hex::encode(
        compute_inner_tx_hash(signed_xdr, state.network())
            .map_err(|_| ApiError::BadRequest("transaction_xdr could not be hashed".into()))?,
    );

    // Record the intent as `pending` BEFORE touching Horizon, so a crash after the network
    // accepts the transaction leaves a row the reconciler can resolve by hash.
    if let Some(p) = &payment {
        record_withdrawal(state, wallet_id, wallet, p, &precomputed_hash, "pending", None).await;
    }

    let submit = state.horizon().submit_transaction(signed_xdr).await;

    // `settled == false` means the outcome is unknown (transport error): the transaction may
    // still have landed, so the row stays `pending` for the reconciler.
    let (status, hash, detail, settled, ledger) = match submit {
        Ok(r) if r.successful => ("confirmed", Some(r.hash), None, true, r.ledger),
        Ok(r) => {
            let reason = r
                .operation_codes
                .iter()
                .find(|c| c.as_str() != "op_success")
                .map(|c| explain_code(c))
                .or_else(|| r.transaction_code.as_deref().map(explain_code));
            ("failed", Some(r.hash), reason, true, r.ledger)
        }
        Err(ApiError::BadRequest(msg)) => {
            ("failed", Some(precomputed_hash.clone()), Some(msg), true, None)
        }
        Err(_) => (
            "failed",
            Some(precomputed_hash.clone()),
            Some("Could not reach the Stellar network — try again.".into()),
            false,
            None,
        ),
    };

    if let (Some(p), true) = (&payment, settled) {
        record_withdrawal(state, wallet_id, wallet, p, &precomputed_hash, status, ledger).await;
    }

    Ok(RelayOutcome {
        response: SubmitSignedResponse {
            status: status.to_string(),
            stellar_tx_hash: hash,
            detail,
        },
        destination: payment.as_ref().map(|p| p.destination.clone()),
        amount_stroops: payment.as_ref().map(|p| p.amount_stroops),
        asset_code: payment.as_ref().map(|p| p.asset_code.clone()),
    })
}

/// `POST /v1/wallets/:id/submit-signed`
pub async fn submit_signed(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Envelope<SubmitSignedResponse>>)> {
    authorize_wallet_scope(&headers, &state, wallet_id, "write").await?;
    // For the audit log only: present when the caller used a login JWT (None for API keys).
    let audit_user = crate::auth::authenticate(&headers, &state).await.ok();
    let wallet = state.store().get_wallet(wallet_id).await?;
    if wallet.is_archived() {
        return Err(ApiError::Forbidden("wallet is archived".into()));
    }

    let req: SubmitSignedRequest = parse_optional(&body)?;
    let signed_xdr = req
        .transaction_xdr
        .filter(|x| !x.is_empty())
        .ok_or_else(|| ApiError::BadRequest("transaction_xdr is required".into()))?;

    let outcome = relay_signed_transaction(&state, wallet_id, &wallet, &signed_xdr).await?;

    if let Some(user_id) = audit_user {
        crate::audit::record(
            &state,
            user_id,
            &format!(
                "submitted a signed transaction ({})",
                outcome.response.status
            ),
            crate::audit::category::WALLET,
            outcome.destination.as_deref(),
            &headers,
        )
        .await;
    }

    let (code, json) = Envelope::created(outcome.response);
    Ok((code, json))
}

/// Status of one transaction this wallet relayed through `submit-signed` / `withdraw/confirm`.
#[derive(Debug, Serialize)]
pub struct SubmissionStatusResponse {
    /// Lowercase hex transaction hash, as returned when the transaction was submitted.
    pub stellar_tx_hash: String,
    /// `pending` (outcome not yet known — it may still land), `confirmed` or `failed`.
    pub status: String,
    /// Ledger the transaction closed in, once known.
    pub ledger: Option<i64>,
    pub asset_code: String,
    pub asset_issuer: Option<String>,
    pub amount_stroops: i64,
    pub destination_account: Option<String>,
    /// When Octo first recorded the submission.
    pub submitted_at: chrono::DateTime<chrono::Utc>,
}

/// A Stellar transaction hash: 64 hex characters. Returned lowercased (what the relay stores).
fn normalize_tx_hash(raw: &str) -> Option<String> {
    (raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| raw.to_ascii_lowercase())
}

/// `GET /v1/wallets/:id/submissions/:hash` — where a transaction this wallet submitted stands.
///
/// Read-authorized (login owner or read-scoped API key), so a service that only holds a read key
/// can poll a submission it did not make. Only withdrawals recorded for **this** wallet are
/// visible: another wallet's hash and a well-formed hash that was never submitted here both
/// answer `404`, so the endpoint can't be used to probe other wallets. A non-hex or wrong-length
/// hash is `400`.
pub async fn submission_status(
    State(state): State<AppState>,
    Path((wallet_id, hash)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> ApiResult<Json<Envelope<SubmissionStatusResponse>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let hash = normalize_tx_hash(&hash).ok_or_else(|| {
        ApiError::BadRequest("hash must be a 64-character hexadecimal transaction hash".into())
    })?;
    let row = state
        .store()
        .get_withdrawal_by_hash(wallet_id, &hash)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Envelope::ok(SubmissionStatusResponse {
        stellar_tx_hash: row.stellar_tx_hash.unwrap_or(hash),
        status: row.status,
        ledger: row.ledger,
        asset_code: row.asset_code,
        asset_issuer: row.asset_issuer,
        amount_stroops: row.amount_stroops,
        destination_account: row.destination_account,
        submitted_at: row.created_at,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct WithdrawOtpRequest {
    pub transaction_xdr: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct WithdrawConfirmRequest {
    pub transaction_xdr: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WithdrawOtpResponse {
    pub sent: bool,
}

fn require_xdr(x: Option<String>) -> ApiResult<String> {
    x.filter(|x| !x.is_empty())
        .ok_or_else(|| ApiError::BadRequest("transaction_xdr is required".into()))
}

/// `POST /v1/wallets/:id/withdraw/request-otp` — email a code bound to this exact, already-signed
/// transaction. Requires a dashboard login (not an API key) since this gates a sensitive action.
pub async fn withdraw_request_otp(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Envelope<WithdrawOtpResponse>>> {
    let user_id = require_login(&headers, &state).await?;
    let wallet = state.store().get_wallet(wallet_id).await?;
    if wallet.is_archived() {
        return Err(ApiError::Forbidden("wallet is archived".into()));
    }
    if wallet.user_id != Some(user_id) {
        return Err(ApiError::NotFound);
    }
    let user = state
        .store()
        .get_user(user_id)
        .await
        .map_err(internal)?
        .ok_or(ApiError::NotFound)?;

    let req: WithdrawOtpRequest = parse_optional(&body)?;
    let signed_xdr = require_xdr(req.transaction_xdr)?;

    // Validate up front so a garbage transaction never gets an OTP issued for it.
    validate_signed_xdr(&signed_xdr, &wallet.stellar_account_g)?;
    let tx_hash = hex::encode(
        compute_inner_tx_hash(&signed_xdr, state.network())
            .map_err(|_| ApiError::BadRequest("transaction_xdr could not be hashed".into()))?,
    );

    let code = octo_email::generate_otp();
    let code_hash = octo_email::hash_otp(&code);
    state
        .store()
        .create_otp(
            user_id,
            "withdrawal",
            &code_hash,
            Some(&tx_hash),
            chrono::Duration::minutes(WITHDRAW_OTP_TTL_MINUTES),
        )
        .await
        .map_err(internal)?;
    state
        .email()
        .send_otp(&user.email, "withdrawal", &code)
        .await
        .map_err(internal)?;

    Ok(Envelope::ok(WithdrawOtpResponse { sent: true }))
}

/// `POST /v1/wallets/:id/withdraw/confirm` — verify the OTP (bound to this exact transaction) and,
/// only if it's correct, relay to Horizon. A wrong/expired/reused code never reaches Horizon.
pub async fn withdraw_confirm(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Envelope<SubmitSignedResponse>>)> {
    let user_id = require_login(&headers, &state).await?;
    let wallet = state.store().get_wallet(wallet_id).await?;
    if wallet.is_archived() {
        return Err(ApiError::Forbidden("wallet is archived".into()));
    }
    if wallet.user_id != Some(user_id) {
        return Err(ApiError::NotFound);
    }
    let user = state
        .store()
        .get_user(user_id)
        .await
        .map_err(internal)?
        .ok_or(ApiError::NotFound)?;

    let req: WithdrawConfirmRequest = parse_optional(&body)?;
    let signed_xdr = require_xdr(req.transaction_xdr)?;
    let code = req
        .code
        .filter(|c| !c.is_empty())
        .ok_or_else(|| ApiError::BadRequest("code is required".into()))?;

    let tx_hash = hex::encode(
        compute_inner_tx_hash(&signed_xdr, state.network())
            .map_err(|_| ApiError::BadRequest("transaction_xdr could not be hashed".into()))?,
    );

    let code_hash = octo_email::hash_otp(&code);
    let payment = validate_signed_xdr(&signed_xdr, &wallet.stellar_account_g)?;
    if state
        .store()
        .verify_and_consume_otp(user_id, "withdrawal", &code_hash, Some(&tx_hash))
        .await
        .is_err()
    {
        // Wrong/expired/reused code: never touches Horizon. Tell the user in case it wasn't them.
        if let Some(p) = &payment {
            let body = octo_email::templates::withdrawal_failed_email(
                &format_amount(p.amount_stroops),
                &p.asset_code,
                &p.destination,
                "an incorrect verification code was entered",
            );
            let _ = state
                .email()
                .send(&user.email, "Withdrawal attempt failed", &body)
                .await;
        }
        return Err(ApiError::BadRequest("invalid or expired code".into()));
    }

    let outcome = relay_signed_transaction(&state, wallet_id, &wallet, &signed_xdr).await?;

    crate::audit::record(
        &state,
        user_id,
        &format!("confirmed a withdrawal ({})", outcome.response.status),
        crate::audit::category::WALLET,
        outcome.destination.as_deref(),
        &headers,
    )
    .await;

    let (amount, asset, destination) = (
        outcome.amount_stroops.map(format_amount),
        outcome.asset_code.clone(),
        outcome.destination.clone(),
    );
    if let (Some(amount), Some(asset), Some(destination)) = (amount, asset, destination) {
        let body = if outcome.response.status == "confirmed" {
            octo_email::templates::withdrawal_success_email(
                &amount,
                &asset,
                &destination,
                outcome.response.stellar_tx_hash.as_deref().unwrap_or(""),
            )
        } else {
            octo_email::templates::withdrawal_failed_email(
                &amount,
                &asset,
                &destination,
                outcome
                    .response
                    .detail
                    .as_deref()
                    .unwrap_or("the transaction was rejected"),
            )
        };
        let subject = if outcome.response.status == "confirmed" {
            "Withdrawal successful"
        } else {
            "Withdrawal attempt failed"
        };
        let _ = state.email().send(&user.email, subject, &body).await;
    }

    let (code, json) = Envelope::created(outcome.response);
    Ok((code, json))
}

/// `GET /v1/wallets/:id/signing-info` — what a client needs to build a transaction locally:
/// the account's current sequence number plus network parameters. No Horizon access required
/// client-side.
pub async fn signing_info(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
) -> ApiResult<Json<Envelope<SigningInfo>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let wallet = state.store().get_wallet(wallet_id).await?;

    let sequence = state
        .horizon()
        .account_sequence(&wallet.stellar_account_g)
        .await
        .map_err(|e| match e {
            ApiError::NotFound => ApiError::BadRequest(
                "This wallet is not funded on-chain yet. Fund it with XLM (testnet friendbot) first."
                    .into(),
            ),
            other => other,
        })?;

    let fee_policy = state.signing_policy();
    let base_fee_stroops = selected_signing_fee(&state).await;
    Ok(Envelope::ok(SigningInfo {
        account: wallet.stellar_account_g,
        sequence,
        network_passphrase: state.network().passphrase().to_string(),
        base_fee_stroops,
        max_time: fee_policy.max_time(),
    }))
}

pub(crate) async fn selected_signing_fee(state: &AppState) -> i64 {
    let policy = state.signing_policy();
    state
        .horizon()
        .recommended_fee_stroops(
            policy.fee_percentile(),
            MIN_BASE_FEE_STROOPS,
            policy.fee_ceiling_stroops(),
        )
        .await
}

#[derive(Debug, Serialize)]
pub struct SigningInfo {
    pub account: String,
    /// The account's current sequence number, as a **string**.
    ///
    /// This is not stylistic. Stellar sequence numbers are `(ledger << 32)`-based and are already
    /// ~1.6e16 on testnet, which is past JavaScript's `Number.MAX_SAFE_INTEGER` (9.007e15). Sent
    /// as a JSON number, `JSON.parse` silently rounds it — e.g. ...466433 becomes ...466432, one
    /// too low — so the client signs with a stale sequence and Horizon rejects the transaction
    /// with `tx_bad_seq`. The first withdrawal after funding happens to land on an even value and
    /// succeeds, which makes this look like an intermittent bug rather than a rounding one.
    ///
    /// Horizon itself returns `sequence` as a string for exactly this reason; we match it.
    #[serde(with = "crate::json::i64_as_string")]
    pub sequence: i64,
    pub network_passphrase: String,
    /// Selected per-operation fee in stroops, bounded by the configured ceiling.
    pub base_fee_stroops: i64,
    /// Absolute UNIX timestamp in seconds for the transaction time-bound `max_time`.
    pub max_time: u64,
}

#[derive(Debug, Default, Deserialize)]
pub struct WithdrawEstimateParams {
    /// Credit asset code; omit for native XLM.
    pub asset_code: Option<String>,
    /// Required with `asset_code`.
    pub asset_issuer: Option<String>,
    /// Optional amount to check against the withdrawable maximum.
    pub amount_stroops: Option<i64>,
    /// Operations in the transaction to be built (default 1).
    pub operations: Option<i64>,
}

/// `GET /v1/wallets/:id/withdraw/estimate` — preview the fee and minimum-balance impact of a
/// withdrawal before building it (#464). Read-only: one account read plus cached fee stats.
pub async fn withdraw_estimate(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    Query(q): Query<WithdrawEstimateParams>,
) -> ApiResult<Json<Envelope<crate::withdrawal_estimate::WithdrawalEstimate>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let asset = match (q.asset_code.filter(|c| !c.is_empty()), q.asset_issuer) {
        (None, _) => None,
        (Some(code), Some(issuer)) if !issuer.is_empty() => Some((code, issuer)),
        (Some(_), _) => {
            return Err(ApiError::BadRequest(
                "asset_issuer is required with asset_code".into(),
            ))
        }
    };
    let req = crate::withdrawal_estimate::EstimateRequest {
        asset,
        amount_stroops: q.amount_stroops,
        operations: q.operations.unwrap_or(1),
    };

    let wallet = state.store().get_wallet(wallet_id).await?;
    let info = state
        .horizon()
        .account_info(&wallet.stellar_account_g)
        .await
        .map_err(|e| match e {
            ApiError::NotFound => ApiError::BadRequest(
                "This wallet is not funded on-chain yet. Fund it with XLM (testnet friendbot) first."
                    .into(),
            ),
            other => other,
        })?;
    let fees = state.horizon().fee_stats().await?;
    Ok(Envelope::ok(crate::withdrawal_estimate::estimate(
        &info, fees, &req,
    )?))
}

const WITHDRAW_CONFIRM_RATE_LIMIT_THRESHOLD: u32 = 10;
const WITHDRAW_CONFIRM_RATE_LIMIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_amount_strips_trailing_zeros() {
        assert_eq!(format_amount(1_000_000), "0.1");
        assert_eq!(format_amount(10_000_000), "1");
        assert_eq!(format_amount(100_000_000), "10");
    }

    #[test]
    fn format_amount_handles_fractional_stroops() {
        assert_eq!(format_amount(1), "0.0000001");
        assert_eq!(format_amount(10), "0.000001");
        assert_eq!(format_amount(100), "0.00001");
    }

    #[test]
    fn format_amount_zero() {
        assert_eq!(format_amount(0), "0");
    }

    #[test]
    fn withdraw_confirm_rate_limit_threshold_is_reasonable() {
        assert!(WITHDRAW_CONFIRM_RATE_LIMIT_THRESHOLD >= 5);
        assert!(WITHDRAW_CONFIRM_RATE_LIMIT_THRESHOLD <= 20);
    }

    #[test]
    fn withdraw_confirm_rate_limit_window_is_one_hour() {
        assert_eq!(WITHDRAW_CONFIRM_RATE_LIMIT_WINDOW, std::time::Duration::from_secs(3600));
    }

    #[test]
    fn withdrawal_otp_ttl_is_ten_minutes() {
        assert_eq!(WITHDRAW_OTP_TTL_MINUTES, 10);
    }

    #[test]
    fn rate_limit_allows_reasonable_retry_count() {
        assert!(WITHDRAW_CONFIRM_RATE_LIMIT_THRESHOLD > 2);
    }

    #[test]
    fn explain_code_returns_human_readable_messages() {
        assert!(!explain_code("op_underfunded").is_empty());
        assert!(!explain_code("op_low_reserve").is_empty());
        assert!(!explain_code("tx_bad_seq").is_empty());
        assert!(!explain_code("unknown_code").contains("unknown_code"));
    }

    #[test]
    fn tx_hash_must_be_64_hex_characters_and_is_lowercased() {
        let upper = "AB".repeat(32);
        assert_eq!(normalize_tx_hash(&upper), Some("ab".repeat(32)));
        assert_eq!(normalize_tx_hash(&"0f".repeat(32)), Some("0f".repeat(32)));
        assert_eq!(normalize_tx_hash(&"a".repeat(63)), None);
        assert_eq!(normalize_tx_hash(&"a".repeat(65)), None);
        assert_eq!(normalize_tx_hash(&format!("{}g", "a".repeat(63))), None);
        assert_eq!(normalize_tx_hash(""), None);
    }

    #[test]
    fn internal_helper_maps_store_errors_to_opaque_internal() {
        let err = internal(octo_store::StoreError::NotFound);
        assert!(matches!(err, ApiError::Internal));
        assert_eq!(err.to_string(), ApiError::Internal.to_string());
    }
}
