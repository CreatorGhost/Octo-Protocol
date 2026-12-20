//! Non-custodial submit endpoint: relay a client-signed transaction to Horizon.
//!
//! The private key never touches the server — the client builds and signs locally (dashboard or
//! SDK) and Octo validates, submits, and records history. Authorization to *move funds* is the
//! user's own ed25519 signature (checked by the network); the API credential only authorizes use
//! of Octo's relay + bookkeeping.

use crate::auth::{authorize_wallet, authorize_wallet_scope, require_login};
use crate::error::{internal, ApiError, ApiResult, Envelope};
use crate::horizon::SubmitResult;
use crate::json::parse_optional;
use crate::routes::payment_links::idempotency_key;
use crate::signing_policy::MIN_BASE_FEE_STROOPS;
use crate::state::AppState;
use crate::submit_validation::validate_signed_xdr;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use octo_store::IdempotencyClaim;
use octo_wallet_core::compute_inner_tx_hash;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::future::Future;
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

#[derive(Debug, Serialize, Deserialize)]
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

/// What Octo can say about a submission. `Unknown` means the transaction may still settle, so it
/// must never be reported as failed (a client that treats it as failed may rebuild and double-pay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    Confirmed { ledger: Option<i64> },
    Failed { ledger: Option<i64>, reason: String },
    Unknown,
}

impl SubmitOutcome {
    /// Stable public status code: `confirmed`, `failed`, or `pending` (outcome unknown).
    pub fn status(&self) -> &'static str {
        match self {
            Self::Confirmed { .. } => "confirmed",
            Self::Failed { .. } => "failed",
            Self::Unknown => "pending",
        }
    }

    /// False only for `Unknown`: a settled answer may be recorded as the final history state.
    pub fn is_settled(&self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Classify a Horizon submit call. Only a transport-level error leaves the outcome unknown; a
/// network rejection (`Ok` with `successful == false`, or a `BadRequest`) is a settled failure.
pub fn classify_submit(result: Result<SubmitResult, ApiError>) -> SubmitOutcome {
    match result {
        Ok(r) if r.successful => SubmitOutcome::Confirmed { ledger: r.ledger },
        Ok(r) => {
            let reason = r
                .operation_codes
                .iter()
                .find(|c| c.as_str() != "op_success")
                .map(|c| explain_code(c))
                .or_else(|| r.transaction_code.as_deref().map(explain_code))
                .unwrap_or_else(|| explain_code("tx_failed"));
            SubmitOutcome::Failed {
                ledger: r.ledger,
                reason,
            }
        }
        Err(ApiError::BadRequest(msg)) => SubmitOutcome::Failed {
            ledger: None,
            reason: msg,
        },
        // Timeout, 5xx, or open circuit: the request may have reached the network.
        Err(_) => SubmitOutcome::Unknown,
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

/// A signed transaction that passed every check that can refuse it without touching Horizon.
///
/// It holds the account lock, so nothing else can submit from this account until it is consumed by
/// [`submit_prepared`] or dropped. The withdrawal OTP is consumed between the two steps (#787).
pub struct PreparedSubmission {
    _sequence_guard: tokio::sync::OwnedMutexGuard<()>,
    pub payment: Option<crate::submit_validation::PaymentSummary>,
    /// Canonical hash of the exact transaction; the OTP is bound to this value.
    pub tx_hash: String,
    signed_xdr: String,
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
    let sequence_guard = state.sequence_lock(wallet.stellar_account_g.clone()).await;
    // Pure validation: v1 envelope, ≥1 signature, source == this wallet, op allowlist.
    let payment = validate_signed_xdr(signed_xdr, &wallet.stellar_account_g)?;
    // The signature binds the network passphrase: a tx signed for another network is rejected
    // here, before the allowlist, the pending record, or any Horizon call.
    octo_wallet_core::verify_signed_for_network(
        signed_xdr,
        &wallet.stellar_account_g,
        state.network(),
    )
    .map_err(|_| {
        ApiError::BadRequest(
            "transaction is not signed for this Stellar network or by this wallet".into(),
        )
    })?;

    // Withdrawal allowlist: if the wallet has opted in, a Payment/PathPayment destination must be
    // pre-approved. Checked BEFORE anything touches Horizon, so a blocked send never reaches the
    // network. Off by default (see migration 0013) — enabling this can never retroactively lock a
    // wallet out of an address it already used.
    if let Some(p) = &payment {
        let allowlist_enabled = state
            .store()
            .get_withdrawal_allowlist_config(wallet_id)
            .await
            .map_err(|_| ApiError::Internal)?
            .is_some_and(|c| c.enabled);
        if allowlist_enabled {
            let base_destination = octo_wallet_core::to_base_account(&p.destination)
                .map_err(|_| ApiError::BadRequest("destination is not a valid address".into()))?;
            let ok = state
                .store()
                .is_address_whitelisted(wallet_id, &base_destination)
                .await
                .map_err(|_| ApiError::Internal)?;
            if !ok {
                return Err(ApiError::Forbidden(
                    "destination is not on this wallet's withdrawal allowlist".into(),
                ));
            }
        }
    }

    // Compute the canonical tx hash up-front so the response/record always reference it, even
    // when Horizon submission errors out at the transport layer.
    let tx_hash = hex::encode(
        compute_inner_tx_hash(signed_xdr, state.network())
            .map_err(|_| ApiError::BadRequest("transaction_xdr could not be hashed".into()))?,
    );

    Ok(PreparedSubmission {
        _sequence_guard: sequence_guard,
        payment,
        tx_hash,
        signed_xdr: signed_xdr.to_string(),
    })
}

/// Core relay: [`prepare_signed_transaction`] then [`submit_prepared`]. Used by `submit_signed`.
pub async fn relay_signed_transaction(
    state: &AppState,
    wallet_id: Uuid,
    wallet: &octo_store::Wallet,
    signed_xdr: &str,
) -> ApiResult<RelayOutcome> {
    let prepared = prepare_signed_transaction(state, wallet_id, wallet, signed_xdr).await?;
    submit_prepared(state, wallet_id, wallet, prepared).await
}

/// Record the intent, submit to Horizon, and record the settled outcome. Callers must have run
/// [`prepare_signed_transaction`] and any authorization gate (such as an OTP) before this.
pub async fn submit_prepared(
    state: &AppState,
    wallet_id: Uuid,
    wallet: &octo_store::Wallet,
    prepared: PreparedSubmission,
) -> ApiResult<RelayOutcome> {
    let PreparedSubmission {
        _sequence_guard,
        payment,
        tx_hash: precomputed_hash,
        signed_xdr,
    } = prepared;
    let signed_xdr = signed_xdr.as_str();

    // Record the intent as `pending` BEFORE touching Horizon, so a crash after the network
    // accepts the transaction leaves a row the reconciler can resolve by hash.
    if let Some(p) = &payment {
        record_withdrawal(
            state,
            wallet_id,
            wallet,
            p,
            &precomputed_hash,
            "pending",
            None,
        )
        .await;
    }
    let submit = state.horizon().submit_transaction(signed_xdr).await;
    let hash = match &submit {
        Ok(r) => r.hash.clone(),
        Err(_) => precomputed_hash.clone(),
    };
    let outcome = classify_submit(submit);

    // An unknown outcome leaves the row `pending` for the reconciler; only settled outcomes are
    // written as the history state.
    if let (Some(p), true) = (&payment, outcome.is_settled()) {
        let ledger = match &outcome {
            SubmitOutcome::Confirmed { ledger } | SubmitOutcome::Failed { ledger, .. } => *ledger,
            SubmitOutcome::Unknown => None,
        };
        record_withdrawal(
            state,
            wallet_id,
            wallet,
            p,
            &precomputed_hash,
            outcome.status(),
            ledger,
        )
        .await;
    }

    let detail = match &outcome {
        SubmitOutcome::Confirmed { .. } => None,
        SubmitOutcome::Failed { reason, .. } => Some(reason.clone()),
        SubmitOutcome::Unknown => Some(
            "Outcome not yet known: the transaction may still settle. Do not rebuild or resubmit \
             it; check stellar_tx_hash."
                .into(),
        ),
    };
    Ok(RelayOutcome {
        response: SubmitSignedResponse {
            status: outcome.status().to_string(),
            stellar_tx_hash: Some(hash),
            detail,
        },
        destination: payment.as_ref().map(|p| p.destination.clone()),
        amount_stroops: payment.as_ref().map(|p| p.amount_stroops),
        asset_code: payment.as_ref().map(|p| p.asset_code.clone()),
    })
}

/// Idempotency scope for signed submissions; keys are namespaced per wallet and scope.
const SUBMIT_IDEMPOTENCY_SCOPE: &str = "withdrawal.submit";

/// Run a signed submission at most once per `Idempotency-Key` (#785).
///
/// Without the header `run` executes as-is. With it, the key is fingerprinted to the exact signed
/// bytes: a retry replays the stored response, a reused key with another transaction is `409`, and
/// a concurrent duplicate is `409`. `run` must only return `Err` before anything reached Horizon,
/// since that is the only case where the key is released for a retry.
async fn run_idempotent_submission<F>(
    state: &AppState,
    wallet_id: Uuid,
    headers: &HeaderMap,
    signed_xdr: &str,
    run: F,
) -> ApiResult<SubmitSignedResponse>
where
    F: Future<Output = ApiResult<SubmitSignedResponse>>,
{
    let Some(key) = idempotency_key(headers)? else {
        return run.await;
    };
    let store = state.store();
    let scope = SUBMIT_IDEMPOTENCY_SCOPE;
    let fingerprint = hex::encode(Sha256::digest(signed_xdr.as_bytes()));
    match store
        .claim_idempotency_key(wallet_id, scope, &key, &fingerprint)
        .await?
    {
        IdempotencyClaim::Claimed => match run.await {
            Ok(response) => {
                let value = serde_json::to_value(&response).map_err(internal)?;
                if let Err(e) = store
                    .complete_idempotency_key(wallet_id, scope, &key, 201, &value)
                    .await
                {
                    tracing::warn!(error = ?e, "failed to store idempotent submission response");
                }
                Ok(response)
            }
            Err(e) => {
                if let Err(release) = store.release_idempotency_key(wallet_id, scope, &key).await {
                    tracing::warn!(error = ?release, "failed to release idempotency key");
                }
                Err(e)
            }
        },
        IdempotencyClaim::Replay { response, .. } => {
            serde_json::from_value(response).map_err(internal)
        }
        IdempotencyClaim::Mismatch => Err(ApiError::ConflictWith(
            "Idempotency-Key was already used with a different transaction".into(),
        )),
        IdempotencyClaim::InProgress => Err(ApiError::ConflictWith(
            "a request with this Idempotency-Key is still in progress; retry shortly".into(),
        )),
    }
}

/// `POST /v1/wallets/:id/submit-signed`
pub async fn submit_signed(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Envelope<SubmitSignedResponse>>)> {
    authorize_wallet(&headers, &state, wallet_id).await?;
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

    let response = run_idempotent_submission(&state, wallet_id, &headers, &signed_xdr, async {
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
        Ok(outcome.response)
    })
    .await?;

    let (code, json) = Envelope::created(response);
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
        .map_err(|_| ApiError::Internal)?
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
        .map_err(|_| ApiError::Internal)?;
    state
        .email()
        .send_otp(&user.email, "withdrawal", &code)
        .await
        .map_err(|_| ApiError::Internal)?;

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

    // Per-user ceiling on confirm attempts, on top of the per-OTP attempt cap: keyed on the
    // account rather than the IP, since the caller is authenticated and can rotate addresses.
    if !state.rate_limiter().check(
        &user_id.to_string(),
        "withdraw_confirm",
        WITHDRAW_CONFIRM_RATE_LIMIT_THRESHOLD,
        WITHDRAW_CONFIRM_RATE_LIMIT_WINDOW,
    ) {
        return Err(ApiError::TooManyRequests(
            "too many withdrawal confirmation attempts — try again later".into(),
        ));
    }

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
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NotFound)?;

    let req: WithdrawConfirmRequest = parse_optional(&body)?;
    let signed_xdr = require_xdr(req.transaction_xdr)?;
    let code = req
        .code
        .filter(|c| !c.is_empty())
        .ok_or_else(|| ApiError::BadRequest("code is required".into()))?;

    let response = run_idempotent_submission(&state, wallet_id, &headers, &signed_xdr, async {
        // All refusals happen before the code is spent: it is consumed only for a transaction
        // that will actually be sent, and the account lock is held until it is.
        let prepared = prepare_signed_transaction(&state, wallet_id, &wallet, &signed_xdr).await?;
        let code_hash = octo_email::hash_otp(&code);
        if state
            .store()
            .verify_and_consume_otp(user_id, "withdrawal", &code_hash, Some(&prepared.tx_hash))
            .await
            .is_err()
        {
            // Wrong/expired/reused code: never touches Horizon. Tell the user in case it wasn't them.
            if let Some(p) = &prepared.payment {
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

        let outcome = submit_prepared(&state, wallet_id, &wallet, prepared).await?;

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
        // No final email while the outcome is unknown: the reconciler settles it later.
        let settled = outcome.response.status != "pending";
        if let (true, Some(amount), Some(asset), Some(destination)) =
            (settled, amount, asset, destination)
        {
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

        Ok(outcome.response)
    })
    .await?;

    let (code, json) = Envelope::created(response);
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

    Ok(Envelope::ok(SigningInfo {
        account: wallet.stellar_account_g,
        sequence,
        network_passphrase: state.network().passphrase().to_string(),
        base_fee_stroops: 100,
    }))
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
    pub base_fee_stroops: i64,
}

const WITHDRAW_CONFIRM_RATE_LIMIT_THRESHOLD: u32 = 10;
const WITHDRAW_CONFIRM_RATE_LIMIT_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(3600);

#[cfg(test)]
mod tests {
    use super::*;

    fn submit_result(successful: bool, op_code: Option<&str>) -> SubmitResult {
        SubmitResult {
            hash: "ab".repeat(32),
            successful,
            ledger: Some(42),
            transaction_code: (!successful).then(|| "tx_failed".to_string()),
            operation_codes: op_code.map(|c| vec![c.to_string()]).unwrap_or_default(),
        }
    }

    #[test]
    fn classify_submit_table() {
        let cases: Vec<(&str, Result<SubmitResult, ApiError>, SubmitOutcome)> = vec![
            (
                "applied on ledger",
                Ok(submit_result(true, None)),
                SubmitOutcome::Confirmed { ledger: Some(42) },
            ),
            (
                "rejected by network with an operation code",
                Ok(submit_result(false, Some("op_underfunded"))),
                SubmitOutcome::Failed {
                    ledger: Some(42),
                    reason: explain_code("op_underfunded"),
                },
            ),
            (
                "rejected before reaching the ledger",
                Err(ApiError::BadRequest(
                    "transaction rejected by network".into(),
                )),
                SubmitOutcome::Failed {
                    ledger: None,
                    reason: "transaction rejected by network".into(),
                },
            ),
            (
                "timeout or 5xx is ambiguous",
                Err(ApiError::Internal),
                SubmitOutcome::Unknown,
            ),
        ];
        for (name, input, expected) in cases {
            assert_eq!(classify_submit(input), expected, "case: {name}");
        }
    }

    #[test]
    fn public_status_codes_are_stable() {
        assert_eq!(
            SubmitOutcome::Confirmed { ledger: None }.status(),
            "confirmed"
        );
        assert_eq!(
            SubmitOutcome::Failed {
                ledger: None,
                reason: String::new()
            }
            .status(),
            "failed"
        );
        assert_eq!(SubmitOutcome::Unknown.status(), "pending");
        assert!(!SubmitOutcome::Unknown.is_settled());
    }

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
    fn withdraw_confirm_rate_limit_window_is_one_hour() {
        assert_eq!(
            WITHDRAW_CONFIRM_RATE_LIMIT_WINDOW,
            std::time::Duration::from_secs(3600)
        );
    }

    #[test]
    fn withdrawal_otp_ttl_is_ten_minutes() {
        assert_eq!(WITHDRAW_OTP_TTL_MINUTES, 10);
    }

    #[test]
    fn explain_code_returns_human_readable_messages() {
        assert!(!explain_code("op_underfunded").is_empty());
        assert!(!explain_code("op_low_reserve").is_empty());
        assert!(!explain_code("tx_bad_seq").is_empty());
        assert_eq!(
            explain_code("unknown_code"),
            "Transaction failed (unknown_code)."
        );
    }
}
