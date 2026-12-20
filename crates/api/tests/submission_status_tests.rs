//! Tests for the wallet-scoped submission status endpoint
//! (`GET /v1/wallets/:id/submissions/:hash`).
//!
//! Require a running Postgres; skipped (and passing) when `DATABASE_URL` is not set.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use octo_api::{build_router, AppState};
use octo_store::Store;
use octo_wallet_core::StellarNetwork;
use std::sync::Once;
use tower::ServiceExt;

static LOAD_ENV: Once = Once::new();

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

async fn test_state() -> Option<AppState> {
    let url = database_url()?;
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    Some(AppState::new(
        store,
        [42u8; 32],
        StellarNetwork::Testnet,
        "https://horizon-testnet.stellar.org".into(),
        None,
        octo_email::EmailSender::new_captured(),
    ))
}

fn req_json(method: &str, uri: &str, token: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// A verified user with one wallet: `(token, wallet_id)`.
async fn user_with_wallet(app: &axum::Router, state: &AppState) -> (String, String) {
    let email = format!("u-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(app, state, &email).await;
    let kp = stellar_base::crypto::DalekKeyPair::random().unwrap();
    let body = common::wallet_body(app, &token, &kp).await;
    let (status, json) = send(app, req_json("POST", "/v1/wallets", &token, &body)).await;
    assert_eq!(status, StatusCode::CREATED);
    (token, json["data"]["id"].as_str().unwrap().to_string())
}

fn status_uri(wallet: &str, hash: &str) -> String {
    format!("/v1/wallets/{wallet}/submissions/{hash}")
}

/// Record a withdrawal the way the relay does, so the endpoint reads real history rows.
async fn record(
    state: &AppState,
    wallet: &str,
    hash: &str,
    status: &str,
    ledger: Option<i64>,
) {
    state
        .store()
        .record_withdrawal_transaction(octo_store::NewWithdrawalTransaction {
            wallet_id: wallet.parse().unwrap(),
            asset_code: "native",
            asset_issuer: None,
            amount_stroops: 1_234,
            source_account: "GSOURCE",
            destination_account: "GDEST",
            stellar_tx_hash: Some(hash),
            status,
            ledger,
            max_time: None,
        })
        .await
        .expect("record withdrawal");
}

fn random_hash() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

#[tokio::test]
async fn a_pending_submission_reports_pending_without_a_ledger() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    record(&state, &wallet, &hash, "pending", None).await;

    let (status, json) = send(&app, req_json("GET", &status_uri(&wallet, &hash), &token, "")).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    let d = &json["data"];
    assert_eq!(d["stellar_tx_hash"], hash.as_str());
    assert_eq!(d["status"], "pending");
    assert!(d["ledger"].is_null());
    assert_eq!(d["asset_code"], "native");
    assert!(d["asset_issuer"].is_null());
    assert_eq!(d["amount_stroops"], 1_234);
    assert_eq!(d["destination_account"], "GDEST");
    assert!(d["submitted_at"].as_str().is_some());
}

#[tokio::test]
async fn the_status_follows_the_row_from_pending_to_confirmed() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    record(&state, &wallet, &hash, "pending", None).await;
    record(&state, &wallet, &hash, "confirmed", Some(777)).await;

    let (status, json) = send(&app, req_json("GET", &status_uri(&wallet, &hash), &token, "")).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["data"]["status"], "confirmed");
    assert_eq!(json["data"]["ledger"], 777);
}

#[tokio::test]
async fn a_failed_submission_reports_failed() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    record(&state, &wallet, &hash, "failed", None).await;

    let (_, json) = send(&app, req_json("GET", &status_uri(&wallet, &hash), &token, "")).await;

    assert_eq!(json["data"]["status"], "failed");
}

#[tokio::test]
async fn the_hash_is_case_insensitive_and_returned_lowercase() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    record(&state, &wallet, &hash, "confirmed", Some(1)).await;

    let upper = hash.to_ascii_uppercase();
    let (status, json) = send(&app, req_json("GET", &status_uri(&wallet, &upper), &token, "")).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["data"]["stellar_tx_hash"], hash.as_str());
}

#[tokio::test]
async fn unknown_and_other_wallets_hashes_are_404() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token_a, wallet_a) = user_with_wallet(&app, &state).await;
    let (_token_b, wallet_b) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    record(&state, &wallet_b, &hash, "confirmed", Some(9)).await;

    // Never submitted at all.
    let (status, _) =
        send(&app, req_json("GET", &status_uri(&wallet_a, &random_hash()), &token_a, "")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Submitted, but by another wallet: indistinguishable from "never submitted".
    let (status, body_other) =
        send(&app, req_json("GET", &status_uri(&wallet_a, &hash), &token_a, "")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body_unknown) =
        send(&app, req_json("GET", &status_uri(&wallet_a, &random_hash()), &token_a, "")).await;
    assert_eq!(body_other, body_unknown, "responses must not reveal which case applied");
}

#[tokio::test]
async fn a_user_cannot_read_the_status_through_a_wallet_they_do_not_own() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (_token_a, wallet_a) = user_with_wallet(&app, &state).await;
    let (token_b, _wallet_b) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    record(&state, &wallet_a, &hash, "confirmed", Some(1)).await;

    let (status, _) = send(&app, req_json("GET", &status_uri(&wallet_a, &hash), &token_b, "")).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_malformed_hash_is_400_and_missing_credentials_are_401() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;

    for bad in ["abc", &"g".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
        let (status, _) = send(&app, req_json("GET", &status_uri(&wallet, bad), &token, "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "hash {bad:?}");
    }

    let anonymous = Request::builder()
        .uri(status_uri(&wallet, &random_hash()))
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(&app, anonymous).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_deposit_with_the_same_hash_is_not_reported_as_a_submission() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let hash = random_hash();
    sqlx::query(
        "INSERT INTO transactions (wallet_id, direction, asset_code, amount_stroops, status, stellar_tx_hash, operation_index) \
         VALUES ($1, 'deposit', 'native', 5, 'confirmed', $2, 0)",
    )
    .bind(wallet.parse::<uuid::Uuid>().unwrap())
    .bind(&hash)
    .execute(state.store().pool())
    .await
    .unwrap();

    let (status, _) = send(&app, req_json("GET", &status_uri(&wallet, &hash), &token, "")).await;

    assert_eq!(status, StatusCode::NOT_FOUND, "only withdrawals this wallet submitted count");
}
