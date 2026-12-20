//! Route-level contract tests for the non-custodial trustline flow (#838).
//!
//! `POST /v1/wallets/:id/trustlines` returns ChangeTrust signing info (the client signs it
//! locally) and `POST /v1/wallets/:id/submit-signed` relays the signed envelope. These tests pin
//! the status codes, response shapes and stable error messages of both endpoints.
//!
//! Requires Postgres via `DATABASE_URL` (loaded from `.env`), same as `api_tests.rs`. Skipped
//! (with an early return) if no `DATABASE_URL` is configured. Horizon is mocked with wiremock.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use octo_api::{build_router, AppState};
use octo_store::Store;
use octo_wallet_core::StellarNetwork;
use serde_json::{json, Value};
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt; // for `oneshot`
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

static LOAD_ENV: Once = Once::new();

/// Public testnet account used as the asset issuer (taken from the existing test vectors).
const ISSUER: &str = "GDZST3XVCDTUJ76ZAV2HA72KYJE4P5VXLC7RVNPQZQ6SXZCQWBKBGQYD";
/// `i64::MAX` in stroops, the "unlimited" trust limit, serialized as a string.
const UNLIMITED: &str = "9223372036854775807";
const UNFUNDED_MESSAGE: &str =
    "This wallet is not funded on-chain yet. Fund it with XLM (testnet friendbot) first.";

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

async fn test_state(horizon_url: &str) -> Option<AppState> {
    let url = database_url()?;
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    let master_key = [42u8; 32]; // deterministic test key
    Some(AppState::new(
        store,
        master_key,
        StellarNetwork::Testnet,
        horizon_url.to_string(),
        None,
        octo_email::EmailSender::new_captured(),
    ))
}

/// Mock Horizon with a fixed 100-stroop fee and the given response for every account lookup.
async fn mock_horizon(account: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/fee_stats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "last_ledger_base_fee": "100",
            "fee_charged": { "p50": "100", "p90": "100" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/accounts/G[A-Z2-7]+$"))
        .respond_with(account)
        .mount(&server)
        .await;
    server
}

fn funded_account() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id": "G",
        "balances": [{ "balance": "100.0000000", "asset_type": "native" }],
        "sequence": "9876543"
    }))
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("read body");
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn post(uri: &str, body: &str, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

/// Register a fresh client-generated wallet for `token` and return `(wallet_id, account_g)`.
async fn register_wallet(app: &axum::Router, token: &str) -> (String, String) {
    let kp = stellar_base::crypto::DalekKeyPair::random().unwrap();
    let account = kp.public_key().account_id();
    let body = common::wallet_body(app, token, &kp).await;
    let (status, json) = send(app, post("/v1/wallets", &body, Some(token))).await;
    assert_eq!(status, StatusCode::CREATED, "wallet registration: {json}");
    let id = json["data"]["id"].as_str().expect("wallet id").to_string();
    (id, account)
}

/// Assert the standard error envelope `{ statusCode, code, message, data: null }`.
fn assert_error(
    case: &str,
    status: StatusCode,
    json: &Value,
    expected: StatusCode,
    code: &str,
    message: &str,
) {
    assert_eq!(status, expected, "{case}: body {json}");
    assert_eq!(json["statusCode"].as_u64(), Some(u64::from(expected.as_u16())), "{case}");
    assert_eq!(json["code"], code, "{case}: body {json}");
    assert_eq!(json["message"], message, "{case}: body {json}");
    assert!(json["data"].is_null(), "{case}: error data must be null");
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn trustline_signing_info_matches_the_response_contract() {
    let horizon = mock_horizon(funded_account()).await;
    let Some(state) = test_state(&horizon.uri()).await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(&app, &state, &email).await;
    let (wallet_id, account) = register_wallet(&app, &token).await;

    let body = json!({ "asset_code": "USDC", "asset_issuer": ISSUER, "limit_stroops": 1000 });
    let uri = format!("/v1/wallets/{wallet_id}/trustlines");
    let (status, json) = send(&app, post(&uri, &body.to_string(), Some(&token))).await;

    assert_eq!(status, StatusCode::OK, "body: {json}");
    assert_eq!(json["statusCode"].as_u64(), Some(200));
    assert_eq!(json["message"], "OK");
    let data = json["data"].as_object().expect("data object");
    let mut keys: Vec<&str> = data.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "account",
            "asset_code",
            "asset_issuer",
            "base_fee_stroops",
            "limit_stroops",
            "max_time",
            "network_passphrase",
            "sequence",
            "submit_url",
        ]
    );

    assert_eq!(json["data"]["account"], account.as_str());
    // Sequence and limit are strings so JS clients never lose precision.
    assert_eq!(json["data"]["sequence"], "9876543");
    assert_eq!(json["data"]["limit_stroops"], "1000");
    assert_eq!(json["data"]["base_fee_stroops"], 100);
    assert_eq!(json["data"]["asset_code"], "USDC");
    assert_eq!(json["data"]["asset_issuer"], ISSUER);
    assert_eq!(
        json["data"]["network_passphrase"],
        StellarNetwork::Testnet.passphrase()
    );
    assert_eq!(
        json["data"]["submit_url"],
        format!("/v1/wallets/{wallet_id}/submit-signed").as_str()
    );
    // The time bound must be an absolute UNIX timestamp in the near future.
    let max_time = json["data"]["max_time"].as_u64().expect("max_time number");
    let now = now_secs();
    assert!(max_time > now && max_time <= now + 3600, "max_time {max_time} vs now {now}");
}

#[tokio::test]
async fn trustline_limit_boundaries_are_accepted() {
    let horizon = mock_horizon(funded_account()).await;
    let Some(state) = test_state(&horizon.uri()).await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(&app, &state, &email).await;
    let (wallet_id, _) = register_wallet(&app, &token).await;
    let uri = format!("/v1/wallets/{wallet_id}/trustlines");

    // Omitted limit => unlimited; an explicit 0 is accepted and means "remove the trustline".
    let cases = [
        (json!({ "asset_code": "USDC", "asset_issuer": ISSUER }), UNLIMITED),
        (
            json!({ "asset_code": "USDC", "asset_issuer": ISSUER, "limit_stroops": 0 }),
            "0",
        ),
        // 12 bytes is the longest valid asset code.
        (
            json!({ "asset_code": "ABCDEFGHIJKL", "asset_issuer": ISSUER }),
            UNLIMITED,
        ),
    ];
    for (body, expected_limit) in cases {
        let (status, json) = send(&app, post(&uri, &body.to_string(), Some(&token))).await;
        assert_eq!(status, StatusCode::OK, "{body}: {json}");
        assert_eq!(json["data"]["limit_stroops"], expected_limit, "{body}");
    }
}

#[tokio::test]
async fn trustline_invalid_requests_return_stable_bad_request_codes() {
    let horizon = mock_horizon(funded_account()).await;
    let Some(state) = test_state(&horizon.uri()).await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(&app, &state, &email).await;
    let (wallet_id, account) = register_wallet(&app, &token).await;
    let uri = format!("/v1/wallets/{wallet_id}/trustlines");

    let cases: Vec<(&str, Value, &str)> = vec![
        ("empty body", json!({}), "asset_code is required"),
        (
            "missing asset_code",
            json!({ "asset_issuer": ISSUER }),
            "asset_code is required",
        ),
        (
            "missing asset_issuer",
            json!({ "asset_code": "USDC" }),
            "asset_issuer is required",
        ),
        (
            "empty asset_code",
            json!({ "asset_code": "", "asset_issuer": ISSUER }),
            "asset_code must be 1-12 bytes",
        ),
        (
            "13-byte asset_code",
            json!({ "asset_code": "ABCDEFGHIJKLM", "asset_issuer": ISSUER }),
            "asset_code must be 1-12 bytes",
        ),
        (
            "native XLM",
            json!({ "asset_code": "XLM", "asset_issuer": ISSUER }),
            "asset_code must not be the native asset XLM",
        ),
        (
            "native, any case",
            json!({ "asset_code": "xlm", "asset_issuer": ISSUER }),
            "asset_code must not be the native asset XLM",
        ),
        (
            "malformed issuer",
            json!({ "asset_code": "USDC", "asset_issuer": "GNOTAVALIDACCOUNT" }),
            "asset_issuer must be a valid G... account",
        ),
        (
            "negative limit",
            json!({ "asset_code": "USDC", "asset_issuer": ISSUER, "limit_stroops": -1 }),
            "limit_stroops must be >= 0",
        ),
        (
            "wallet's own asset",
            json!({ "asset_code": "USDC", "asset_issuer": account }),
            "a wallet cannot add a trustline to an asset it issues",
        ),
    ];
    for (case, body, message) in cases {
        let (status, json) = send(&app, post(&uri, &body.to_string(), Some(&token))).await;
        assert_error(case, status, &json, StatusCode::BAD_REQUEST, "bad_request", message);
    }

    // Non-JSON bodies are a client error too; the exact parser message is not part of the contract.
    let (status, json) = send(&app, post(&uri, "{not json", Some(&token))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "malformed JSON: {json}");
    assert_eq!(json["code"], "bad_request");
}

#[tokio::test]
async fn trustline_for_an_unfunded_wallet_is_a_bad_request() {
    let horizon = mock_horizon(ResponseTemplate::new(404)).await;
    let Some(state) = test_state(&horizon.uri()).await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(&app, &state, &email).await;
    let (wallet_id, _) = register_wallet(&app, &token).await;

    let body = json!({ "asset_code": "USDC", "asset_issuer": ISSUER });
    let uri = format!("/v1/wallets/{wallet_id}/trustlines");
    let (status, json) = send(&app, post(&uri, &body.to_string(), Some(&token))).await;
    assert_error(
        "unfunded wallet",
        status,
        &json,
        StatusCode::BAD_REQUEST,
        "bad_request",
        UNFUNDED_MESSAGE,
    );
}

#[tokio::test]
async fn trustline_requires_auth_and_hides_other_users_wallets() {
    let horizon = mock_horizon(funded_account()).await;
    let Some(state) = test_state(&horizon.uri()).await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let owner_email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let owner = common::signup_and_verify(&app, &state, &owner_email).await;
    let other_email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let other = common::signup_and_verify(&app, &state, &other_email).await;
    let (wallet_id, _) = register_wallet(&app, &owner).await;
    let uri = format!("/v1/wallets/{wallet_id}/trustlines");
    let body = json!({ "asset_code": "USDC", "asset_issuer": ISSUER }).to_string();

    let (status, json) = send(&app, post(&uri, &body, None)).await;
    assert_error(
        "no token",
        status,
        &json,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "unauthorized",
    );

    // Another user's wallet must look identical to a missing one.
    let (status, json) = send(&app, post(&uri, &body, Some(&other))).await;
    assert_error("foreign wallet", status, &json, StatusCode::NOT_FOUND, "not_found", "not found");
}

#[tokio::test]
async fn submit_signed_requires_transaction_xdr_in_the_envelope() {
    // No Horizon call happens before the body check, so the mock can stay empty.
    let horizon = MockServer::start().await;
    let Some(state) = test_state(&horizon.uri()).await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let email = format!("tl-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(&app, &state, &email).await;
    let (wallet_id, _) = register_wallet(&app, &token).await;
    let uri = format!("/v1/wallets/{wallet_id}/submit-signed");

    for (case, body) in [
        ("empty object", json!({})),
        ("empty transaction_xdr", json!({ "transaction_xdr": "" })),
    ] {
        let (status, json) = send(&app, post(&uri, &body.to_string(), Some(&token))).await;
        assert_error(
            case,
            status,
            &json,
            StatusCode::BAD_REQUEST,
            "bad_request",
            "transaction_xdr is required",
        );
    }
}
