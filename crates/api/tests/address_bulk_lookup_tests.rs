//! Tests for the bounded bulk lookup of customer deposit references
//! (`POST /v1/wallets/:id/addresses/lookup`).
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

async fn create_ref(app: &axum::Router, token: &str, wallet: &str, customer_ref: &str) -> String {
    let body = serde_json::json!({ "customer_ref": customer_ref }).to_string();
    let (status, json) = send(
        app,
        req_json("POST", &format!("/v1/wallets/{wallet}/addresses"), token, &body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    json["data"]["id"].as_str().unwrap().to_string()
}

fn lookup_uri(wallet: &str) -> String {
    format!("/v1/wallets/{wallet}/addresses/lookup")
}

#[tokio::test]
async fn lookup_returns_one_result_per_reference_in_request_order() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let id_a = create_ref(&app, &token, &wallet, "cust-a").await;
    let id_c = create_ref(&app, &token, &wallet, "cust-c").await;

    let body = r#"{"customer_refs":["cust-c","cust-missing","cust-a"]}"#;
    let (status, json) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, body)).await;

    assert_eq!(status, StatusCode::OK, "{json}");
    let data = json["data"].as_array().unwrap();
    assert_eq!(data.len(), 3);
    assert_eq!(data[0]["customer_ref"], "cust-c");
    assert_eq!(data[0]["found"], true);
    assert_eq!(data[0]["address"]["id"], id_c);
    assert!(data[0]["address"]["muxed_address"].as_str().unwrap().starts_with('M'));
    assert_eq!(data[0]["address"]["received_stroops"], 0);
    assert_eq!(data[1]["customer_ref"], "cust-missing");
    assert_eq!(data[1]["found"], false);
    assert!(data[1]["address"].is_null(), "an unknown reference is not an error");
    assert_eq!(data[2]["customer_ref"], "cust-a");
    assert_eq!(data[2]["address"]["id"], id_a);
}

#[tokio::test]
async fn lookup_matches_the_single_customer_ref_query() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    create_ref(&app, &token, &wallet, "same-as-single").await;

    let (_, single) = send(
        &app,
        req_json(
            "GET",
            &format!("/v1/wallets/{wallet}/addresses?customer_ref=same-as-single"),
            &token,
            "",
        ),
    )
    .await;
    let body = r#"{"customer_refs":["same-as-single"]}"#;
    let (_, bulk) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, body)).await;

    assert_eq!(bulk["data"][0]["address"], single["data"]["data"][0]);
}

#[tokio::test]
async fn lookup_trims_references_and_answers_repeats_each_time() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    create_ref(&app, &token, &wallet, "dup").await;

    let body = r#"{"customer_refs":["  dup  ","dup","nope"]}"#;
    let (status, json) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, body)).await;

    assert_eq!(status, StatusCode::OK);
    let data = json["data"].as_array().unwrap();
    assert_eq!(data.len(), 3);
    assert_eq!(data[0]["customer_ref"], "dup");
    assert_eq!(data[0]["found"], true);
    assert_eq!(data[1]["found"], true);
    assert_eq!(data[2]["found"], false);
}

#[tokio::test]
async fn lookup_never_reveals_another_wallets_reference() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token_a, wallet_a) = user_with_wallet(&app, &state).await;
    let (token_b, wallet_b) = user_with_wallet(&app, &state).await;
    create_ref(&app, &token_b, &wallet_b, "only-on-b").await;
    create_ref(&app, &token_a, &wallet_a, "only-on-a").await;

    // Same reference name used on both wallets is independent per wallet.
    let body = r#"{"customer_refs":["only-on-b","only-on-a"]}"#;
    let (status, json) = send(&app, req_json("POST", &lookup_uri(&wallet_a), &token_a, body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["data"][0]["found"], false, "wallet B's reference must not leak");
    assert_eq!(json["data"][1]["found"], true);

    // A caller who does not own the wallet gets the same 404 as every other guarded route.
    let (status, _) = send(&app, req_json("POST", &lookup_uri(&wallet_a), &token_b, body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn lookup_is_bounded_to_one_hundred_references() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;

    let at_limit: Vec<String> = (0..100).map(|i| format!("r{i}")).collect();
    let body = serde_json::json!({ "customer_refs": at_limit }).to_string();
    let (status, json) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, &body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["data"].as_array().unwrap().len(), 100);

    let over: Vec<String> = (0..101).map(|i| format!("r{i}")).collect();
    let body = serde_json::json!({ "customer_refs": over }).to_string();
    let (status, _) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, &body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn lookup_rejects_empty_and_malformed_requests_whole() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    create_ref(&app, &token, &wallet, "good").await;

    let too_long = "x".repeat(129);
    let bodies = [
        r#"{}"#.to_string(),
        r#"{"customer_refs":[]}"#.to_string(),
        r#"{"customer_refs":["good",""]}"#.to_string(),
        r#"{"customer_refs":["good","   "]}"#.to_string(),
        r#"{"customer_refs":["good","a\nb"]}"#.to_string(),
        serde_json::json!({ "customer_refs": ["good", too_long] }).to_string(),
        r#"{"customer_refs":"good"}"#.to_string(),
    ];
    for body in bodies {
        let (status, _) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, &body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body {body} must be rejected");
    }
}

#[tokio::test]
async fn lookup_reports_received_totals_and_requires_authentication() {
    let Some(state) = test_state().await else { return };
    let app = build_router(state.clone());
    let (token, wallet) = user_with_wallet(&app, &state).await;
    let address_id = create_ref(&app, &token, &wallet, "paid").await;
    sqlx::query(
        "INSERT INTO transactions (wallet_id, address_id, direction, asset_code, amount_stroops, status) \
         VALUES ($1, $2, 'deposit', 'native', 250, 'confirmed')",
    )
    .bind(wallet.parse::<uuid::Uuid>().unwrap())
    .bind(address_id.parse::<uuid::Uuid>().unwrap())
    .execute(state.store().pool())
    .await
    .unwrap();

    let body = r#"{"customer_refs":["paid"]}"#;
    let (status, json) = send(&app, req_json("POST", &lookup_uri(&wallet), &token, body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["data"][0]["address"]["received_stroops"], 250);

    let anonymous = Request::builder()
        .method("POST")
        .uri(lookup_uri(&wallet))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let (status, _) = send(&app, anonymous).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
