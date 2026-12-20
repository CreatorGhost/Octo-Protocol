//! Tests for the webhook endpoint health summary (`GET .../webhooks/:endpoint_id/health`):
//! aggregate counts and recent-success metadata over a bounded window, without payloads.
//!
//! Require a running Postgres; skipped (and passing) when `DATABASE_URL` is not set.

mod common;

use axum::http::StatusCode;
use axum::{body::Body, http::Request};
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

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("json")
}

fn get_auth(uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

async fn new_user_with_wallet(app: &axum::Router, state: &AppState) -> (String, String) {
    let email = format!("u-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(app, state, &email).await;
    let kp = stellar_base::crypto::DalekKeyPair::random().unwrap();
    let body = common::wallet_body(app, &token, &kp).await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/wallets")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let wallet_id = body_json(resp).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    (token, wallet_id)
}

async fn new_endpoint(app: &axum::Router, token: &str, wallet_id: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/wallets/{wallet_id}/webhooks"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(r#"{"url":"https://example.com/webhook"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    body_json(resp).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Insert deliveries `statuses[i]` created `i` minutes ago (index 0 is the newest).
async fn insert_deliveries(state: &AppState, endpoint_id: &str, statuses: &[&str]) {
    let endpoint_id: uuid::Uuid = endpoint_id.parse().unwrap();
    for (minutes_ago, status) in statuses.iter().enumerate() {
        sqlx::query(
            "INSERT INTO webhook_deliveries \
             (endpoint_id, event_type, payload, status, attempts, created_at, updated_at) \
             VALUES ($1, 'invoice.paid', '{\"secret\":\"do-not-leak\"}'::jsonb, $2, 1, \
                     now() - ($3::double precision * interval '1 minute'), \
                     now() - ($3::double precision * interval '1 minute'))",
        )
        .bind(endpoint_id)
        .bind(*status)
        .bind(minutes_ago as f64)
        .execute(state.store().pool())
        .await
        .expect("insert delivery");
    }
}

#[tokio::test]
async fn health_summarizes_counts_without_payloads() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    let endpoint_id = new_endpoint(&app, &token, &wallet_id).await;
    insert_deliveries(
        &state,
        &endpoint_id,
        &["delivered", "failed", "dead", "delivered", "pending", "delivered"],
    )
    .await;

    let resp = app
        .clone()
        .oneshot(get_auth(
            &format!("/v1/wallets/{wallet_id}/webhooks/{endpoint_id}/health"),
            &token,
        ))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    let data = &json["data"];
    assert_eq!(data["endpoint_id"], endpoint_id);
    assert_eq!(data["active"], true);
    assert_eq!(data["window_limit"], 100);
    assert_eq!(data["sampled"], 6);
    assert_eq!(data["counts"]["delivered"], 3);
    assert_eq!(data["counts"]["failed"], 1);
    assert_eq!(data["counts"]["dead"], 1);
    assert_eq!(data["counts"]["pending"], 1);
    assert!(data["last_delivery_at"].is_string());
    assert!(data["last_successful_delivery_at"].is_string());
    let rendered = json.to_string();
    assert!(!rendered.contains("do-not-leak"), "payload leaked: {rendered}");
    assert!(!rendered.contains("payload"), "payload field present: {rendered}");
}

#[tokio::test]
async fn health_history_is_bounded_by_limit() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    let endpoint_id = new_endpoint(&app, &token, &wallet_id).await;
    insert_deliveries(
        &state,
        &endpoint_id,
        &["failed", "failed", "delivered", "delivered", "dead"],
    )
    .await;

    let resp = app
        .clone()
        .oneshot(get_auth(
            &format!("/v1/wallets/{wallet_id}/webhooks/{endpoint_id}/health?limit=2"),
            &token,
        ))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let data = body_json(resp).await["data"].clone();
    assert_eq!(data["window_limit"], 2);
    assert_eq!(data["sampled"], 2);
    assert_eq!(data["counts"]["failed"], 2);
    assert_eq!(data["counts"]["delivered"], 0);
    assert_eq!(data["counts"]["dead"], 0);
    assert!(
        data["last_successful_delivery_at"].is_null(),
        "successes older than the window are not reported"
    );
}

#[tokio::test]
async fn health_for_an_endpoint_with_no_deliveries_is_all_zero() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    let endpoint_id = new_endpoint(&app, &token, &wallet_id).await;

    let resp = app
        .clone()
        .oneshot(get_auth(
            &format!("/v1/wallets/{wallet_id}/webhooks/{endpoint_id}/health"),
            &token,
        ))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let data = body_json(resp).await["data"].clone();
    assert_eq!(data["sampled"], 0);
    assert_eq!(data["counts"]["delivered"], 0);
    assert!(data["last_delivery_at"].is_null());
    assert!(data["last_successful_delivery_at"].is_null());
}

#[tokio::test]
async fn health_rejects_out_of_range_limits() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    let endpoint_id = new_endpoint(&app, &token, &wallet_id).await;

    for bad in ["0", "-1", "501", "abc"] {
        let resp = app
            .clone()
            .oneshot(get_auth(
                &format!("/v1/wallets/{wallet_id}/webhooks/{endpoint_id}/health?limit={bad}"),
                &token,
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "limit={bad}");
    }
}

#[tokio::test]
async fn health_is_not_visible_to_another_wallets_owner_or_for_unknown_endpoints() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token_a, wallet_a) = new_user_with_wallet(&app, &state).await;
    let (token_b, wallet_b) = new_user_with_wallet(&app, &state).await;
    let endpoint_a = new_endpoint(&app, &token_a, &wallet_a).await;

    // Another user's token against the owner's wallet.
    let cross_user = app
        .clone()
        .oneshot(get_auth(
            &format!("/v1/wallets/{wallet_a}/webhooks/{endpoint_a}/health"),
            &token_b,
        ))
        .await
        .unwrap();
    // The owner's endpoint addressed through someone else's wallet.
    let cross_wallet = app
        .clone()
        .oneshot(get_auth(
            &format!("/v1/wallets/{wallet_b}/webhooks/{endpoint_a}/health"),
            &token_b,
        ))
        .await
        .unwrap();
    let unknown = app
        .clone()
        .oneshot(get_auth(
            &format!(
                "/v1/wallets/{wallet_a}/webhooks/{}/health",
                uuid::Uuid::new_v4()
            ),
            &token_a,
        ))
        .await
        .unwrap();
    let unauthenticated = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/wallets/{wallet_a}/webhooks/{endpoint_a}/health"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_ne!(cross_user.status(), StatusCode::OK);
    assert_eq!(cross_wallet.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
}
