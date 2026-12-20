//! State-transition tests for account deletion and the recovery paths that follow it (issue #837).
//!
//! Requires Postgres via `DATABASE_URL`. Skips gracefully if absent.
//!
//! Covers:
//! - a failed deletion (wrong password, wrong code) changes nothing
//! - a successful deletion tombstones the user and revokes the session
//! - repeated deletion is rejected and does not rewrite the tombstone
//! - a deleted account cannot log in, reset its password, or export data
//! - the freed email can be used to sign up again as a new user

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use octo_api::{build_router, AppState};
use octo_store::Store;
use octo_wallet_core::StellarNetwork;
use std::sync::Once;
use tower::ServiceExt;
use uuid::Uuid;

static LOAD_ENV: Once = Once::new();

const PASSWORD: &str = "supersecret123";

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
    Some(
        AppState::new(
            store,
            [42u8; 32],
            StellarNetwork::Testnet,
            "https://horizon-testnet.stellar.org".into(),
            None,
            octo_email::EmailSender::new_captured(),
        )
        .with_jwt_secret(b"test-jwt-secret-at-least-16-bytes".to_vec()),
    )
}

fn unique_email() -> String {
    format!("deletion-{}@octo.test", Uuid::new_v4().simple())
}

fn post_json(uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn authed_post(uri: &str, token: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn authed_get(uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

/// Send a request and return `(status, body json)`.
async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// The tombstone columns for one user: `(email, password_hash, deleted_at IS NOT NULL)`.
async fn user_row(state: &AppState, user_id: &str) -> (String, String, bool) {
    let id: Uuid = user_id.parse().unwrap();
    sqlx::query_as::<_, (String, String, bool)>(
        "SELECT email, password_hash, deleted_at IS NOT NULL FROM users WHERE id = $1",
    )
    .bind(id)
    .fetch_one(state.store().pool())
    .await
    .unwrap()
}

/// Request a deletion code with the password and return the emailed code.
async fn request_delete_code(
    app: &axum::Router,
    state: &AppState,
    token: &str,
    email: &str,
) -> String {
    let (status, _) = send(
        app,
        authed_post(
            "/v1/auth/account/delete/request-otp",
            token,
            serde_json::json!({ "password": PASSWORD }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "deletion code request must succeed");
    state.email().last_otp_for(email).expect("deletion code must be captured")
}

#[tokio::test]
async fn failed_deletion_attempts_change_nothing() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let app = build_router(state.clone());
    let email = unique_email();
    let (token, user_id) = common::signup_and_verify_full(&app, &state, &email).await;

    // A wrong password is refused before any code is issued.
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete/request-otp",
            &token,
            serde_json::json!({ "password": "not-the-password" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A wrong code is refused and the account survives.
    let code = request_delete_code(&app, &state, &token, &email).await;
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete",
            &token,
            serde_json::json!({ "password": PASSWORD, "code": wrong }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (email_now, _, deleted) = user_row(&state, &user_id).await;
    assert_eq!(email_now, email, "a failed deletion must not touch the email");
    assert!(!deleted, "a failed deletion must not tombstone the user");
    let (status, _) = send(&app, authed_get("/v1/auth/me", &token)).await;
    assert_eq!(status, StatusCode::OK, "the session must survive a failed deletion");
}

#[tokio::test]
async fn successful_deletion_tombstones_the_user_and_revokes_the_session() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let app = build_router(state.clone());
    let email = unique_email();
    let (token, user_id) = common::signup_and_verify_full(&app, &state, &email).await;

    let code = request_delete_code(&app, &state, &token, &email).await;
    let (status, body) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete",
            &token,
            serde_json::json!({ "password": PASSWORD, "code": code }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "deletion with the right code must succeed");
    assert_eq!(body["data"]["deleted"], true);

    let (email_now, password_hash, deleted) = user_row(&state, &user_id).await;
    assert!(deleted, "the user row must be tombstoned, not removed");
    assert_ne!(email_now, email, "the email must be scrubbed");
    assert!(email_now.ends_with("@users.invalid"), "the tombstone email must be unroutable");
    assert_eq!(password_hash, "!deleted", "the password hash must be scrubbed");

    // The session is revoked, so the deleted account's token is rejected everywhere.
    let (status, _) = send(&app, authed_get("/v1/auth/me", &token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/export",
            &token,
            serde_json::json!({ "password": PASSWORD }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn repeated_deletion_is_rejected_and_keeps_the_original_tombstone() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let app = build_router(state.clone());
    let email = unique_email();
    let (token, user_id) = common::signup_and_verify_full(&app, &state, &email).await;

    let code = request_delete_code(&app, &state, &token, &email).await;
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete",
            &token,
            serde_json::json!({ "password": PASSWORD, "code": code.clone() }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let first = user_row(&state, &user_id).await;

    // Replaying the deletion with the same token and code is refused.
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete",
            &token,
            serde_json::json!({ "password": PASSWORD, "code": code }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete/request-otp",
            &token,
            serde_json::json!({ "password": PASSWORD }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The tombstone is unchanged by the rejected attempts.
    assert_eq!(user_row(&state, &user_id).await, first);
}

#[tokio::test]
async fn deleted_account_cannot_log_in_or_recover_via_password_reset() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let app = build_router(state.clone());
    let email = unique_email();
    let (token, _) = common::signup_and_verify_full(&app, &state, &email).await;

    let code = request_delete_code(&app, &state, &token, &email).await;
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete",
            &token,
            serde_json::json!({ "password": PASSWORD, "code": code }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The original credentials no longer log in.
    let (status, _) = send(
        &app,
        post_json(
            "/v1/auth/login",
            serde_json::json!({ "email": email, "password": PASSWORD }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Password reset answers identically, and a guessed code cannot revive the account.
    let (status, body) = send(
        &app,
        post_json(
            "/v1/auth/request-password-reset",
            serde_json::json!({ "email": email }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["sent"], true);

    let (status, _) = send(
        &app,
        post_json(
            "/v1/auth/confirm-password-reset",
            serde_json::json!({
                "email": email,
                "code": "123456",
                "new_password": "brand-new-pass1",
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn freed_email_can_sign_up_again_as_a_new_user() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let app = build_router(state.clone());
    let email = unique_email();
    let (token, old_id) = common::signup_and_verify_full(&app, &state, &email).await;

    let code = request_delete_code(&app, &state, &token, &email).await;
    let (status, _) = send(
        &app,
        authed_post(
            "/v1/auth/account/delete",
            &token,
            serde_json::json!({ "password": PASSWORD, "code": code }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The tombstone no longer holds the address, so a fresh signup gets a brand-new user.
    let (new_token, new_id) = common::signup_and_verify_full(&app, &state, &email).await;
    assert_ne!(new_id, old_id, "re-signup must create a new user, not revive the old one");
    let (status, body) = send(&app, authed_get("/v1/auth/me", &new_token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["email"], email);
}
