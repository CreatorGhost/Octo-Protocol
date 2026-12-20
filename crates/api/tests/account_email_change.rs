use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common::{app, register_and_login, send_json};

async fn request_email_change(app: &axum::Router, token: &str, email: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/account/email/change")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "email": email }).to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn verify_email_change(app: &axum::Router, token: &str, code: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/account/email/verify")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "code": code }).to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn email_change_otp_is_bound_to_pending_address() {
    let app = app().await;
    let token = register_and_login(&app, "otp-bind@example.com").await;

    let (status, first) = request_email_change(&app, &token, "pending-a@example.com").await;
    assert_eq!(status, StatusCode::OK);
    let code_a = first["code"].as_str().expect("code for address A").to_string();

    let (status, _) = request_email_change(&app, &token, "pending-b@example.com").await;
    assert_eq!(status, StatusCode::OK);

    // The code issued for address A must not verify the newer pending address B.
    let (status, _) = verify_email_change(&app, &token, &code_a).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn email_change_otp_expires() {
    let app = app().await;
    let token = register_and_login(&app, "otp-expiry@example.com").await;

    let (status, body) = request_email_change(&app, &token, "expiring@example.com").await;
    assert_eq!(status, StatusCode::OK);
    let code = body["code"].as_str().expect("code").to_string();

    // Simulate expiry by advancing the clock past the OTP lifetime.
    crate::common::advance_clock(std::time::Duration::from_secs(60 * 60)).await;

    let (status, _) = verify_email_change(&app, &token, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn email_change_otp_cannot_be_replayed() {
    let app = app().await;
    let token = register_and_login(&app, "otp-replay@example.com").await;

    let (status, body) = request_email_change(&app, &token, "replay@example.com").await;
    assert_eq!(status, StatusCode::OK);
    let code = body["code"].as_str().expect("code").to_string();

    let (status, _) = verify_email_change(&app, &token, &code).await;
    assert_eq!(status, StatusCode::OK);

    // Replaying the same code must fail once the change is complete.
    let (status, _) = verify_email_change(&app, &token, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
