use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use crate::common::{app, create_user, json_body};

#[tokio::test]
async fn password_reset_returns_same_envelope_for_known_and_unknown_accounts() {
    let app = app().await;
    let known_email = "known-reset@example.com";
    let unknown_email = "unknown-reset@example.com";

    create_user(&app, known_email, "correct-horse-battery-staple").await;

    let known_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/account/password-reset")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": known_email }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let unknown_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/account/password-reset")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": unknown_email }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(known_response.status(), StatusCode::OK);
    assert_eq!(unknown_response.status(), StatusCode::OK);

    let known_body = json_body(known_response).await;
    let unknown_body = json_body(unknown_response).await;

    assert_eq!(known_body, unknown_body);
    assert_eq!(
        known_body,
        serde_json::json!({ "message": "If an account exists for that email, a reset link has been sent." })
    );
}
