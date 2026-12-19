//! Shared helpers for integration tests. Not a test binary (tests/common/mod.rs convention).
#![allow(dead_code)]

use axum::body::Body;
use axum::http::Request;
use octo_api::AppState;
use stellar_base::crypto::DalekKeyPair;
use tower::ServiceExt;

/// Sign up a fresh user, verify via the captured OTP (`state`'s `EmailSender` must be
/// `new_captured()`), and return the bearer token. `email` should be unique per call.
pub async fn signup_and_verify(app: &axum::Router, state: &AppState, email: &str) -> String {
    signup_and_verify_full(app, state, email).await.0
}

/// Same as `signup_and_verify` but also returns the verified user's id.
pub async fn signup_and_verify_full(
    app: &axum::Router,
    state: &AppState,
    email: &str,
) -> (String, String) {
    let body = serde_json::json!({ "email": email, "password": "supersecret123" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/signup")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let user_id = json["data"]["user_id"]
        .as_str()
        .expect("signup must return user_id");
    let code = state
        .email()
        .last_otp_for(email)
        .expect("otp must be captured");

    let verify_body = serde_json::json!({ "user_id": user_id, "code": code });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/verify-email")
                .header("content-type", "application/json")
                .body(Body::from(verify_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let token = json["data"]["token"]
        .as_str()
        .expect("verify-email must return a token")
        .to_string();
    let user_id = json["data"]["user"]["id"]
        .as_str()
        .expect("verify-email must return the user")
        .to_string();
    (token, user_id)
}

/// Fetch an ownership challenge for the authenticated user and sign it with `kp`.
/// Returns `(challenge, signature_b64)` ready for `POST /v1/wallets`.
pub async fn signed_challenge(
    app: &axum::Router,
    token: &str,
    kp: &DalekKeyPair,
) -> (String, String) {
    use base64::Engine as _;

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/wallets/challenge")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "challenge fetch failed: {}",
        resp.status()
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let challenge = v["data"]["challenge"].as_str().unwrap().to_string();

    let signature =
        base64::engine::general_purpose::STANDARD.encode(kp.sign(challenge.as_bytes()).to_vec());
    (challenge, signature)
}

/// The full JSON body for a challenge-verified wallet registration of `kp`'s public account.
pub async fn wallet_body(app: &axum::Router, token: &str, kp: &DalekKeyPair) -> String {
    let account = kp.public_key().account_id();
    let (challenge, signature) = signed_challenge(app, token, kp).await;
    format!(r#"{{"public_key":"{account}","challenge":"{challenge}","signature":"{signature}"}}"#)
}

/// State whose Horizon is `horizon_url`, without retries or circuit breaking so each case is
/// independent. `None` when `DATABASE_URL` is unset.
pub async fn state_with_horizon(horizon_url: String) -> Option<AppState> {
    let _ = dotenvy::dotenv();
    let url = std::env::var("DATABASE_URL").ok()?;
    let store = octo_store::Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    let retry = octo_resilience::RetryPolicy {
        max_attempts: 1,
        ..Default::default()
    };
    let circuit =
        octo_resilience::CircuitBreaker::new(u32::MAX, std::time::Duration::from_secs(60));
    Some(AppState::new_with_resilience(
        store,
        [42u8; 32],
        octo_wallet_core::StellarNetwork::Testnet,
        horizon_url,
        None,
        "http://localhost:3000".into(),
        octo_email::EmailSender::new_captured(),
        retry,
        circuit,
    ))
}

/// Send an authenticated request (JSON body optional) and return its status and parsed envelope.
pub async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (axum::http::StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(request).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Register a non-custodial wallet for `kp` and return its id.
pub async fn create_wallet(app: &axum::Router, token: &str, kp: &DalekKeyPair) -> String {
    let body = serde_json::from_str(&wallet_body(app, token, kp).await).unwrap();
    let (status, json) = send_json(app, "POST", "/v1/wallets", token, Some(body)).await;
    assert!(status.is_success(), "wallet creation failed: {json}");
    json["data"]["id"].as_str().unwrap().to_string()
}

/// Make the mock Horizon answer `GET /accounts/{account}` with `response`.
pub async fn mock_account(
    server: &wiremock::MockServer,
    account: &str,
    response: wiremock::ResponseTemplate,
) {
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!("/accounts/{account}")))
        .respond_with(response)
        .mount(server)
        .await;
}

/// Number of requests the mock Horizon received for exactly `path`.
pub async fn horizon_hits(server: &wiremock::MockServer, path: &str) -> usize {
    let requests = server.received_requests().await.expect("recording enabled");
    requests.iter().filter(|r| r.url.path() == path).count()
}
