//! Trustline removal safety for `POST /v1/wallets/:id/trustlines` with `limit_stroops: 0` (#782).
//!
//! Removal must never hand out signing info while value still depends on the trustline. Horizon is
//! mocked; requires Postgres via `DATABASE_URL` (skipped otherwise).

mod common;

use axum::http::StatusCode;
use serde_json::{json, Value};
use stellar_base::crypto::DalekKeyPair;
use uuid::Uuid;
use wiremock::{MockServer, ResponseTemplate};

/// A trustline balance line as Horizon returns it.
fn trustline(issuer: &str, balance: &str, selling: &str, buying: &str, authorized: bool) -> Value {
    json!({
        "balance": balance,
        "limit": "1000.0000000",
        "selling_liabilities": selling,
        "buying_liabilities": buying,
        "is_authorized": authorized,
        "asset_type": "credit_alphanum4",
        "asset_code": "USDC",
        "asset_issuer": issuer,
    })
}

/// A funded account holding native XLM plus `lines`.
fn account(lines: Vec<Value>) -> ResponseTemplate {
    let subentries = lines.len();
    let mut balances = vec![json!({ "balance": "100.0000000", "asset_type": "native" })];
    balances.extend(lines);
    ResponseTemplate::new(200).set_body_json(json!({
        "sequence": "41",
        "subentry_count": subentries,
        "balances": balances,
    }))
}

struct Fixture {
    server: MockServer,
    app: axum::Router,
    token: String,
    wallet_id: String,
    account: String,
    issuer: String,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let server = MockServer::start().await;
        let Some(state) = common::state_with_horizon(server.uri()).await else {
            eprintln!("SKIPPED: DATABASE_URL is not set");
            return None;
        };
        let app = octo_api::build_router(state.clone());
        let email = format!("trust-removal-{}@octo.test", Uuid::new_v4().simple());
        let token = common::signup_and_verify(&app, &state, &email).await;
        let kp = DalekKeyPair::random().unwrap();
        let wallet_id = common::create_wallet(&app, &token, &kp).await;
        Some(Self {
            server,
            app,
            token,
            wallet_id,
            account: kp.public_key().account_id(),
            issuer: DalekKeyPair::random().unwrap().public_key().account_id(),
        })
    }

    /// Script Horizon's account response, then request `limit` on the USDC trustline.
    async fn set_limit(&self, horizon: ResponseTemplate, limit: i64) -> (StatusCode, Value) {
        self.server.reset().await;
        common::mock_account(&self.server, &self.account, horizon).await;
        let body = json!({
            "asset_code": "USDC",
            "asset_issuer": self.issuer,
            "limit_stroops": limit,
        });
        let uri = format!("/v1/wallets/{}/trustlines", self.wallet_id);
        common::send_json(&self.app, "POST", &uri, &self.token, Some(body)).await
    }
}

#[tokio::test]
#[ignore = "#782: add_trustline does not inspect the trustline before removal yet"]
async fn removal_is_refused_while_value_depends_on_the_trustline() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    // Buying liabilities stand in for lending/incoming obligations: Stellar has no lending field.
    let cases = [
        ("balance", "25.0000000", "0.0000000", "0.0000000", true),
        ("one stroop", "0.0000001", "0.0000000", "0.0000000", true),
        ("selling", "10.0000000", "10.0000000", "0.0000000", true),
        ("buying", "0.0000000", "0.0000000", "5.0000000", true),
        ("frozen", "1.0000000", "0.0000000", "0.0000000", false),
    ];
    for (name, balance, selling, buying, authorized) in cases {
        let line = trustline(&f.issuer, balance, selling, buying, authorized);
        let (status, json) = f.set_limit(account(vec![line]), 0).await;
        // The issue allows either stable mapping: conflict or bad request.
        assert!(
            matches!(status, StatusCode::CONFLICT | StatusCode::BAD_REQUEST),
            "{name}: removal must be refused, got {status}"
        );
        assert!(json["data"].is_null(), "{name}: no signing info may leak");
    }
}

#[tokio::test]
async fn removal_of_an_empty_trustline_returns_signing_info() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let line = trustline(&f.issuer, "0.0000000", "0.0000000", "0.0000000", true);
    let (status, json) = f.set_limit(account(vec![line]), 0).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["limit_stroops"], "0");
    assert_eq!(json["data"]["sequence"], "41");
}

#[tokio::test]
async fn removal_ignores_a_same_code_balance_from_another_issuer() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let other = DalekKeyPair::random().unwrap().public_key().account_id();
    let lines = vec![
        trustline(&f.issuer, "0.0000000", "0.0000000", "0.0000000", true),
        trustline(&other, "50.0000000", "0.0000000", "0.0000000", true),
    ];
    let (status, json) = f.set_limit(account(lines), 0).await;
    assert_eq!(status, StatusCode::OK, "{json}");
}

#[tokio::test]
async fn a_non_zero_limit_is_not_treated_as_removal() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let line = trustline(&f.issuer, "25.0000000", "0.0000000", "0.0000000", true);
    let (status, json) = f.set_limit(account(vec![line]), 500_000_000).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["limit_stroops"], "500000000");
}

#[tokio::test]
async fn removal_fails_closed_when_horizon_cannot_confirm_the_balance() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (status, json) = f.set_limit(ResponseTemplate::new(503), 0).await;
    assert!(status.is_server_error(), "got {status}");
    assert!(json["data"].is_null());
}
