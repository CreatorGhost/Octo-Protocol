//! Horizon failure mappings for trustline requests and signed ChangeTrust submissions (#781).
//!
//! Distinct causes must stay distinct, and provider payloads must stay private. Horizon is mocked;
//! requires Postgres via `DATABASE_URL` (skipped otherwise).

mod common;

use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use stellar_base::amount::Stroops;
use stellar_base::asset::Asset;
use stellar_base::crypto::DalekKeyPair;
use stellar_base::operations::Operation;
use stellar_base::transaction::{Transaction, MIN_BASE_FEE};
use stellar_base::xdr::XDRSerialize;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Planted in every mocked Horizon error; it must never appear in an API response.
const PROVIDER_SECRET: &str = "horizon-internal-detail";
const UNREACHABLE: &str = "Could not reach the Stellar network — try again.";

struct Fixture {
    server: MockServer,
    app: axum::Router,
    token: String,
    wallet_id: String,
    kp: DalekKeyPair,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let server = MockServer::start().await;
        let Some(state) = common::state_with_horizon(server.uri()).await else {
            eprintln!("SKIPPED: DATABASE_URL is not set");
            return None;
        };
        let app = octo_api::build_router(state.clone());
        let email = format!("trust-errors-{}@octo.test", Uuid::new_v4().simple());
        let token = common::signup_and_verify(&app, &state, &email).await;
        let kp = DalekKeyPair::random().unwrap();
        let wallet_id = common::create_wallet(&app, &token, &kp).await;
        Some(Self {
            server,
            app,
            token,
            wallet_id,
            kp,
        })
    }

    /// Request trustline signing info while Horizon's account read returns `horizon`.
    async fn request_trustline(&self, horizon: ResponseTemplate) -> (StatusCode, Value) {
        self.server.reset().await;
        let account = self.kp.public_key().account_id();
        common::mock_account(&self.server, &account, horizon).await;
        let issuer = DalekKeyPair::random().unwrap().public_key().account_id();
        let body = json!({ "asset_code": "USDC", "asset_issuer": issuer });
        let uri = format!("/v1/wallets/{}/trustlines", self.wallet_id);
        common::send_json(&self.app, "POST", &uri, &self.token, Some(body)).await
    }

    /// Relay a signed ChangeTrust while Horizon's submit endpoint returns `horizon`.
    async fn submit_change_trust(&self, horizon: ResponseTemplate) -> (StatusCode, Value) {
        self.server.reset().await;
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(horizon)
            .mount(&self.server)
            .await;
        let body = json!({ "transaction_xdr": self.change_trust_xdr() });
        let uri = format!("/v1/wallets/{}/submit-signed", self.wallet_id);
        common::send_json(&self.app, "POST", &uri, &self.token, Some(body)).await
    }

    fn change_trust_xdr(&self) -> String {
        let issuer = DalekKeyPair::random().unwrap().public_key();
        let asset = Asset::new_credit("USDC", issuer).unwrap();
        let op = Operation::new_change_trust()
            .with_asset(asset.into())
            .with_limit(Some(Stroops::new(i64::MAX)))
            .unwrap()
            .build()
            .unwrap();
        let mut tx = Transaction::builder(self.kp.public_key(), 1, MIN_BASE_FEE)
            .add_operation(op)
            .into_transaction()
            .unwrap();
        tx.sign(
            self.kp.as_ref(),
            &stellar_base::network::Network::new_test(),
        )
        .unwrap();
        tx.into_envelope().xdr_base64().unwrap()
    }
}

/// A Horizon problem document with the given status and planted provider detail.
fn horizon_error(status: u16) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "status": status,
        "detail": PROVIDER_SECRET,
    }))
}

/// A rejected submission carrying Horizon result codes.
fn rejected(transaction: &str, operations: &[&str]) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({
        "status": 400,
        "detail": PROVIDER_SECRET,
        "extras": {
            "result_xdr": PROVIDER_SECRET,
            "result_codes": { "transaction": transaction, "operations": operations },
        },
    }))
}

fn assert_private(json: &Value) {
    let body = json.to_string();
    assert!(!body.contains(PROVIDER_SECRET), "provider leak: {body}");
}

#[tokio::test]
async fn a_missing_account_is_an_actionable_bad_request() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (status, json) = f.request_trustline(horizon_error(404)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let message = json["message"].as_str().unwrap();
    assert!(message.contains("not funded on-chain"), "{message}");
    assert_private(&json);
}

#[tokio::test]
#[ignore = "#781: Horizon outages still collapse into a generic 500"]
async fn an_outage_is_service_unavailable() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    for upstream in [500, 502, 503, 504] {
        let (status, json) = f.request_trustline(horizon_error(upstream)).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream {upstream}"
        );
        assert_private(&json);
    }
}

#[tokio::test]
async fn upstream_faults_are_never_blamed_on_the_client_or_leaked() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let cases = [
        ("unexpected 4xx", horizon_error(403)),
        ("server error", horizon_error(500)),
        (
            "non-JSON success",
            ResponseTemplate::new(200).set_body_string(PROVIDER_SECRET),
        ),
    ];
    for (name, horizon) in cases {
        let (status, json) = f.request_trustline(horizon).await;
        assert!(status.is_server_error(), "{name}: {status}");
        assert!(json["data"].is_null(), "{name}");
        assert_private(&json);
    }
}

#[tokio::test]
async fn submit_result_codes_map_to_distinct_public_details() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let cases: [(&str, &[&str], &str); 5] = [
        (
            "tx_failed",
            &["op_low_reserve"],
            "Not enough XLM to satisfy the base reserve (each trustline/subentry reserves 0.5 XLM).",
        ),
        (
            "tx_failed",
            &["op_no_issuer"],
            "The asset issuer does not exist on this network.",
        ),
        (
            "tx_failed",
            &["op_invalid_limit"],
            "The trust limit is invalid.",
        ),
        (
            "tx_bad_seq",
            &[],
            "Stale sequence number — refresh signing info and rebuild the transaction.",
        ),
        (
            "tx_insufficient_fee",
            &[],
            "The network fee was too low; rebuild with a higher fee.",
        ),
    ];
    let mut details = BTreeSet::new();
    for (transaction, operations, expected) in cases {
        let (status, json) = f
            .submit_change_trust(rejected(transaction, operations))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        assert_eq!(json["data"]["status"], "failed");
        assert_eq!(json["data"]["detail"], expected);
        assert_private(&json);
        details.insert(expected);
    }
    assert_eq!(details.len(), cases.len(), "causes must not collapse");
}

#[tokio::test]
#[ignore = "#781: a Horizon 5xx on submit is reported as a rejection or without a reason"]
async fn a_submit_outage_is_not_reported_as_a_rejection() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let plain_text = ResponseTemplate::new(503).set_body_string(PROVIDER_SECRET);
    for horizon in [plain_text, horizon_error(504)] {
        let (_, json) = f.submit_change_trust(horizon).await;
        assert_eq!(json["data"]["detail"], UNREACHABLE);
        assert_private(&json);
    }
}
