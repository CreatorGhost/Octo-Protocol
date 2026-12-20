//! Asset identifier validation for `POST /v1/wallets/:id/trustlines` (#780).
//!
//! Malformed code/issuer pairs must fail before Horizon is read or signing info is returned.
//! Horizon is mocked; requires Postgres via `DATABASE_URL` (skipped otherwise).

mod common;

use axum::http::StatusCode;
use serde_json::{json, Value};
use stellar_base::crypto::DalekKeyPair;
use uuid::Uuid;
use wiremock::{MockServer, ResponseTemplate};

const CODE_ERROR: &str = "asset_code must be 1-12 bytes";
const ISSUER_ERROR: &str = "asset_issuer must be a valid G... account";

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
        let email = format!("trust-assets-{}@octo.test", Uuid::new_v4().simple());
        let token = common::signup_and_verify(&app, &state, &email).await;
        let kp = DalekKeyPair::random().unwrap();
        let wallet_id = common::create_wallet(&app, &token, &kp).await;
        let account = kp.public_key().account_id();

        // Start recording from a clean slate with a funded account.
        server.reset().await;
        let funded = ResponseTemplate::new(200).set_body_json(json!({
            "sequence": "41",
            "balances": [{ "balance": "100.0000000", "asset_type": "native" }],
        }));
        common::mock_account(&server, &account, funded).await;
        Some(Self {
            server,
            app,
            token,
            wallet_id,
            account,
            issuer: DalekKeyPair::random().unwrap().public_key().account_id(),
        })
    }

    async fn request(&self, body: Value) -> (StatusCode, Value) {
        let uri = format!("/v1/wallets/{}/trustlines", self.wallet_id);
        common::send_json(&self.app, "POST", &uri, &self.token, Some(body)).await
    }

    /// Assert `body` is a 400 without signing info and that Horizon was never consulted.
    async fn assert_rejected(&self, body: Value) -> String {
        let (status, json) = self.request(body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(json["data"].is_null(), "{body}");
        let account_path = format!("/accounts/{}", self.account);
        let hits = common::horizon_hits(&self.server, &account_path).await;
        assert_eq!(hits, 0, "{body} reached Horizon");
        json["message"].as_str().unwrap().to_string()
    }
}

#[tokio::test]
async fn accepts_codes_across_the_supported_length_range() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    // Covers both edges of alphanum4 (1-4) and alphanum12 (5-12).
    for code in ["X", "USDC", "USDCX", "ABCDEFGHIJKL", "yUSD1"] {
        let body = json!({ "asset_code": code, "asset_issuer": f.issuer });
        let (status, json) = f.request(body).await;
        assert_eq!(status, StatusCode::OK, "{code}: {json}");
        assert_eq!(json["data"]["asset_code"], code);
        assert_eq!(json["data"]["asset_issuer"], f.issuer.as_str());
        assert_eq!(json["data"]["sequence"], "41");
    }
}

#[tokio::test]
async fn rejects_codes_outside_the_byte_length_bounds() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    // The third is 7 characters but 14 bytes; the last is the canonical CODE:ISSUER form.
    let joined = format!("USDC:{}", f.issuer);
    for code in ["", "ABCDEFGHIJKLM", "ééééééé", joined.as_str()] {
        let body = json!({ "asset_code": code, "asset_issuer": f.issuer });
        assert_eq!(f.assert_rejected(body).await, CODE_ERROR, "{code:?}");
    }
}

#[tokio::test]
async fn rejects_reserved_native_asset_codes() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    for code in ["XLM", "xlm", "native", "NATIVE"] {
        let body = json!({ "asset_code": code, "asset_issuer": f.issuer });
        f.assert_rejected(body).await;
    }
}

#[tokio::test]
#[ignore = "#780: wallet-core accepts non-alphanumeric codes that the Stellar network rejects"]
async fn rejects_separators_and_non_alphanumeric_codes() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    for code in [
        "US:DC", "US-DC", "US/DC", "US DC", " USDC", "USDC\n", "US\0DC", "é",
    ] {
        let body = json!({ "asset_code": code, "asset_issuer": f.issuer });
        f.assert_rejected(body).await;
    }
}

#[tokio::test]
async fn rejects_malformed_issuers() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let valid = f.issuer.as_str();
    // Swapping the final checksum character keeps the length and alphabet valid.
    let last = if valid.ends_with('A') { 'B' } else { 'A' };
    let cases = [
        ("empty", String::new()),
        ("truncated", valid[..55].to_string()),
        ("too long", format!("{valid}A")),
        ("bad checksum", format!("{}{last}", &valid[..55])),
        ("lowercase", valid.to_lowercase()),
        ("padded", format!(" {valid}")),
        ("joined form", format!("USDC:{valid}")),
        ("secret-seed prefix", format!("S{}", &valid[1..])),
        (
            "muxed account",
            octo_wallet_core::encode_muxed(valid, 7).unwrap(),
        ),
    ];
    for (name, issuer) in cases {
        let body = json!({ "asset_code": "USDC", "asset_issuer": issuer });
        assert_eq!(f.assert_rejected(body).await, ISSUER_ERROR, "{name}");
    }
}

#[tokio::test]
async fn rejects_missing_fields_and_the_wallets_own_asset() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let cases = [
        (
            json!({ "asset_issuer": f.issuer }),
            "asset_code is required",
        ),
        (json!({ "asset_code": "USDC" }), "asset_issuer is required"),
        (
            json!({ "asset_code": "USDC", "asset_issuer": f.account }),
            "a wallet cannot add a trustline to an asset it issues",
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(f.assert_rejected(body).await, expected);
    }
}
