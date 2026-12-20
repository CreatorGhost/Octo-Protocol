//! Withdrawal sequence freshness (#783).
//!
//! `/withdraw` itself is a `410` tombstone, so the live challenge is the OTP issued by
//! `/withdraw/request-otp` for a signed transaction, built from `/signing-info`. Horizon is
//! mocked; requires Postgres via `DATABASE_URL` (skipped otherwise).

mod common;

use axum::http::StatusCode;
use octo_api::AppState;
use serde_json::{json, Value};
use stellar_base::crypto::DalekKeyPair;
use stellar_base::operations::Operation;
use stellar_base::transaction::{Transaction, MIN_BASE_FEE};
use stellar_base::xdr::XDRSerialize;
use uuid::Uuid;
use wiremock::{MockServer, ResponseTemplate};

/// The account's on-chain sequence; a valid next transaction uses `LIVE_SEQ + 1`.
const LIVE_SEQ: i64 = 41;

struct Fixture {
    server: MockServer,
    state: AppState,
    app: axum::Router,
    token: String,
    email: String,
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
        let email = format!("withdraw-seq-{}@octo.test", Uuid::new_v4().simple());
        let token = common::signup_and_verify(&app, &state, &email).await;
        let kp = DalekKeyPair::random().unwrap();
        let wallet_id = common::create_wallet(&app, &token, &kp).await;
        Some(Self {
            server,
            state,
            app,
            token,
            email,
            wallet_id,
            kp,
        })
    }

    /// Replace the account sequence Horizon reports, clearing earlier mocks and recordings.
    async fn set_chain_sequence(&self, sequence: &str) {
        self.server.reset().await;
        let body = json!({
            "sequence": sequence,
            "balances": [{ "balance": "100.0000000", "asset_type": "native" }],
        });
        let account = self.kp.public_key().account_id();
        let response = ResponseTemplate::new(200).set_body_json(body);
        common::mock_account(&self.server, &account, response).await;
    }

    /// A payment signed by this wallet with an explicit transaction sequence.
    fn payment_xdr(&self, sequence: i64) -> String {
        let op = Operation::new_payment()
            .with_destination(DalekKeyPair::random().unwrap().public_key())
            .with_amount(stellar_base::amount::Stroops::new(100))
            .unwrap()
            .with_asset(stellar_base::asset::Asset::new_native())
            .build()
            .unwrap();
        let mut tx = Transaction::builder(self.kp.public_key(), sequence, MIN_BASE_FEE)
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

    async fn post(&self, action: &str, body: Value) -> (StatusCode, Value) {
        let uri = format!("/v1/wallets/{}/withdraw/{action}", self.wallet_id);
        common::send_json(&self.app, "POST", &uri, &self.token, Some(body)).await
    }

    async fn signing_info(&self) -> (StatusCode, Value) {
        let uri = format!("/v1/wallets/{}/signing-info", self.wallet_id);
        common::send_json(&self.app, "GET", &uri, &self.token, None).await
    }
}

#[tokio::test]
#[ignore = "#783: request-otp does not compare the sequence with the chain yet"]
async fn stale_sequences_are_a_conflict_and_issue_no_otp() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.set_chain_sequence(&LIVE_SEQ.to_string()).await;
    let otp_before = f.state.email().last_otp_for(&f.email);
    for sequence in [LIVE_SEQ, LIVE_SEQ - 1, 1] {
        let body = json!({ "transaction_xdr": f.payment_xdr(sequence) });
        let (status, json) = f.post("request-otp", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "sequence {sequence}");
        assert!(json["data"].is_null(), "sequence {sequence}");
    }
    assert_eq!(f.state.email().last_otp_for(&f.email), otp_before);
}

#[tokio::test]
#[ignore = "#783: request-otp does not reject out-of-range sequences yet"]
async fn malformed_transaction_sequences_issue_no_otp() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.set_chain_sequence(&LIVE_SEQ.to_string()).await;
    let otp_before = f.state.email().last_otp_for(&f.email);
    for sequence in [0, -1, i64::MIN] {
        let body = json!({ "transaction_xdr": f.payment_xdr(sequence) });
        let (status, _) = f.post("request-otp", body).await;
        assert!(status.is_client_error(), "sequence {sequence}: {status}");
    }
    assert_eq!(f.state.email().last_otp_for(&f.email), otp_before);
}

#[tokio::test]
#[ignore = "#783: confirm does not re-check the sequence before relaying yet"]
async fn a_sequence_consumed_concurrently_is_a_conflict_and_is_never_relayed() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.set_chain_sequence(&LIVE_SEQ.to_string()).await;
    let xdr = f.payment_xdr(LIVE_SEQ + 1);
    let (status, json) = f
        .post("request-otp", json!({ "transaction_xdr": xdr }))
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let code = f.state.email().last_otp_for(&f.email).unwrap();

    // Another transaction lands between the challenge and its confirmation.
    f.set_chain_sequence(&(LIVE_SEQ + 1).to_string()).await;
    let body = json!({ "transaction_xdr": xdr, "code": code });
    let (status, _) = f.post("confirm", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(common::horizon_hits(&f.server, "/transactions").await, 0);
}

#[tokio::test]
async fn the_current_sequence_is_issued_an_otp() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.set_chain_sequence(&LIVE_SEQ.to_string()).await;
    let body = json!({ "transaction_xdr": f.payment_xdr(LIVE_SEQ + 1) });
    let (status, json) = f.post("request-otp", body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["data"]["sent"], true);
}

#[tokio::test]
async fn signing_info_refreshes_the_sequence_on_every_call() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    // The last value exceeds JavaScript's safe integers, so it must survive as a string.
    for sequence in ["41", "42", "16000000000466433"] {
        f.set_chain_sequence(sequence).await;
        let (first, second) = tokio::join!(f.signing_info(), f.signing_info());
        for (status, json) in [first, second] {
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["data"]["sequence"], sequence);
        }
    }
}

#[tokio::test]
async fn malformed_horizon_sequences_never_reach_the_client() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    // The last value is i64::MAX + 1.
    for sequence in ["", "abc", "4.5", "9223372036854775808"] {
        f.set_chain_sequence(sequence).await;
        let (status, json) = f.signing_info().await;
        assert!(status.is_server_error(), "{sequence:?}: {status}");
        assert!(json["data"].is_null(), "{sequence:?}");
    }
}
