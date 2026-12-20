//! Destination checks applied at delivery time (#802).
//!
//! Runs without `OCTO_ALLOW_LOCAL_WEBHOOKS`, so the production validation path is exercised.
//! The sender's store is a lazy pool that never connects: these tests only read the outcome.

use chrono::Utc;
use octo_store::{Store, WebhookEndpoint};
use octo_webhooks::{status, WebhookSender};
use std::time::Duration;
use uuid::Uuid;

fn sender() -> WebhookSender {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://octo@127.0.0.1:1/octo")
        .expect("lazy pool");
    WebhookSender::new(Store::from_pool(pool))
}

fn endpoint(url: &str) -> WebhookEndpoint {
    WebhookEndpoint {
        id: Uuid::new_v4(),
        wallet_id: Uuid::new_v4(),
        url: url.to_owned(),
        secret: "test-secret".to_owned(),
        active: true,
        created_at: Utc::now(),
        deleted_at: None,
        consecutive_dead_deliveries: 0,
        auto_disabled_at: None,
    }
}

/// Non-public literal destinations are rejected before any connection is made.
#[tokio::test]
async fn non_public_literal_destinations_are_never_attempted() {
    for url in [
        "http://127.0.0.1:9/hook",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/hook",
        "http://localhost:9/hook",
    ] {
        let result = sender().send_ping(&endpoint(url)).await;
        assert_eq!(result.status, status::FAILED, "{url} must not deliver");
        assert_eq!(result.attempts, 0, "{url} must not be attempted");
        assert_eq!(result.response_code, None, "{url} must not get a response");
    }
}

/// A hostname that does not resolve at delivery time fails closed, with no response recorded.
#[tokio::test]
async fn unresolvable_destination_fails_closed_before_connecting() {
    // `.invalid` is reserved (RFC 2606) and never resolves, so this is deterministic offline.
    let result = sender()
        .send_ping(&endpoint("https://webhook.invalid/hook"))
        .await;
    assert_eq!(result.status, status::FAILED);
    assert_eq!(
        result.response_code, None,
        "no connection means no response"
    );
    assert_eq!(
        result.attempts, 1,
        "a ping makes one attempt, which is refused"
    );
}
