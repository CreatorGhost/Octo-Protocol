//! Redirect policy: a webhook delivery must never follow a redirect.
//!
//! A receiver (or anyone who controls its response) could otherwise bounce the signed delivery to an
//! internal address — the classic SSRF-by-redirect — after the registration-time URL check passed.
//! `WebhookSender` therefore treats a 3xx as the endpoint's final, non-retriable answer. These tests
//! assert that with a loopback sink that redirects to a second loopback path and to the cloud
//! metadata address, and that the redirect target is never requested.
//!
//! Requires Postgres via `DATABASE_URL` (skipped otherwise), like `dispatch_tests.rs`.

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use octo_resilience::RetryPolicy;
use octo_store::{NewWallet, Store, WebhookDelivery};
use octo_webhooks::{Event, WebhookSender};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Once};
use uuid::Uuid;

static LOAD_ENV: Once = Once::new();

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

#[derive(Clone)]
struct Sink {
    redirect_hits: Arc<AtomicU32>,
    followed_hits: Arc<AtomicU32>,
    status: StatusCode,
    location: Arc<String>,
}

async fn redirect(State(s): State<Sink>) -> impl IntoResponse {
    s.redirect_hits.fetch_add(1, Ordering::SeqCst);
    (s.status, [(header::LOCATION, s.location.as_str().to_owned())])
}

async fn followed(State(s): State<Sink>) -> StatusCode {
    s.followed_hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

struct Harness {
    store: Store,
    sender: WebhookSender,
    wallet_id: Uuid,
    endpoint_id: Uuid,
    redirect_hits: Arc<AtomicU32>,
    followed_hits: Arc<AtomicU32>,
}

/// `location_for(port)` builds the `Location` header, so a redirect can point back at the sink.
async fn harness(status: StatusCode, location_for: impl Fn(u16) -> String) -> Option<Harness> {
    let url = database_url()?;
    std::env::set_var("OCTO_ALLOW_LOCAL_WEBHOOKS", "1");
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_hits = Arc::new(AtomicU32::new(0));
    let followed_hits = Arc::new(AtomicU32::new(0));
    let app = Router::new()
        .route("/hook", post(redirect))
        .route("/followed", post(followed).get(followed))
        .with_state(Sink {
            redirect_hits: redirect_hits.clone(),
            followed_hits: followed_hits.clone(),
            status,
            location: Arc::new(location_for(addr.port())),
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let wallet = store
        .create_wallet(NewWallet {
            network: "testnet",
            stellar_account_g: &format!("GWEBHOOKREDIRECT-{}", Uuid::new_v4().simple()),
            sealed_ciphertext: b"ct",
            sealed_nonce: b"n",
            sealed_salt: b"s",
            sealed_scheme: 1,
            label: None,
            user_id: None,
            description: None,
        })
        .await
        .unwrap();
    let ep = store
        .create_webhook_endpoint(wallet.id, &format!("http://{addr}/hook"), "redirect-secret")
        .await
        .unwrap();

    let sender = WebhookSender::new(store.clone()).with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay_ms: 10,
        max_delay_ms: 20,
        ..RetryPolicy::default()
    });
    Some(Harness {
        store,
        sender,
        wallet_id: wallet.id,
        endpoint_id: ep.id,
        redirect_hits,
        followed_hits,
    })
}

fn event() -> Event {
    Event {
        event_type: "deposit.created".into(),
        data: serde_json::json!({ "amount": "1.0000000" }),
    }
}

async fn only_delivery(h: &Harness) -> WebhookDelivery {
    let mut rows = h.store.list_webhook_deliveries(h.endpoint_id, 10).await.unwrap();
    assert_eq!(rows.len(), 1, "exactly one log row per dispatch");
    rows.remove(0)
}

#[tokio::test]
async fn every_redirect_status_is_a_single_attempt_that_is_never_followed() {
    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let Some(h) = harness(status, |port| format!("http://127.0.0.1:{port}/followed")).await
        else {
            eprintln!("SKIPPED: set DATABASE_URL");
            return;
        };

        let delivered = h.sender.dispatch(h.wallet_id, &event()).await;

        assert_eq!(delivered, 0, "{status}: a redirect is not a delivery");
        assert_eq!(h.redirect_hits.load(Ordering::SeqCst), 1, "{status}: not retried");
        assert_eq!(h.followed_hits.load(Ordering::SeqCst), 0, "{status}: Location was followed");
        let d = only_delivery(&h).await;
        assert_eq!(d.status, "dead", "{status}");
        assert_eq!(d.attempts, 1, "{status}");
        assert_eq!(d.response_code, Some(i32::from(status.as_u16())), "{status}");
    }
}

#[tokio::test]
async fn a_redirect_to_the_cloud_metadata_address_is_not_followed() {
    let Some(h) = harness(StatusCode::TEMPORARY_REDIRECT, |_| {
        "http://169.254.169.254/latest/meta-data/".to_owned()
    })
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };

    h.sender.dispatch(h.wallet_id, &event()).await;

    assert_eq!(h.redirect_hits.load(Ordering::SeqCst), 1, "one attempt, no retry");
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "dead");
    assert_eq!(d.response_code, Some(307));
}

#[tokio::test]
async fn a_307_does_not_replay_the_signed_body_at_the_new_location() {
    let Some(h) = harness(StatusCode::TEMPORARY_REDIRECT, |port| {
        format!("http://127.0.0.1:{port}/followed")
    })
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };

    h.sender.dispatch(h.wallet_id, &event()).await;

    // `/followed` accepts POST and GET alike; any hit would mean the body or the signature header
    // was re-sent to a location the registered URL never named.
    assert_eq!(h.followed_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_redirect_does_not_count_as_a_transient_failure_for_ping() {
    let Some(h) = harness(StatusCode::FOUND, |port| format!("http://127.0.0.1:{port}/followed")).await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let ep = h
        .store
        .active_webhook_endpoints(h.wallet_id)
        .await
        .unwrap()
        .remove(0);

    let result = h.sender.send_ping(&ep).await;

    assert_eq!(result.status, "failed");
    assert_eq!(result.attempts, 1);
    assert_eq!(result.response_code, Some(302));
    assert_eq!(h.followed_hits.load(Ordering::SeqCst), 0);
}
