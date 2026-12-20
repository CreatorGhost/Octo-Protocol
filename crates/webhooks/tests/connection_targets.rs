//! Connection-target policy for outbound webhooks: which destinations are never connected to.
//!
//! Two layers are covered deterministically, with no real DNS:
//!
//! * `is_safe_url` over literal addresses in every alternate spelling an attacker might use to reach
//!   an internal host, including the cloud metadata address and DNS-rebinding style hostnames that
//!   are blocked syntactically (`localhost`, `*.localhost`, `*.local`).
//! * `WebhookSender` against a loopback sink with `OCTO_ALLOW_LOCAL_WEBHOOKS` unset: every attempt is
//!   refused *before* a socket is opened, so the sink must see zero requests. These need Postgres via
//!   `DATABASE_URL` and are skipped otherwise.
//!
//! The delivery-time hostname re-resolution (`is_safe_delivery_url`) is private and has no resolver
//! seam, so it is exercised through its observable contract only: the sink is never reached.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use octo_resilience::RetryPolicy;
use octo_store::{NewWallet, Store};
use octo_webhooks::{is_safe_url, Event, WebhookSender};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Once};
use uuid::Uuid;

static PREPARE_ENV: Once = Once::new();

/// Load `.env` (for `DATABASE_URL`) and make sure local targets are NOT opted in.
fn prepare_env() -> Option<String> {
    PREPARE_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
        std::env::remove_var("OCTO_ALLOW_LOCAL_WEBHOOKS");
    });
    std::env::var("DATABASE_URL").ok()
}

// ---------------------------------------------------------------------------
// is_safe_url — literal addresses and hostnames
// ---------------------------------------------------------------------------

#[test]
fn loopback_in_every_spelling_is_rejected() {
    prepare_env();
    for url in [
        "http://127.0.0.1/hook",
        "http://127.0.0.1:8080/hook",
        "http://127.1/hook",
        "http://127.0.1/hook",
        "http://2130706433/hook",
        "http://0x7f000001/hook",
        "http://0x7f.0.0.1/hook",
        "http://0177.0.0.1/hook",
        "http://017700000001/hook",
        "http://[::1]/hook",
        "http://[0:0:0:0:0:0:0:1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://[::ffff:7f00:1]/hook",
        "http://[::127.0.0.1]/hook",
        "http://0/hook",
        "http://0.0.0.0/hook",
        "http://[::]/hook",
    ] {
        assert!(!is_safe_url(url), "{url} reaches loopback and must be rejected");
    }
}

#[test]
fn private_link_local_and_metadata_targets_are_rejected() {
    prepare_env();
    for url in [
        "http://10.0.0.1/hook",
        "http://10.255.255.255/hook",
        "http://172.16.0.1/hook",
        "http://172.31.255.255/hook",
        "http://192.168.0.1/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.0.1/hook",
        "http://[fe80::1]/hook",
        "http://[fd00::1]/hook",
        "http://[fc00::1]/hook",
        "http://[::ffff:10.0.0.1]/hook",
        "http://[::ffff:169.254.169.254]/hook",
        "http://100.64.0.1/hook",
        "http://100.127.255.255/hook",
        "http://224.0.0.1/hook",
        "http://255.255.255.255/hook",
    ] {
        assert!(!is_safe_url(url), "{url} is an internal target and must be rejected");
    }
}

#[test]
fn rebinding_style_hostnames_are_blocked_without_a_lookup() {
    prepare_env();
    for url in [
        "http://localhost/hook",
        "http://LOCALHOST/hook",
        "http://localhost./hook",
        "http://localhost:8080/hook",
        "http://app.localhost/hook",
        "http://a.b.localhost./hook",
        "http://printer.local/hook",
        "http://host.local./hook",
    ] {
        assert!(!is_safe_url(url), "{url} must be rejected syntactically");
    }
}

#[test]
fn userinfo_cannot_disguise_the_real_host() {
    prepare_env();
    // The connection goes to the host after `@`, whatever precedes it looks like.
    assert!(!is_safe_url("http://example.com@127.0.0.1/hook"));
    assert!(!is_safe_url("http://example.com:pass@169.254.169.254/hook"));
    assert!(!is_safe_url("https://api.customer.com@localhost/hook"));
    assert!(is_safe_url("http://127.0.0.1@example.com/hook"), "the host is example.com");
}

#[test]
fn non_http_schemes_and_malformed_urls_are_rejected() {
    prepare_env();
    for url in [
        "",
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "gopher://example.com/",
        "javascript:alert(1)",
        "//example.com/hook",
        "example.com/hook",
        "http://",
        "http://[::1/hook",
    ] {
        assert!(!is_safe_url(url), "{url:?} must be rejected");
    }
}

#[test]
fn ordinary_public_targets_are_accepted_including_either_side_of_each_private_range() {
    prepare_env();
    for url in [
        "https://api.customer.com/webhooks",
        "HTTPS://API.CUSTOMER.COM/webhooks",
        "http://93.184.216.34/hook",
        "http://172.15.255.255/hook",
        "http://172.32.0.0/hook",
        "http://100.63.255.255/hook",
        "http://100.128.0.0/hook",
        "http://11.0.0.1/hook",
        "https://[2606:4700:4700::1111]/hook",
    ] {
        assert!(is_safe_url(url), "{url} is public and must be accepted");
    }
}

#[test]
fn local_targets_are_allowed_only_with_the_explicit_opt_in() {
    // Runs in its own process (integration test file), so toggling the variable is isolated from
    // the other tests only by ordering: restore it before returning.
    prepare_env();
    assert!(!is_safe_url("http://127.0.0.1/hook"));

    std::env::set_var("OCTO_ALLOW_LOCAL_WEBHOOKS", "1");
    let allowed = is_safe_url("http://127.0.0.1/hook");
    let still_blocked = is_safe_url("ftp://127.0.0.1/hook");
    std::env::remove_var("OCTO_ALLOW_LOCAL_WEBHOOKS");

    assert!(allowed, "the opt-in permits loopback");
    assert!(!still_blocked, "the opt-in never permits non-http schemes");
}

// ---------------------------------------------------------------------------
// WebhookSender — the sink must never be reached
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Sink {
    hits: Arc<AtomicU32>,
}

async fn sink(State(s): State<Sink>) -> StatusCode {
    s.hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

struct Harness {
    store: Store,
    sender: WebhookSender,
    port: u16,
    hits: Arc<AtomicU32>,
}

async fn harness() -> Option<Harness> {
    let url = prepare_env()?;
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");

    let hits = Arc::new(AtomicU32::new(0));
    let app = Router::new()
        .route("/hook", post(sink))
        .with_state(Sink { hits: hits.clone() });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let sender = WebhookSender::new(store.clone()).with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay_ms: 10,
        max_delay_ms: 20,
        ..RetryPolicy::default()
    });
    Some(Harness {
        store,
        sender,
        port,
        hits,
    })
}

async fn wallet_with_endpoint(h: &Harness, url: &str) -> (Uuid, octo_store::WebhookEndpoint) {
    let wallet = h
        .store
        .create_wallet(NewWallet {
            network: "testnet",
            stellar_account_g: &format!("GWEBHOOKTARGET-{}", Uuid::new_v4().simple()),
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
    let ep = h
        .store
        .create_webhook_endpoint(wallet.id, url, "target-secret")
        .await
        .unwrap();
    (wallet.id, ep)
}

fn event() -> Event {
    Event {
        event_type: "deposit.created".into(),
        data: serde_json::json!({ "amount": "1.0000000" }),
    }
}

#[tokio::test]
async fn dispatch_never_connects_to_a_loopback_target_in_any_spelling() {
    let Some(h) = harness().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let port = h.port;
    for url in [
        format!("http://127.0.0.1:{port}/hook"),
        format!("http://127.1:{port}/hook"),
        format!("http://2130706433:{port}/hook"),
        format!("http://0x7f.0.0.1:{port}/hook"),
        format!("http://localhost:{port}/hook"),
        format!("http://a.localhost:{port}/hook"),
        format!("http://[::1]:{port}/hook"),
        format!("http://[::ffff:127.0.0.1]:{port}/hook"),
        format!("http://example.com@127.0.0.1:{port}/hook"),
    ] {
        let (wallet_id, ep) = wallet_with_endpoint(&h, &url).await;

        let delivered = h.sender.dispatch(wallet_id, &event()).await;

        assert_eq!(delivered, 0, "{url} must not deliver");
        let rows = h.store.list_webhook_deliveries(ep.id, 10).await.unwrap();
        assert_eq!(rows.len(), 1, "{url}: exactly one log row");
        assert_eq!(rows[0].status, "dead", "{url}");
        assert_eq!(rows[0].response_code, None, "{url}: no HTTP exchange took place");
    }
    assert_eq!(h.hits.load(Ordering::SeqCst), 0, "the sink must never be reached");
}

#[tokio::test]
async fn ping_to_a_blocked_target_makes_one_attempt_and_never_connects() {
    let Some(h) = harness().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let (_, ep) = wallet_with_endpoint(&h, &format!("http://127.0.0.1:{}/hook", h.port)).await;

    let result = h.sender.send_ping(&ep).await;

    assert!(!result.is_delivered());
    assert_eq!(result.status, "failed");
    assert_eq!(result.attempts, 1);
    assert_eq!(result.response_code, None);
    assert_eq!(h.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_blocked_target_is_retried_as_transient_but_still_never_connects() {
    let Some(h) = harness().await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let (wallet_id, ep) =
        wallet_with_endpoint(&h, &format!("http://127.0.0.1:{}/hook", h.port)).await;

    h.sender.dispatch(wallet_id, &event()).await;

    let rows = h.store.list_webhook_deliveries(ep.id, 10).await.unwrap();
    assert_eq!(rows[0].attempts, 3, "refusal is a transport-class outcome and uses the budget");
    assert_eq!(h.hits.load(Ordering::SeqCst), 0, "yet no attempt may open a socket");
}
