//! `WebhookSender::dispatch` against a local sink: retry classification and the diagnostic
//! fields written to the delivery log. Requires Postgres via `DATABASE_URL` (skipped otherwise).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use octo_resilience::RetryPolicy;
use octo_store::{NewWallet, Store, WebhookDelivery};
use octo_webhooks::{sign, Event, WebhookSender, RESPONSE_SNIPPET_MAX_BYTES};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

static LOAD_ENV: Once = Once::new();

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

/// Per-call responses: the sink answers with `script[n]` on its n-th hit (last entry repeats).
#[derive(Clone)]
struct Sink {
    hits: Arc<AtomicU32>,
    script: Arc<Vec<(StatusCode, String)>>,
}

async fn sink(State(s): State<Sink>) -> (StatusCode, String) {
    let n = s.hits.fetch_add(1, Ordering::SeqCst) as usize;
    s.script[n.min(s.script.len() - 1)].clone()
}

struct Harness {
    store: Store,
    sender: WebhookSender,
    wallet_id: Uuid,
    endpoint_id: Uuid,
    hits: Arc<AtomicU32>,
}

/// Spin up a sink with `script`, a wallet, and an endpoint pointing at the sink.
async fn harness(script: Vec<(StatusCode, String)>) -> Option<Harness> {
    let hits = Arc::new(AtomicU32::new(0));
    let app = Router::new().route("/hook", post(sink)).with_state(Sink {
        hits: hits.clone(),
        script: Arc::new(script),
    });
    serve_and_register(app, hits).await
}

/// Serve `app` on a local port, then create a wallet and an endpoint pointing at it.
async fn serve_and_register(app: Router, hits: Arc<AtomicU32>) -> Option<Harness> {
    let url = database_url()?;
    std::env::set_var("OCTO_ALLOW_LOCAL_WEBHOOKS", "1");
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let wallet = store
        .create_wallet(NewWallet {
            network: "testnet",
            stellar_account_g: &format!("GWEBHOOKDISPATCH-{}", Uuid::new_v4().simple()),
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
        .create_webhook_endpoint(wallet.id, &format!("http://{addr}/hook"), "dispatch-secret")
        .await
        .unwrap();

    // Millisecond backoff keeps the retry tests fast.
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
        hits,
    })
}

fn event() -> Event {
    Event {
        event_type: "deposit.created".into(),
        data: serde_json::json!({ "amount": "1.0000000" }),
    }
}

async fn only_delivery(h: &Harness) -> WebhookDelivery {
    let mut rows = h
        .store
        .list_webhook_deliveries(h.endpoint_id, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "exactly one log row per dispatch");
    rows.remove(0)
}

#[tokio::test]
async fn dispatch_retries_a_5xx_response_and_eventually_succeeds() {
    let Some(h) = harness(vec![
        (StatusCode::SERVICE_UNAVAILABLE, "deploying".into()),
        (StatusCode::BAD_GATEWAY, "deploying".into()),
        (StatusCode::OK, "ok".into()),
    ])
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 1);
    assert_eq!(h.hits.load(Ordering::SeqCst), 3);
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "delivered");
    assert_eq!(d.attempts, 3);
    assert_eq!(d.response_code, Some(200));
    assert_eq!(d.response_body_snippet.as_deref(), Some("ok"));
}

#[tokio::test]
async fn dispatch_does_not_retry_a_4xx_response() {
    let Some(h) = harness(vec![(StatusCode::BAD_REQUEST, "bad payload".into())]).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 0);
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "dead");
    assert_eq!(d.attempts, 1);
    assert_eq!(d.response_code, Some(400));
}

#[tokio::test]
async fn dispatch_gives_up_after_the_configured_attempt_count_and_logs_failure() {
    let Some(h) = harness(vec![(StatusCode::INTERNAL_SERVER_ERROR, "boom".into())]).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 0);
    assert_eq!(h.hits.load(Ordering::SeqCst), 3);
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "dead");
    assert_eq!(d.attempts, 3);
}

#[tokio::test]
async fn dispatch_records_the_response_status_on_failure() {
    let Some(h) = harness(vec![(
        StatusCode::UNPROCESSABLE_ENTITY,
        "missing field `id`".into(),
    )])
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    h.sender.dispatch(h.wallet_id, &event()).await;
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "dead");
    assert_eq!(d.response_code, Some(422));
    assert_eq!(
        d.response_body_snippet.as_deref(),
        Some("missing field `id`")
    );
}

#[tokio::test]
async fn dispatch_truncates_an_oversized_response_body_before_storing_it() {
    let huge = "E".repeat(64 * 1024);
    let Some(h) = harness(vec![(StatusCode::BAD_REQUEST, huge)]).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    h.sender.dispatch(h.wallet_id, &event()).await;
    let snippet = only_delivery(&h).await.response_body_snippet.unwrap();
    assert_eq!(snippet.len(), RESPONSE_SNIPPET_MAX_BYTES);
    assert!(snippet.chars().all(|c| c == 'E'));
}

#[tokio::test]
async fn dispatch_never_stores_an_echoed_secret_in_the_snippet() {
    let Some(h) = harness(vec![(
        StatusCode::BAD_REQUEST,
        "you sent dispatch-secret".into(),
    )])
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    h.sender.dispatch(h.wallet_id, &event()).await;
    let snippet = only_delivery(&h).await.response_body_snippet.unwrap();
    assert!(!snippet.contains("dispatch-secret"));
}

/// A raw TCP endpoint that accepts every connection and never completes the exchange.
///
/// With `send_headers`, it first answers `200` with a promised body it never finishes (a slow
/// body); otherwise it reads the request and goes silent (a slow connect/response).
async fn stalling_endpoint(send_headers: bool) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if send_headers {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nabc")
                        .await;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    addr
}

/// Like [`harness`], but delivering to `addr` with an optional total delivery deadline.
async fn harness_at(addr: SocketAddr, deadline: Option<Duration>) -> Option<Harness> {
    let url = database_url()?;
    std::env::set_var("OCTO_ALLOW_LOCAL_WEBHOOKS", "1");
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    let wallet = store
        .create_wallet(NewWallet {
            network: "testnet",
            stellar_account_g: &format!("GWEBHOOKAT-{}", Uuid::new_v4().simple()),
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
        .create_webhook_endpoint(wallet.id, &format!("http://{addr}/hook"), "dispatch-secret")
        .await
        .unwrap();
    let mut sender = WebhookSender::new(store.clone()).with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay_ms: 10,
        max_delay_ms: 20,
        ..RetryPolicy::default()
    });
    if let Some(deadline) = deadline {
        sender = sender.with_delivery_timeout(deadline);
    }
    Some(Harness {
        store,
        sender,
        wallet_id: wallet.id,
        endpoint_id: ep.id,
        hits: Arc::new(AtomicU32::new(0)),
    })
}

/// A raw TCP endpoint answering the n-th connection with `responses[n]` (last one repeats).
async fn scripted_endpoint(responses: Vec<&'static str>) -> (SocketAddr, Arc<AtomicU32>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let n = hits.fetch_add(1, Ordering::SeqCst) as usize;
            let reply = responses[n.min(responses.len() - 1)];
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (addr, counter)
}

#[tokio::test]
async fn one_total_deadline_bounds_retries_against_a_silent_endpoint() {
    let addr = stalling_endpoint(false).await;
    let Some(h) = harness_at(addr, Some(Duration::from_millis(400))).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    // Three per-request timeouts would take ~30s; the single deadline must cap it well below.
    let started = Instant::now();
    h.sender.dispatch(h.wallet_id, &event()).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "deadline not applied"
    );
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "failed");
    assert_eq!(d.response_code, None);
}

#[tokio::test]
async fn one_total_deadline_bounds_a_slow_response_body() {
    let addr = stalling_endpoint(true).await;
    let Some(h) = harness_at(addr, Some(Duration::from_millis(400))).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let started = Instant::now();
    h.sender.dispatch(h.wallet_id, &event()).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "body read not bounded"
    );
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "failed");
    assert!(d.attempts >= 1);
}

#[tokio::test]
async fn retry_after_seconds_delays_the_retry_before_success() {
    let (addr, _) = scripted_endpoint(vec![
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ])
    .await;
    let Some(h) = harness_at(addr, None).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let started = Instant::now();
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 1);
    assert!(started.elapsed() >= Duration::from_secs(1), "hint ignored");
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "delivered");
    assert_eq!(d.attempts, 2);
}

#[tokio::test]
async fn malformed_retry_after_falls_back_to_normal_backoff() {
    let (addr, _) = scripted_endpoint(vec![
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: soon\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ])
    .await;
    let Some(h) = harness_at(addr, None).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let started = Instant::now();
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 1);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "fallback too slow"
    );
    assert_eq!(only_delivery(&h).await.status, "delivered");
}

#[tokio::test]
async fn a_deleted_endpoint_gets_no_dispatch_after_deletion() {
    let (addr, hits) = scripted_endpoint(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ])
    .await;
    let Some(h) = harness_at(addr, None).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    h.store.delete_webhook(h.endpoint_id).await.unwrap();
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_queued_retry_is_not_sent_once_the_endpoint_is_deleted() {
    // The 503 asks for a 1s wait; the endpoint is soft-deleted during that wait.
    let (addr, hits) = scripted_endpoint(vec![
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ])
    .await;
    let Some(h) = harness_at(addr, None).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let store = h.store.clone();
    let endpoint_id = h.endpoint_id;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        store.delete_webhook(endpoint_id).await.unwrap();
    });
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "retry sent after deletion");
    // The historical row is kept, not removed by the deletion.
    let d = only_delivery(&h).await;
    assert_eq!(d.status, "failed");
}

/// Every attempt's `(signature header, raw body bytes)` as the sink received them.
type Attempts = Vec<(Option<String>, Vec<u8>)>;

#[derive(Clone, Default)]
struct Capture {
    seen: Arc<Mutex<Attempts>>,
}

/// Records each attempt; fails the first two so the sender retries, then accepts.
async fn capture_hit(State(c): State<Capture>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let signature = headers
        .get(sign::SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut seen = c.seen.lock().unwrap();
    seen.push((signature, body.to_vec()));
    if seen.len() < 3 {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    }
}

#[tokio::test]
async fn every_retry_resends_the_exact_bytes_that_were_signed() {
    let capture = Capture::default();
    let app = Router::new()
        .route("/hook", post(capture_hit))
        .with_state(capture.clone());
    let Some(h) = serve_and_register(app, Arc::new(AtomicU32::new(0))).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    assert_eq!(h.sender.dispatch(h.wallet_id, &event()).await, 1);

    let seen = capture.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "two retries before the accepted attempt");
    let first_body = &seen[0].1;
    for (signature, body) in &seen {
        assert_eq!(body, first_body, "each retry must resend identical bytes");
        let signature = signature.as_deref().expect("signature header is sent");
        assert!(
            sign::verify(b"dispatch-secret", body, signature),
            "signature must verify over the bytes actually transmitted"
        );
    }
    let json: serde_json::Value = serde_json::from_slice(first_body).unwrap();
    assert_eq!(json["event"], "deposit.created");
}

#[tokio::test]
async fn ping_makes_one_attempt_and_is_recorded_as_failed_not_dead() {
    let Some(h) = harness(vec![(StatusCode::INTERNAL_SERVER_ERROR, "down".into())]).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let ep = h.store.get_webhook_endpoint(h.endpoint_id).await.unwrap();
    let result = h.sender.send_ping(&ep).await;
    assert_eq!(result.status, "failed");
    assert_eq!(result.attempts, 1);
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);
    let d = only_delivery(&h).await;
    assert_eq!(Some(d.id), result.delivery_id);
    assert_eq!(d.event_type, "ping");
    // A failing ping must never count toward auto-disable.
    let ep = h.store.get_webhook_endpoint(h.endpoint_id).await.unwrap();
    assert_eq!(ep.consecutive_dead_deliveries, 0);
}

#[tokio::test]
async fn redeliver_reuses_the_original_data_with_a_new_body() {
    let Some(h) = harness(vec![
        (StatusCode::BAD_REQUEST, "nope".into()),
        (StatusCode::OK, "ok".into()),
    ])
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    h.sender.dispatch(h.wallet_id, &event()).await;
    let original = only_delivery(&h).await;
    assert_eq!(original.status, "dead");

    let ep = h.store.get_webhook_endpoint(h.endpoint_id).await.unwrap();
    let result = h.sender.redeliver(&ep, &original).await;
    assert!(result.is_delivered());

    let replay = h
        .store
        .get_webhook_delivery(h.endpoint_id, result.delivery_id.unwrap())
        .await
        .unwrap();
    assert_eq!(replay.event_type, original.event_type);
    assert_eq!(replay.payload["data"], original.payload["data"]);
    assert_eq!(
        replay.payload["redelivery_of"],
        serde_json::json!(original.id)
    );
    assert_ne!(replay.payload, original.payload);
}

#[tokio::test]
async fn endpoint_is_auto_disabled_after_the_configured_dead_streak() {
    let Some(h) = harness(vec![(StatusCode::BAD_REQUEST, "nope".into())]).await else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    let sender = h.sender.clone().with_auto_disable_after(Some(2));

    sender.dispatch(h.wallet_id, &event()).await;
    let ep = h.store.get_webhook_endpoint(h.endpoint_id).await.unwrap();
    assert!(ep.active && ep.auto_disabled_at.is_none());

    sender.dispatch(h.wallet_id, &event()).await;
    let ep = h.store.get_webhook_endpoint(h.endpoint_id).await.unwrap();
    assert!(!ep.active);
    assert!(ep.auto_disabled_at.is_some());
    assert_eq!(ep.consecutive_dead_deliveries, 2);

    let dead = h
        .store
        .list_webhook_deliveries_with_status(h.endpoint_id, "dead", 10)
        .await
        .unwrap();
    assert_eq!(dead.len(), 2);
}

#[tokio::test]
async fn a_successful_delivery_resets_the_dead_streak() {
    let Some(h) = harness(vec![
        (StatusCode::BAD_REQUEST, "nope".into()),
        (StatusCode::OK, "ok".into()),
    ])
    .await
    else {
        eprintln!("SKIPPED: set DATABASE_URL");
        return;
    };
    h.sender.dispatch(h.wallet_id, &event()).await;
    h.sender.dispatch(h.wallet_id, &event()).await;
    let ep = h.store.get_webhook_endpoint(h.endpoint_id).await.unwrap();
    assert_eq!(ep.consecutive_dead_deliveries, 0);
}
