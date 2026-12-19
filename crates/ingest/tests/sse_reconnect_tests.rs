//! Deterministic SSE reconnect tests against a scripted Horizon `/operations` stream (issue #842).
//!
//! Each connection to the mock pops the next scripted reply, so disconnects, replays and failed
//! connects happen at exact points with no timing dependence and no live network. These cover the
//! client half of the reconnect contract in `src/stream.rs`: a clean close ends the stream, a torn
//! event is never yielded, the resume cursor is the last delivered paging token, and connect
//! failures feed the circuit breaker.
//!
//! Cursor persistence, dedup and shutdown run through `Ingestor`/`Supervisor` and need Postgres,
//! so they stay in the DB-backed suites (`resume_replay_tests.rs`, `supervisor_*_tests.rs`).

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use octo_ingest::horizon::{
    HorizonError, HorizonPayments, PaymentRecord, PaymentStream, TransactionRecord,
};
use octo_resilience::{CircuitBreaker, RetryPolicy};
use serde::Deserialize;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ACCOUNT: &str = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";

/// One scripted reply to a single stream connection.
#[derive(Clone)]
enum Script {
    /// 200 with this SSE body; the connection closes when the body ends.
    Stream(String),
    /// A non-2xx reply.
    Status(StatusCode),
}

#[derive(Clone, Default)]
struct ScriptedHorizon {
    scripts: Arc<Mutex<VecDeque<Script>>>,
    /// The `cursor` query parameter seen on each connection, in order.
    cursors: Arc<Mutex<Vec<String>>>,
}

#[derive(Deserialize)]
struct StreamQuery {
    cursor: Option<String>,
}

async fn stream_handler(
    Query(q): Query<StreamQuery>,
    State(horizon): State<ScriptedHorizon>,
) -> Response {
    horizon.cursors.lock().unwrap().push(q.cursor.unwrap_or_default());
    let next = horizon.scripts.lock().unwrap().pop_front();
    match next {
        Some(Script::Stream(body)) => Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from(body))
            .unwrap(),
        Some(Script::Status(code)) => code.into_response(),
        // An unscripted connect is a test bug; fail loudly rather than hang.
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Start the scripted Horizon on a random local port and return its base URL and state.
async fn start_scripted_horizon(scripts: Vec<Script>) -> (String, ScriptedHorizon) {
    let horizon = ScriptedHorizon {
        scripts: Arc::new(Mutex::new(scripts.into())),
        cursors: Arc::default(),
    };
    let app = Router::new()
        .route("/accounts/:account/operations", get(stream_handler))
        .with_state(horizon.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted Horizon");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("scripted Horizon serve");
    });
    (format!("http://{addr}"), horizon)
}

fn make_record(id: &str) -> PaymentRecord {
    PaymentRecord {
        id: id.to_string(),
        paging_token: id.to_string(),
        kind: "payment".into(),
        transaction_hash: Some(format!("hash-{id}")),
        transaction_successful: true,
        from: Some("Gsender".into()),
        to: Some(ACCOUNT.into()),
        to_muxed: None,
        to_muxed_id: None,
        asset_type: Some("native".into()),
        asset_code: None,
        asset_issuer: None,
        amount: Some("1.0000000".into()),
        starting_balance: None,
        balance_id: None,
        claimant: None,
        transaction: Some(TransactionRecord {
            memo_type: None,
            memo: None,
            ledger: Some(42),
        }),
    }
}

/// One complete SSE event carrying `rec`.
fn event(rec: &PaymentRecord) -> String {
    format!("data: {}\n\n", serde_json::to_string(rec).unwrap())
}

fn expect_stream(result: Result<PaymentStream, HorizonError>) -> PaymentStream {
    match result {
        Ok(stream) => stream,
        Err(e) => panic!("expected an open stream, got {e:?}"),
    }
}

/// Read until the stream closes, returning the delivered record ids in order.
async fn drain(stream: &mut PaymentStream) -> Vec<String> {
    let mut ids = Vec::new();
    while let Some(rec) = stream.next_record().await.expect("record decodes") {
        ids.push(rec.id);
    }
    ids
}

// ---------------------------------------------------------------------------
// Disconnect: a clean close is end-of-stream, not an error.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn stream_delivers_records_in_order_then_reports_clean_close() {
    let (url, horizon) = start_scripted_horizon(vec![Script::Stream(format!(
        "{}{}",
        event(&make_record("r1")),
        event(&make_record("r2"))
    ))])
    .await;
    let client = HorizonPayments::new(url);

    let mut stream = expect_stream(client.open_payment_stream(ACCOUNT, "100").await);
    assert_eq!(drain(&mut stream).await, ["r1", "r2"]);
    assert!(
        matches!(stream.next_record().await, Ok(None)),
        "a closed stream must keep reporting end-of-stream"
    );
    assert_eq!(*horizon.cursors.lock().unwrap(), ["100"]);
}

// ---------------------------------------------------------------------------
// Replay: a reconnect resumes from the last delivered paging token, not the start.
// The mock serves whatever is scripted, so this asserts the cursor the client sends.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn reconnect_resumes_from_last_delivered_paging_token() {
    let (url, horizon) = start_scripted_horizon(vec![
        Script::Stream(format!("{}{}", event(&make_record("r1")), event(&make_record("r2")))),
        Script::Stream(event(&make_record("r3"))),
    ])
    .await;
    let client = HorizonPayments::new(url);

    let mut first = expect_stream(client.open_payment_stream(ACCOUNT, "0").await);
    let delivered = drain(&mut first).await;
    assert_eq!(delivered, ["r1", "r2"]);

    let resume_from = delivered.last().unwrap();
    let mut second = expect_stream(client.open_payment_stream(ACCOUNT, resume_from).await);
    assert_eq!(drain(&mut second).await, ["r3"]);

    assert_eq!(*horizon.cursors.lock().unwrap(), ["0", "r2"]);
}

// ---------------------------------------------------------------------------
// Disconnect mid-event: a torn event at close is dropped, never yielded as a partial record.
// The caller's cursor stays at r1, so r2 is redelivered on the next connection.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn torn_event_at_disconnect_is_never_yielded() {
    let full_r1 = event(&make_record("r1"));
    let torn_r2 = event(&make_record("r2"))[..40].to_string();
    let (url, _horizon) =
        start_scripted_horizon(vec![Script::Stream(format!("{full_r1}{torn_r2}"))]).await;
    let client = HorizonPayments::new(url);

    let mut stream = expect_stream(client.open_payment_stream(ACCOUNT, "0").await);
    assert_eq!(drain(&mut stream).await, ["r1"]);
}

// ---------------------------------------------------------------------------
// Duplicate delivery: the stream passes repeats through unchanged. Dedup happens in
// `Ingestor::process` on (tx hash, operation index), so the transport must not swallow them.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn duplicate_delivery_is_passed_through_for_idempotent_processing() {
    let dup = event(&make_record("r1"));
    let (url, _horizon) =
        start_scripted_horizon(vec![Script::Stream(format!("{dup}{dup}"))]).await;
    let client = HorizonPayments::new(url);

    let mut stream = expect_stream(client.open_payment_stream(ACCOUNT, "0").await);
    assert_eq!(drain(&mut stream).await, ["r1", "r1"]);
}

// ---------------------------------------------------------------------------
// Connect failure: a 503 is a failed connect, and the caller's next attempt succeeds.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn connect_503_is_reported_and_next_attempt_succeeds() {
    let (url, horizon) = start_scripted_horizon(vec![
        Script::Status(StatusCode::SERVICE_UNAVAILABLE),
        Script::Stream(event(&make_record("r1"))),
    ])
    .await;
    let client = HorizonPayments::new(url);

    let first = client.open_payment_stream(ACCOUNT, "0").await;
    assert!(
        matches!(first, Err(HorizonError::Request)),
        "503 on connect must map to Request, got {:?}",
        first.err()
    );

    let mut stream = expect_stream(client.open_payment_stream(ACCOUNT, "0").await);
    assert_eq!(drain(&mut stream).await, ["r1"]);
    assert_eq!(horizon.cursors.lock().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// Reconnect storm guard: once the breaker opens, reconnects are refused without touching Horizon.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn open_breaker_refuses_reconnects_without_contacting_horizon() {
    let (url, horizon) = start_scripted_horizon(vec![
        Script::Status(StatusCode::SERVICE_UNAVAILABLE),
        Script::Stream(event(&make_record("r1"))),
    ])
    .await;
    let client = HorizonPayments::with_resilience(
        url,
        RetryPolicy::default(),
        CircuitBreaker::new(1, Duration::from_secs(60)),
    );

    assert!(matches!(
        client.open_payment_stream(ACCOUNT, "0").await,
        Err(HorizonError::Request)
    ));
    assert!(matches!(
        client.open_payment_stream(ACCOUNT, "0").await,
        Err(HorizonError::CircuitOpen)
    ));
    assert_eq!(
        horizon.cursors.lock().unwrap().len(),
        1,
        "an open breaker must not send a second connect to Horizon"
    );
}
