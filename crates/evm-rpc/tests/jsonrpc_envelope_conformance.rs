//! Malformed JSON-RPC 2.0 envelope conformance cases.
//!
//! A hostile or buggy RPC endpoint controls every byte of the response envelope, so the client must
//! turn each deviation into a typed error — never a success, never a panic. Cases covered:
//!
//! * mismatched / null / missing response ids,
//! * missing or conflicting `result` / `error` members,
//! * invalid `result` types and malformed quantities,
//! * non-object bodies (empty, truncated, array, scalar, over-nested),
//! * HTTP 503 throttling (retry, circuit breaker, JSON-RPC body on a 503),
//! * response-size bounds at, below and above the configured cap.
//!
//! Assertions use `is_err()` where the exact error variant is an implementation detail, and a
//! precise match where the variant is part of the documented contract.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use octo_evm_rpc::{EvmRpcClient, EvmRpcError, RetryPolicy, RpcConfig};

// ---------------------------------------------------------------------------
// Harness (same shape as `evm_rpc_mock_tests.rs`)
// ---------------------------------------------------------------------------

type Handler = Arc<dyn Fn(usize, Value) -> MockResponse + Send + Sync>;

struct MockServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Value>>>,
    _handle: tokio::task::JoinHandle<()>,
}

impl MockServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(usize, Value) -> MockResponse + Send + Sync + 'static,
    {
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = (hits.clone(), requests.clone(), Arc::new(handler) as Handler);

        let app = Router::new()
            .route(
                "/",
                post(
                    |State((hits, requests, handler)): State<(
                        Arc<AtomicUsize>,
                        Arc<Mutex<Vec<Value>>>,
                        Handler,
                    )>,
                     body: String| async move {
                        let n = hits.fetch_add(1, Ordering::SeqCst);
                        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                        requests.lock().unwrap().push(parsed.clone());
                        handler(n, parsed).into_response()
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        MockServer {
            addr,
            hits,
            requests,
            _handle: handle,
        }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }
}

struct MockResponse {
    status: StatusCode,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl MockResponse {
    fn raw(status: StatusCode, body: impl Into<Vec<u8>>) -> Self {
        MockResponse {
            status,
            body: body.into(),
            headers: vec![("content-type".into(), "application/json".into())],
        }
    }

    fn json(value: Value) -> Self {
        Self::raw(StatusCode::OK, serde_json::to_vec(&value).unwrap())
    }

    fn status(status: StatusCode) -> Self {
        MockResponse {
            status,
            body: b"service unavailable".to_vec(),
            headers: vec![],
        }
    }

    fn into_response(self) -> Response {
        let mut builder = Response::builder().status(self.status);
        for (k, v) in self.headers {
            builder = builder.header(k, v);
        }
        builder.body(Body::from(self.body)).unwrap()
    }
}

fn test_config(url: String) -> RpcConfig {
    RpcConfig {
        url,
        chain_id: 1,
        request_timeout: Duration::from_secs(5),
        max_response_bytes: 1024 * 1024,
        retry: RetryPolicy {
            max_attempts: 1,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..Default::default()
        },
        failure_threshold: 3,
        circuit_reset_timeout: Duration::from_millis(200),
    }
}

/// The id the client put on the request, so well-formed replies can echo it.
fn request_id(req: &Value) -> Value {
    req.get("id").cloned().unwrap_or(Value::Null)
}

fn reply(req: &Value, result: Value) -> MockResponse {
    MockResponse::json(json!({ "jsonrpc": "2.0", "id": request_id(req), "result": result }))
}

/// Run one `eth_blockNumber` call against a server that always answers with `handler`; the
/// parsed quantity is returned in decimal so assertions do not depend on the integer type.
async fn block_number_with<F>(handler: F) -> Result<String, EvmRpcError>
where
    F: Fn(usize, Value) -> MockResponse + Send + Sync + 'static,
{
    let server = MockServer::start(handler).await;
    let client = EvmRpcClient::new(test_config(server.url())).unwrap();
    client.eth_block_number().await.map(|n| n.to_string())
}

// ---------------------------------------------------------------------------
// Sanity: a conformant envelope succeeds, and the request envelope is conformant
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conformant_envelope_is_accepted() {
    let block = block_number_with(|_n, req| reply(&req, json!("0x10"))).await.unwrap();

    assert_eq!(block, "16");
}

#[tokio::test]
async fn request_envelope_is_jsonrpc_2_with_a_fresh_id_per_call() {
    let server = MockServer::start(|_n, req| reply(&req, json!("0x1"))).await;
    let client = EvmRpcClient::new(test_config(server.url())).unwrap();

    client.eth_block_number().await.unwrap();
    client.eth_block_number().await.unwrap();

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request["jsonrpc"], "2.0");
        assert_eq!(request["method"], "eth_blockNumber");
        assert!(request["params"].is_array(), "params must be an array");
        assert!(request["id"].is_u64(), "id must be a number");
    }
    assert_ne!(requests[0]["id"], requests[1]["id"], "ids must not repeat across calls");
}

// ---------------------------------------------------------------------------
// Mismatched ids
// ---------------------------------------------------------------------------

#[tokio::test]
async fn response_with_a_mismatched_id_is_rejected() {
    let result = block_number_with(|_n, req| {
        let wrong = request_id(&req).as_u64().unwrap_or(0) + 1_000;
        MockResponse::json(json!({ "jsonrpc": "2.0", "id": wrong, "result": "0x10" }))
    })
    .await;

    assert!(result.is_err(), "a reply to a different request must not be accepted");
}

#[tokio::test]
async fn success_response_with_a_null_id_is_rejected() {
    let result = block_number_with(|_n, _req| {
        MockResponse::json(json!({ "jsonrpc": "2.0", "id": null, "result": "0x10" }))
    })
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn success_response_with_a_string_id_is_rejected() {
    let result = block_number_with(|_n, req| {
        let id = request_id(&req).as_u64().unwrap_or(0).to_string();
        MockResponse::json(json!({ "jsonrpc": "2.0", "id": id, "result": "0x10" }))
    })
    .await;

    assert!(result.is_err(), "a stringified id is a different id");
}

#[tokio::test]
async fn success_response_with_no_id_member_is_rejected() {
    let result =
        block_number_with(|_n, _req| MockResponse::json(json!({ "jsonrpc": "2.0", "result": "0x10" })))
            .await;

    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// Missing and conflicting members
// ---------------------------------------------------------------------------

#[tokio::test]
async fn response_with_neither_result_nor_error_is_rejected() {
    let result = block_number_with(|_n, req| {
        MockResponse::json(json!({ "jsonrpc": "2.0", "id": request_id(&req) }))
    })
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn response_with_a_null_result_is_rejected() {
    let result = block_number_with(|_n, req| reply(&req, Value::Null)).await;

    assert!(result.is_err(), "`result: null` carries no block number");
}

#[tokio::test]
async fn response_with_both_result_and_error_is_never_treated_as_success() {
    let result = block_number_with(|_n, req| {
        MockResponse::json(json!({
            "jsonrpc": "2.0",
            "id": request_id(&req),
            "result": "0x10",
            "error": { "code": -32000, "message": "conflicting members" }
        }))
    })
    .await;

    assert!(result.is_err(), "result and error are mutually exclusive");
}

#[tokio::test]
async fn http_200_error_object_without_a_message_is_rejected_not_defaulted() {
    let result = block_number_with(|_n, req| {
        MockResponse::json(json!({
            "jsonrpc": "2.0",
            "id": request_id(&req),
            "error": { "code": -32000 }
        }))
    })
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn http_200_error_object_with_a_non_numeric_code_is_rejected() {
    let result = block_number_with(|_n, req| {
        MockResponse::json(json!({
            "jsonrpc": "2.0",
            "id": request_id(&req),
            "error": { "code": "-32000", "message": "boom" }
        }))
    })
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn well_formed_error_object_stays_a_typed_jsonrpc_error() {
    let err = block_number_with(|_n, req| {
        MockResponse::json(json!({
            "jsonrpc": "2.0",
            "id": request_id(&req),
            "error": { "code": -32601, "message": "method not found" }
        }))
    })
    .await
    .unwrap_err();

    match err {
        EvmRpcError::JsonRpc { code, message } => {
            assert_eq!(code, -32601);
            assert_eq!(message, "method not found");
        }
        other => panic!("expected JsonRpc, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Invalid result types and quantities
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_string_results_are_rejected_for_a_quantity_method() {
    for bad in [json!(true), json!([]), json!({}), json!(["0x10"]), json!({"number": "0x10"})] {
        let label = bad.to_string();
        let result = block_number_with(move |_n, req| reply(&req, bad.clone())).await;

        assert!(result.is_err(), "result {label} must be rejected");
    }
}

#[tokio::test]
async fn malformed_quantities_are_rejected() {
    for bad in [
        "", "0x", "10", "0xzz", "0x 10", " 0x10", "0x10 ", "0x-1", "-0x1", "0x1.0", "0xg",
    ] {
        let result = block_number_with(move |_n, req| reply(&req, json!(bad))).await;

        assert!(result.is_err(), "quantity {bad:?} must be rejected");
    }
}

#[tokio::test]
async fn quantity_wider_than_256_bits_is_rejected_and_the_maximum_is_accepted() {
    let max = format!("0x{}", "f".repeat(64));
    let overflow = format!("0x1{}", "0".repeat(64));

    let accepted = block_number_with(move |_n, req| reply(&req, json!(max))).await;
    let rejected = block_number_with(move |_n, req| reply(&req, json!(overflow))).await;

    assert!(accepted.is_ok(), "2^256 - 1 fits in a U256");
    assert!(rejected.is_err(), "2^256 must overflow, not wrap");
}

#[tokio::test]
async fn zero_and_maximum_u64_quantities_round_trip() {
    let zero = block_number_with(|_n, req| reply(&req, json!("0x0"))).await.unwrap();
    let max_u64 = block_number_with(|_n, req| reply(&req, json!("0xffffffffffffffff")))
        .await
        .unwrap();

    assert_eq!(zero, "0");
    assert_eq!(max_u64, u64::MAX.to_string());
}

// ---------------------------------------------------------------------------
// Non-object and malformed bodies
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_object_bodies_are_rejected() {
    let nested_open = "[".repeat(10_000);
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        ("empty body", Vec::new()),
        ("whitespace only", b"   \n".to_vec()),
        ("not json", b"<html>502</html>".to_vec()),
        ("truncated object", br#"{"jsonrpc":"2.0","id":1,"result":"0x1"#.to_vec()),
        ("batch array", br#"[{"jsonrpc":"2.0","id":1,"result":"0x1"}]"#.to_vec()),
        ("empty array", b"[]".to_vec()),
        ("bare string", br#""0x1""#.to_vec()),
        ("bare number", b"1".to_vec()),
        ("null", b"null".to_vec()),
        ("over-nested", nested_open.into_bytes()),
    ];

    for (label, body) in bodies {
        let result =
            block_number_with(move |_n, _req| MockResponse::raw(StatusCode::OK, body.clone())).await;

        assert!(result.is_err(), "{label} must be rejected");
    }
}

#[tokio::test]
async fn invalid_utf8_body_is_rejected() {
    let result = block_number_with(|_n, _req| {
        MockResponse::raw(StatusCode::OK, vec![0xff, 0xfe, 0xfd, b'{', b'}'])
    })
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn duplicate_result_members_never_yield_a_silent_success_for_a_bad_value() {
    // serde_json keeps the last duplicate; the *last* value here is malformed.
    let body = br#"{"jsonrpc":"2.0","id":1,"result":"0x10","result":"0xzz"}"#.to_vec();

    let result =
        block_number_with(move |_n, _req| MockResponse::raw(StatusCode::OK, body.clone())).await;

    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// 503 throttling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_503_with_retry_after_is_retried_for_reads_and_then_succeeds() {
    let server = MockServer::start(|n, req| {
        if n < 2 {
            let mut resp = MockResponse::status(StatusCode::SERVICE_UNAVAILABLE);
            resp.headers.push(("retry-after".into(), "1".into()));
            resp
        } else {
            reply(&req, json!("0x7"))
        }
    })
    .await;
    let mut cfg = test_config(server.url());
    cfg.retry.max_attempts = 3;
    let client = EvmRpcClient::new(cfg).unwrap();

    let block = client.eth_block_number().await.unwrap();

    assert_eq!(block, 7u64.into());
    assert_eq!(server.hits(), 3, "two throttled attempts, then success");
}

#[tokio::test]
async fn persistent_http_503_is_a_typed_error_after_the_retry_budget() {
    let server = MockServer::start(|_n, _req| MockResponse::status(StatusCode::SERVICE_UNAVAILABLE)).await;
    let mut cfg = test_config(server.url());
    cfg.retry.max_attempts = 2;
    let client = EvmRpcClient::new(cfg).unwrap();

    let err = client.eth_block_number().await.unwrap_err();

    assert!(
        matches!(err, EvmRpcError::Transport { .. } | EvmRpcError::RateLimited { .. }),
        "expected a transient-class error, got {err:?}"
    );
    assert!(server.hits() >= 2, "the retry budget must be spent before giving up");
}

#[tokio::test]
async fn http_503_never_leaks_the_endpoint_url_into_the_error() {
    let server = MockServer::start(|_n, _req| MockResponse::status(StatusCode::SERVICE_UNAVAILABLE)).await;
    let url = server.url();
    let client = EvmRpcClient::new(test_config(url.clone())).unwrap();

    let err = client.eth_block_number().await.unwrap_err();

    let rendered = format!("{err} {err:?}");
    assert!(!rendered.contains(&url), "error must not echo the RPC URL: {rendered}");
    assert!(!format!("{client:?}").contains(&url), "Debug must redact the RPC URL");
}

#[tokio::test]
async fn consecutive_http_503s_open_the_circuit_and_stop_hitting_the_server() {
    let server = MockServer::start(|_n, _req| MockResponse::status(StatusCode::SERVICE_UNAVAILABLE)).await;
    let mut cfg = test_config(server.url());
    cfg.failure_threshold = 3;
    let client = EvmRpcClient::new(cfg).unwrap();

    for _ in 0..3 {
        let _ = client.eth_block_number().await;
    }
    let err = client.eth_block_number().await.unwrap_err();

    assert!(matches!(err, EvmRpcError::CircuitOpen), "expected CircuitOpen, got {err:?}");
    assert_eq!(server.hits(), 3, "an open circuit must short-circuit the fourth call");
}

#[tokio::test]
async fn http_503_is_never_retried_for_submits() {
    let server = MockServer::start(|_n, _req| MockResponse::status(StatusCode::SERVICE_UNAVAILABLE)).await;
    let mut cfg = test_config(server.url());
    cfg.retry.max_attempts = 5;
    let client = EvmRpcClient::new(cfg).unwrap();

    let result = client.eth_send_raw_transaction("0xdeadbeef").await;

    assert!(result.is_err());
    assert_eq!(server.hits(), 1, "a retried submit could double-spend");
}

#[tokio::test]
async fn jsonrpc_error_body_on_a_503_is_preserved_as_a_typed_error() {
    let server = MockServer::start(|_n, req| {
        MockResponse::raw(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": request_id(&req),
                "error": { "code": -32000, "message": "upstream overloaded" }
            }))
            .unwrap(),
        )
    })
    .await;
    let client = EvmRpcClient::new(test_config(server.url())).unwrap();

    let result = client.eth_block_number().await;

    assert!(result.is_err(), "a 503 is never a success, whatever the body says");
}

// ---------------------------------------------------------------------------
// Response bounds
// ---------------------------------------------------------------------------

/// A valid envelope for `eth_blockNumber` padded with trailing whitespace to exactly `len` bytes.
fn envelope_of_exact_len(req: &Value, len: usize) -> Vec<u8> {
    let mut body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": request_id(req),
        "result": "0x10"
    }))
    .unwrap();
    assert!(body.len() <= len, "cap too small for the base envelope");
    body.resize(len, b' ');
    body
}

#[tokio::test]
async fn body_exactly_at_the_cap_is_accepted() {
    let cap = 4 * 1024;
    let server =
        MockServer::start(move |_n, req| MockResponse::raw(StatusCode::OK, envelope_of_exact_len(&req, cap)))
            .await;
    let mut cfg = test_config(server.url());
    cfg.max_response_bytes = cap;
    let client = EvmRpcClient::new(cfg).unwrap();

    let block = client.eth_block_number().await.unwrap();

    assert_eq!(block, 16u64.into());
}

#[tokio::test]
async fn body_one_byte_over_the_cap_is_rejected() {
    let cap = 4 * 1024;
    let server = MockServer::start(move |_n, req| {
        MockResponse::raw(StatusCode::OK, envelope_of_exact_len(&req, cap + 1))
    })
    .await;
    let mut cfg = test_config(server.url());
    cfg.max_response_bytes = cap;
    let client = EvmRpcClient::new(cfg).unwrap();

    let result = client.eth_block_number().await;

    assert!(result.is_err(), "cap + 1 bytes must not be buffered");
}

#[tokio::test]
async fn oversized_error_body_on_a_non_2xx_status_is_also_bounded() {
    let cap = 4 * 1024;
    let server = MockServer::start(move |_n, _req| {
        MockResponse::raw(StatusCode::BAD_GATEWAY, vec![b'x'; cap * 64])
    })
    .await;
    let mut cfg = test_config(server.url());
    cfg.max_response_bytes = cap;
    let client = EvmRpcClient::new(cfg).unwrap();

    let result = client.eth_block_number().await;

    assert!(result.is_err());
}

#[tokio::test]
async fn an_oversized_response_does_not_poison_the_next_call() {
    let cap = 4 * 1024;
    let server = MockServer::start(move |n, req| {
        if n == 0 {
            MockResponse::raw(StatusCode::OK, envelope_of_exact_len(&req, cap * 4))
        } else {
            reply(&req, json!("0x2a"))
        }
    })
    .await;
    let mut cfg = test_config(server.url());
    cfg.max_response_bytes = cap;
    cfg.failure_threshold = 10;
    let client = EvmRpcClient::new(cfg).unwrap();

    assert!(client.eth_block_number().await.is_err());
    let next = client.eth_block_number().await.unwrap();

    assert_eq!(next, 42u64.into());
}
