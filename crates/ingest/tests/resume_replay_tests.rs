//! Integration tests for the cursor-resume contract documented in crates/ingest/src/lib.rs.
//!
//! Covers two scenarios beyond the single-record idempotency test already in process_tests.rs:
//!
//! 1. **Crash-resume**: process a full page of N records via `poll_once`, then call `poll_once`
//!    again (simulating a restart where the cursor has already advanced to the last record). The
//!    second call must record zero new deposits and must not regress the cursor.
//!
//! 2. **Out-of-order page replay**: process the same N records twice via `Ingestor::process` but
//!    in reversed order the second time (simulating Horizon re-delivering records around a
//!    ledger-close boundary). Every record must deduplicate correctly regardless of order.
//!
//! Requires Postgres via `DATABASE_URL` (from .env). Skips gracefully if absent.

use axum::extract::{Query, State};
use axum::routing::get;
use axum::Router;
use octo_ingest::horizon::{PaymentRecord, TransactionRecord};
use octo_ingest::{Ingestor, Processed};
use octo_store::Store;
use serde::Deserialize;
use std::sync::{Arc, Mutex, Once};
use uuid::Uuid;

static LOAD_ENV: Once = Once::new();

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

const BASE: &str = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";

/// Build a trivial payment record directed at BASE. `id` should already be unique per test run
/// (e.g. include a fresh UUID) — the global `(stellar_tx_hash, operation_index)` unique
/// constraint means a hardcoded hash silently no-ops via `record_deposit`'s benign-conflict path
/// on any rerun against a non-wiped DB, rather than erroring loudly.
fn make_record(label: &str) -> PaymentRecord {
    // `process` decodes this id as a real Horizon TOID and skips anything implausible, so the
    // fixture has to produce one. Deriving it from `label` keeps a given label mapped to a
    // stable record (these tests replay the same record repeatedly), while the caller's
    // per-run suffix in `label` keeps separate runs from colliding on the dedup key.
    let hash = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        label.hash(&mut hasher);
        hasher.finish()
    };
    // Well under the decoder's plausibility ceiling; 20-bit tx order; 1-based op order.
    let ledger = (hash % 300_000_000) + 1;
    let tx_order = ((hash >> 32) & 0xF_FFFF).max(1);
    let toid = ((ledger << 32) | (tx_order << 12) | 1).to_string();

    PaymentRecord {
        id: toid.clone(),
        paging_token: toid,
        kind: "payment".into(),
        transaction_hash: Some(format!("hash-{label}")),
        transaction_successful: true,
        from: Some("Gsender".into()),
        to: Some(BASE.into()),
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
            // Must match the TOID's ledger, or `process` rejects the record as inconsistent.
            ledger: Some(ledger as i64),
        }),
    }
}

// ---------------------------------------------------------------------------
// Shared state for the mock Horizon
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockState {
    /// The records to return for the initial (cursor-less) request.
    records: Vec<PaymentRecord>,
    /// After the first page is consumed (cursor == last paging_token) return empty.
    last_cursor: String,
    /// How many times the payments endpoint was called.
    call_count: Arc<Mutex<usize>>,
    /// Optional second page served once the cursor reaches `last_cursor`.
    /// When `Some`, the mock returns these records instead of an empty page.
    second_page: Option<Vec<PaymentRecord>>,
    /// When true, the request that would serve `second_page` fails with 503 exactly once.
    fail_second_page_once: bool,
    /// Set once the injected 503 has been served, so the retry succeeds.
    failed_once: Arc<Mutex<bool>>,
}

#[derive(Deserialize)]
struct PaymentsQuery {
    cursor: Option<String>,
}

/// Axum handler for `/accounts/:account/operations?...`
async fn mock_payments_handler(
    Query(q): Query<PaymentsQuery>,
    State(state): State<MockState>,
) -> axum::response::Response<axum::body::Body> {
    *state.call_count.lock().unwrap() += 1;

    // When the cursor has already passed our last record, serve the second page (if any)
    // or an empty page.
    let records = if q.cursor.as_deref() == Some(&state.last_cursor) {
        match &state.second_page {
            Some(page) => {
                if state.fail_second_page_once {
                    let mut failed = state.failed_once.lock().unwrap();
                    if !*failed {
                        *failed = true;
                        return axum::response::Response::builder()
                            .status(503)
                            .header("content-type", "application/json")
                            .body(axum::body::Body::from(
                                serde_json::json!({ "error": "service unavailable" }).to_string(),
                            ))
                            .unwrap();
                    }
                }
                page.clone()
            }
            None => vec![],
        }
    } else {
        state.records.clone()
    };

    let body = serde_json::json!({
        "_embedded": { "records": records }
    });

    axum::response::Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

/// Spin up a mock Horizon and return its base URL plus shared call-count.
async fn start_mock_horizon(state: MockState) -> (String, Arc<Mutex<usize>>) {
    let call_count = state.call_count.clone();
    let app = Router::new()
        .route("/accounts/:account/operations", get(mock_payments_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock Horizon");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock Horizon serve");
    });

    (format!("http://{addr}"), call_count)
}

/// Create an isolated wallet + ingestor backed by the provided Horizon URL.
async fn setup_with_horizon(db_url: &str, horizon_url: &str) -> Option<(Store, Ingestor, Uuid)> {
    let store = Store::connect(db_url).await.expect("connect");
    store.migrate().await.expect("migrate");

    let run_id = Uuid::new_v4().simple().to_string();
    let wallet = store
        .create_wallet(octo_store::NewWallet {
            network: "testnet",
            stellar_account_g: &format!("{BASE}-resume-{run_id}"),
            sealed_ciphertext: b"ct",
            sealed_nonce: b"nonce",
            sealed_salt: b"salt",
            sealed_scheme: 1, // octo_crypto::SCHEME_V1
            label: None,
            user_id: None,
            description: None,
        })
        .await
        .expect("create wallet");

    let ingestor = Ingestor::new(store.clone(), horizon_url, wallet.id, BASE.to_string());
    Some((store, ingestor, wallet.id))
}

// ---------------------------------------------------------------------------
// Test 1: crash-resume — a second poll_once after the cursor has advanced
//         must record zero new deposits.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn resumed_poll_after_full_page_processes_nothing_new() {
    let Some(db_url) = database_url() else {
        eprintln!("SKIPPED: set DATABASE_URL to run cursor-resume tests");
        return;
    };

    // Build a page of 3 records.
    let run_id = Uuid::new_v4().simple().to_string();
    let records: Vec<PaymentRecord> = (1..=3)
        .map(|i| make_record(&format!("op-resume-{run_id}-{i}")))
        .collect();
    let last_cursor = records.last().unwrap().paging_token.clone();

    let mock_state = MockState {
        records: records.clone(),
        last_cursor: last_cursor.clone(),
        call_count: Arc::new(Mutex::new(0)),
        second_page: None,
        fail_second_page_once: false,
        failed_once: Arc::new(Mutex::new(false)),
    };
    let (horizon_url, call_count) = start_mock_horizon(mock_state).await;

    let Some((store, ingestor, wallet_id)) = setup_with_horizon(&db_url, &horizon_url).await else {
        return;
    };

    // First poll: processes all 3 records and advances cursor to last_cursor.
    let n = ingestor.poll_once(10).await.expect("first poll_once");
    assert_eq!(n, 3, "first poll should process all 3 records");

    let tx_count_after_first = store
        .list_transactions(wallet_id, 100, None)
        .await
        .unwrap()
        .len();
    assert_eq!(tx_count_after_first, 3);

    // Verify cursor was advanced to the last record's paging token.
    let cursor = store.get_cursor(wallet_id).await.unwrap();
    assert_eq!(
        cursor.as_deref(),
        Some(last_cursor.as_str()),
        "cursor must point at last record"
    );

    // Second poll: same mock returns empty page (cursor == last_cursor).
    // This simulates resuming after a crash — no records should be re-recorded.
    let n2 = ingestor.poll_once(10).await.expect("second poll_once");
    assert_eq!(n2, 0, "resumed poll must process zero new records");

    let tx_count_after_second = store
        .list_transactions(wallet_id, 100, None)
        .await
        .unwrap()
        .len();
    assert_eq!(
        tx_count_after_second, 3,
        "no new deposits must be recorded on cursor-resume"
    );

    // Cursor must not have regressed.
    let cursor_after = store.get_cursor(wallet_id).await.unwrap();
    assert_eq!(
        cursor_after.as_deref(),
        Some(last_cursor.as_str()),
        "cursor must not regress after a resumed empty poll"
    );

    // The mock was called at least twice (initial + resume).
    assert!(
        *call_count.lock().unwrap() >= 2,
        "mock Horizon should have been called at least twice"
    );
}

// ---------------------------------------------------------------------------
// Test 2: out-of-order replay — same records re-processed in reversed order
//         must all deduplicate correctly, no extra deposits.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn replayed_page_out_of_original_order_still_dedupes_correctly() {
    let Some(db_url) = database_url() else {
        eprintln!("SKIPPED: set DATABASE_URL to run cursor-resume tests");
        return;
    };

    // We only need Ingestor::process here, not poll_once, so no mock Horizon needed.
    let store = Store::connect(&db_url).await.expect("connect");
    store.migrate().await.expect("migrate");

    let run_id = Uuid::new_v4().simple().to_string();
    let wallet = store
        .create_wallet(octo_store::NewWallet {
            network: "testnet",
            stellar_account_g: &format!("{BASE}-reorder-{run_id}"),
            sealed_ciphertext: b"ct",
            sealed_nonce: b"nonce",
            sealed_salt: b"salt",
            sealed_scheme: 1, // octo_crypto::SCHEME_V1
            label: None,
            user_id: None,
            description: None,
        })
        .await
        .expect("create wallet");

    let ingestor = Ingestor::new(store.clone(), "http://unused", wallet.id, BASE.to_string());

    // Build a page of 5 records in ascending order.
    let records: Vec<PaymentRecord> = (1..=5)
        .map(|i| make_record(&format!("op-reorder-{run_id}-{i}")))
        .collect();

    // First pass: process all 5 in original ascending order.
    for rec in &records {
        let outcome = ingestor.process(rec).await.expect("process");
        assert!(
            matches!(outcome, Processed::Recorded { .. }),
            "first-pass record should be Recorded, got {outcome:?}"
        );
    }

    let tx_count_after_first = store
        .list_transactions(wallet.id, 100, None)
        .await
        .unwrap()
        .len();
    assert_eq!(
        tx_count_after_first, 5,
        "all 5 records should be stored after first pass"
    );

    // Second pass: replay in reversed (out-of-order) sequence.
    let reversed: Vec<&PaymentRecord> = records.iter().rev().collect();
    for rec in reversed {
        let outcome = ingestor.process(rec).await.expect("process (replay)");
        assert_eq!(
            outcome,
            Processed::Duplicate,
            "re-delivered record {} must be a no-op duplicate, got {outcome:?}",
            rec.id
        );
    }

    // No additional deposits must have been recorded.
    let tx_count_after_second = store
        .list_transactions(wallet.id, 100, None)
        .await
        .unwrap()
        .len();
    assert_eq!(
        tx_count_after_second, 5,
        "out-of-order replay must not create any new deposit rows"
    );
}

// ---------------------------------------------------------------------------
// Test 3: Horizon outage mid-page — a 503 after page 1 must leave the cursor at
//         the last successfully processed record, and the next poll_once must
//         resume from there with no gaps and no duplicates.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn horizon_503_mid_page_resumes_without_gaps_or_duplicates() {
    let Some(db_url) = database_url() else {
        eprintln!("SKIPPED: set DATABASE_URL to run cursor-resume tests");
        return;
    };

    let run_id = Uuid::new_v4().simple().to_string();

    // Page 1: two records. Page 2: two more records.
    let page1: Vec<PaymentRecord> = (1..=2)
        .map(|i| make_record(&format!("op-outage-{run_id}-p1-{i}")))
        .collect();
    let page2: Vec<PaymentRecord> = (3..=4)
        .map(|i| make_record(&format!("op-outage-{run_id}-p2-{i}")))
        .collect();
    let page1_last_cursor = page1.last().unwrap().paging_token.clone();

    let mock_state = MockState {
        records: page1.clone(),
        last_cursor: page1_last_cursor.clone(),
        call_count: Arc::new(Mutex::new(0)),
        second_page: Some(page2.clone()),
        fail_second_page_once: true,
        failed_once: Arc::new(Mutex::new(false)),
    };
    let (horizon_url, _call_count) = start_mock_horizon(mock_state).await;

    let Some((store, ingestor, wallet_id)) = setup_with_horizon(&db_url, &horizon_url).await else {
        return;
    };

    // First poll: page 1 is served, then the follow-up request for page 2 gets a 503.
    // poll_once must surface the error rather than silently swallowing it.
    let first = ingestor.poll_once(10).await;
    assert!(
        first.is_err(),
        "poll_once must error when Horizon returns 503 mid-page, got {first:?}"
    );

    // Page 1's records must already be persisted and the cursor must point at the
    // last record of page 1, so the retry resumes exactly there.
    let after_failure = store
        .list_transactions(wallet_id, 100, None)
        .await
        .unwrap();
    assert_eq!(
        after_failure.len(),
        page1.len(),
        "page 1 deposits must be persisted before the failure surfaces"
    );
    let cursor_after_failure = store.get_cursor(wallet_id).await.unwrap();
    assert_eq!(
        cursor_after_failure.as_deref(),
        Some(page1_last_cursor.as_str()),
        "cursor must point at the last successfully processed record of page 1"
    );

    // Second poll: the mock now serves page 2, so the ingestor resumes from the
    // page-1 cursor and picks up exactly the remaining records.
    let n2 = ingestor
        .poll_once(10)
        .await
        .expect("resumed poll_once after 503");
    assert_eq!(
        n2,
        page2.len(),
        "resumed poll must process exactly the remaining page-2 records"
    );

    // Union of persisted deposits must equal the expected set across both pages.
    let txs = store.list_transactions(wallet_id, 100, None).await.unwrap();
    let expected: Vec<String> = page1
        .iter()
        .chain(page2.iter())
        .map(|r| r.transaction_hash.clone().unwrap())
        .collect();
    let mut actual: Vec<String> = txs.iter().map(|t| t.tx_hash.clone()).collect();
    actual.sort();
    let mut expected_sorted = expected.clone();
    expected_sorted.sort();
    assert_eq!(
        actual, expected_sorted,
        "union of deposits must equal the expected set across both pages"
    );
    assert_eq!(
        txs.len(),
        page1.len() + page2.len(),
        "no gaps: every record from both pages must be persisted"
    );

    // No duplicates: (stellar_tx_hash, operation_index) must be unique.
    let mut keys: Vec<(String, i32)> = txs
        .iter()
        .map(|t| (t.tx_hash.clone(), t.operation_index))
        .collect();
    let total = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(
        keys.len(),
        total,
        "no duplicates: (stellar_tx_hash, operation_index) must be unique"
    );
}
