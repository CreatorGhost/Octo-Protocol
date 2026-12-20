//! Multi-page tests for `GET /v1/wallets/:id/transactions.csv`.
//!
//! The export reads history in keyset batches of 500 rows (see `transactions_csv.rs`), so these
//! tests seed more than one batch and check: ordering and completeness across pages, formula
//! neutralisation on every page, bounded chunk sizes, behaviour when data changes mid-export, and
//! that a failure after the first batch aborts the stream instead of ending it cleanly.
//!
//! Require a running Postgres; skipped (and passing) when `DATABASE_URL` is not set.

mod common;

use axum::http::StatusCode;
use axum::{body::Body, http::Request};
use futures_util::StreamExt;
use octo_api::{build_router, AppState};
use octo_store::Store;
use octo_wallet_core::StellarNetwork;
use std::collections::HashSet;
use std::sync::Once;
use tower::ServiceExt;

/// Must match `BATCH_SIZE` in `crates/api/src/routes/transactions_csv.rs`.
const PAGE: usize = 500;

static LOAD_ENV: Once = Once::new();

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

async fn test_state() -> Option<AppState> {
    let url = database_url()?;
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    Some(AppState::new(
        store,
        [42u8; 32],
        StellarNetwork::Testnet,
        "https://horizon-testnet.stellar.org".into(),
        None,
        octo_email::EmailSender::new_captured(),
    ))
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("json")
}

async fn new_user_with_wallet(app: &axum::Router, state: &AppState) -> (String, String) {
    let email = format!("u-{}@octo.test", uuid::Uuid::new_v4().simple());
    let token = common::signup_and_verify(app, state, &email).await;
    let kp = stellar_base::crypto::DalekKeyPair::random().unwrap();
    let body = common::wallet_body(app, &token, &kp).await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/wallets")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let wallet_id = body_json(resp).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    (token, wallet_id)
}

/// Insert `count` confirmed deposits, `n = 1..=count`, where row `n` was created `n` seconds ago
/// (so `n = 1` is the newest). The free-text `reference` mixes formula starters and quoting cases.
async fn seed(state: &AppState, wallet_id: &str, count: i32) {
    let wallet: uuid::Uuid = wallet_id.parse().unwrap();
    sqlx::query(
        "INSERT INTO transactions \
            (wallet_id, direction, asset_code, amount_stroops, status, reference, created_at) \
         SELECT $1, 'deposit', 'native', n::bigint, 'confirmed', \
                CASE WHEN n % 7 = 0 THEN '=1+1' \
                     WHEN n % 11 = 0 THEN '@SUM(A1)' \
                     WHEN n % 13 = 0 THEN '-5' \
                     WHEN n % 17 = 0 THEN '+9' \
                     WHEN n % 19 = 0 THEN 'x,\"y\"' \
                     ELSE 'ref-' || n END, \
                now() - (n * interval '1 second') \
         FROM generate_series(1, $2) AS n",
    )
    .bind(wallet)
    .bind(count)
    .execute(state.store().pool())
    .await
    .expect("seed transactions");
}

/// What `reference` the export should show for row `n` (mirrors the CASE in `seed`).
fn expected_reference(n: i64) -> String {
    if n % 7 == 0 {
        "'=1+1".into()
    } else if n % 11 == 0 {
        "'@SUM(A1)".into()
    } else if n % 13 == 0 {
        "'-5".into()
    } else if n % 17 == 0 {
        "'+9".into()
    } else if n % 19 == 0 {
        "x,\"y\"".into()
    } else {
        format!("ref-{n}")
    }
}

fn export_request(wallet_id: &str, token: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("/v1/wallets/{wallet_id}/transactions.csv"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

/// Minimal RFC 4180 parser: quoted cells, doubled quotes, CRLF records.
fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cell.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cell.push(c);
            }
        } else {
            match c {
                '"' => quoted = true,
                ',' => row.push(std::mem::take(&mut cell)),
                '\r' => {}
                '\n' => {
                    row.push(std::mem::take(&mut cell));
                    rows.push(std::mem::take(&mut row));
                }
                _ => cell.push(c),
            }
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

/// Fetch the whole export; returns the parsed records (without the header row).
async fn export_records(app: &axum::Router, wallet_id: &str, token: &str) -> Vec<Vec<String>> {
    let resp = app
        .clone()
        .oneshot(export_request(wallet_id, token))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 << 20)
        .await
        .expect("export body");
    let mut rows = parse_csv(std::str::from_utf8(&bytes).expect("utf-8"));
    assert_eq!(rows.remove(0)[0], "id", "first record is the header");
    rows
}

#[tokio::test]
async fn a_multi_page_export_is_complete_ordered_and_free_of_duplicates() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    let total = 1250; // 500 + 500 + 250: three batches, the last one partial
    seed(&state, &wallet_id, total).await;

    let records = export_records(&app, &wallet_id, &token).await;

    assert_eq!(records.len(), total as usize, "every row exactly once");
    let ids: HashSet<&str> = records.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(ids.len(), records.len(), "no row repeated across page boundaries");
    let times: Vec<chrono::DateTime<chrono::FixedOffset>> = records
        .iter()
        .map(|r| chrono::DateTime::parse_from_rfc3339(&r[1]).expect("rfc3339"))
        .collect();
    assert!(
        times.windows(2).all(|w| w[0] > w[1]),
        "rows must be newest-first with no gap or reordering at page boundaries"
    );
    // `amount_stroops` was seeded as n, so it also pins the exact sequence 1..=total.
    let amounts: Vec<i64> = records.iter().map(|r| r[6].parse().unwrap()).collect();
    assert_eq!(amounts, (1..=i64::from(total)).collect::<Vec<_>>());
}

#[tokio::test]
async fn page_size_boundaries_do_not_lose_or_add_rows() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    for count in [PAGE - 1, PAGE, PAGE + 1, 2 * PAGE] {
        let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
        seed(&state, &wallet_id, count as i32).await;

        let records = export_records(&app, &wallet_id, &token).await;

        assert_eq!(records.len(), count, "{count} rows seeded");
        let ids: HashSet<&str> = records.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(ids.len(), count, "{count} rows seeded: duplicates");
    }
}

#[tokio::test]
async fn formula_cells_are_neutralised_on_every_page() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 1100).await;

    let records = export_records(&app, &wallet_id, &token).await;

    assert_eq!(records.len(), 1100);
    for record in &records {
        let n: i64 = record[6].parse().unwrap();
        let reference = &record[14];
        assert_eq!(reference, &expected_reference(n), "row {n}");
        assert!(
            !reference.starts_with(['=', '+', '-', '@', '\t', '\r']),
            "row {n} would execute as a formula: {reference:?}"
        );
    }
    // Rows on the second and third pages were exercised, not just the first.
    assert!(records[PAGE..].iter().any(|r| r[14].starts_with("'=")));
    assert!(records[2 * PAGE..].iter().any(|r| r[14].starts_with('\'')));
}

#[tokio::test]
async fn chunks_are_bounded_by_the_page_size() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 1250).await;

    let resp = app
        .clone()
        .oneshot(export_request(&wallet_id, &token))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/csv; charset=utf-8");
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let mut stream = resp.into_body().into_data_stream();
    let mut chunk_rows = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.expect("no failure expected");
        let text = std::str::from_utf8(&chunk).unwrap().to_string();
        chunk_rows.push(parse_csv(&text).len());
    }

    // Header chunk (1 record), then 500 + 500 + 250 data records.
    assert_eq!(chunk_rows, vec![1, PAGE, PAGE, 250]);
}

#[tokio::test]
async fn rows_added_mid_export_never_duplicate_or_drop_existing_rows() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 1250).await;
    let original: HashSet<String> = {
        let wallet: uuid::Uuid = wallet_id.parse().unwrap();
        sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM transactions WHERE wallet_id = $1")
            .bind(wallet)
            .fetch_all(state.store().pool())
            .await
            .unwrap()
            .into_iter()
            .map(|id| id.to_string())
            .collect()
    };

    let resp = app
        .clone()
        .oneshot(export_request(&wallet_id, &token))
        .await
        .unwrap();
    let mut stream = resp.into_body().into_data_stream();
    let mut text = String::new();
    // Header + first page.
    for _ in 0..2 {
        text.push_str(std::str::from_utf8(&stream.next().await.unwrap().unwrap()).unwrap());
    }
    // 100 rows newer than anything already exported arrive while the client is still reading.
    let wallet: uuid::Uuid = wallet_id.parse().unwrap();
    sqlx::query(
        "INSERT INTO transactions (wallet_id, direction, asset_code, amount_stroops, status, created_at) \
         SELECT $1, 'deposit', 'native', 1000000 + n, 'confirmed', now() + (n * interval '1 second') \
         FROM generate_series(1, 100) AS n",
    )
    .bind(wallet)
    .execute(state.store().pool())
    .await
    .unwrap();
    while let Some(chunk) = stream.next().await {
        text.push_str(std::str::from_utf8(&chunk.expect("chunk")).unwrap());
    }

    let mut rows = parse_csv(&text);
    rows.remove(0);
    let exported: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
    let unique: HashSet<&str> = exported.iter().copied().collect();
    assert_eq!(unique.len(), exported.len(), "no duplicates after concurrent inserts");
    assert!(
        original.iter().all(|id| unique.contains(id.as_str())),
        "every row that existed when the export started is present"
    );
    assert!(
        rows.iter().all(|r| r[6].parse::<i64>().unwrap() < 1_000_000),
        "rows newer than the export's position must not appear out of order"
    );
}

#[tokio::test]
async fn a_row_removed_from_a_later_page_mid_export_leaves_the_rest_intact() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 1250).await;

    let resp = app
        .clone()
        .oneshot(export_request(&wallet_id, &token))
        .await
        .unwrap();
    let mut stream = resp.into_body().into_data_stream();
    let mut text = String::new();
    for _ in 0..2 {
        text.push_str(std::str::from_utf8(&stream.next().await.unwrap().unwrap()).unwrap());
    }
    // Row n = 900 lives on the second page, which has not been read yet. (Not a page's last
    // row, so it is never the keyset cursor.)
    let wallet: uuid::Uuid = wallet_id.parse().unwrap();
    sqlx::query("DELETE FROM transactions WHERE wallet_id = $1 AND amount_stroops = 900")
        .bind(wallet)
        .execute(state.store().pool())
        .await
        .unwrap();
    while let Some(chunk) = stream.next().await {
        text.push_str(std::str::from_utf8(&chunk.expect("chunk")).unwrap());
    }

    let mut rows = parse_csv(&text);
    rows.remove(0);
    assert_eq!(rows.len(), 1249);
    let amounts: Vec<i64> = rows.iter().map(|r| r[6].parse().unwrap()).collect();
    assert!(!amounts.contains(&900));
    assert!(amounts.windows(2).all(|w| w[0] < w[1]), "order preserved, no repeats");
}

#[tokio::test]
async fn a_failure_after_the_first_page_aborts_the_stream_instead_of_ending_it_cleanly() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 1250).await;

    let resp = app
        .clone()
        .oneshot(export_request(&wallet_id, &token))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "headers are sent before any batch is read");
    let mut stream = resp.into_body().into_data_stream();
    let header = stream.next().await.unwrap().expect("header chunk");
    assert!(std::str::from_utf8(&header).unwrap().starts_with("id,created_at"));
    let first_page = stream.next().await.unwrap().expect("first page");
    assert_eq!(parse_csv(std::str::from_utf8(&first_page).unwrap()).len(), PAGE);

    // The database goes away before the second batch is read.
    state.store().pool().close().await;

    let failure = stream.next().await.expect("the stream must report the failure");
    assert!(failure.is_err(), "a late failure must surface as a body error");
    assert!(
        stream.next().await.is_none(),
        "nothing may follow the error, so no truncated export can look complete"
    );
}

#[tokio::test]
async fn a_late_failure_never_exposes_a_partial_row() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 1250).await;

    let resp = app
        .clone()
        .oneshot(export_request(&wallet_id, &token))
        .await
        .unwrap();
    let mut stream = resp.into_body().into_data_stream();
    let mut received = String::new();
    for _ in 0..2 {
        received.push_str(std::str::from_utf8(&stream.next().await.unwrap().unwrap()).unwrap());
    }
    state.store().pool().close().await;
    while let Some(chunk) = stream.next().await {
        if let Ok(chunk) = chunk {
            received.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    }

    assert!(received.ends_with("\r\n"), "only whole CRLF-terminated records are delivered");
    let rows = parse_csv(&received);
    assert_eq!(rows.len(), 1 + PAGE, "header plus exactly the one completed batch");
    assert!(rows.iter().all(|r| r.len() == 15), "every delivered record is complete");
}

#[tokio::test]
async fn an_unauthenticated_export_is_rejected_before_any_data_is_streamed() {
    let Some(state) = test_state().await else {
        eprintln!("SKIPPED: set DATABASE_URL to run integration tests");
        return;
    };
    let app = build_router(state.clone());
    let (_token, wallet_id) = new_user_with_wallet(&app, &state).await;
    seed(&state, &wallet_id, 10).await;

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/wallets/{wallet_id}/transactions.csv"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
