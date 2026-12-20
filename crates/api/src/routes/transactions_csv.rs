//! `GET /v1/wallets/:id/transactions.csv` — streamed accounting export of transaction history.
//!
//! Rows are fetched in keyset batches of [`BATCH_SIZE`] and written as they are read, so memory
//! stays bounded by one batch however large the history is, and no database connection is held
//! between batches (a slow client can't pin a pool connection). Text cells are neutralised
//! against spreadsheet formula injection before RFC 4180 quoting.

use crate::auth::authorize_wallet;
use crate::error::{ApiError, ApiResult};
use crate::routes::wallets::TransactionFilterParams;
use crate::state::AppState;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use octo_store::{Store, StoreError, Transaction, TransactionFilter};
use std::future::Future;
use uuid::Uuid;

/// Rows per database round-trip; also the upper bound on rows held in memory at once.
const BATCH_SIZE: i64 = 500;

const HEADER_ROW: &str = "id,created_at,direction,status,asset_code,asset_issuer,amount_stroops,\
source_account,destination_account,stellar_tx_hash,operation_index,ledger,memo_id,address_id,\
reference\r\n";

/// `GET /v1/wallets/:id/transactions.csv` — same auth and filters as the JSON history endpoint.
pub async fn export_transactions_csv(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Query(f): Query<TransactionFilterParams>,
) -> ApiResult<Response> {
    // Identical authorization to `list_transactions` (login owner or read-scoped API key).
    authorize_wallet(&headers, &state, id).await?;
    let _ = state.store().get_wallet(id).await?;
    // Pin the export to rows created before now, so inserts made while it streams stay out of it.
    let filter = pin_to_snapshot(f.validate()?, Utc::now());

    // Exports scan the whole history, so cap how often one wallet can start them.
    if !state
        .rate_limiter()
        .check(
            &format!("csv_export:{id}"),
            "csv_export",
            crate::rate_limit::CSV_EXPORT_LIMIT,
            crate::rate_limit::CSV_EXPORT_WINDOW,
        )
        .await
    {
        return Err(ApiError::TooManyRequests(
            "too many exports — wait a minute and try again".into(),
        ));
    }

    let store = state.store().clone();
    let page = move |before: Option<Uuid>| {
        let store = store.clone();
        let filter = filter.clone();
        async move {
            store
                .list_transactions_page(id, &filter, BATCH_SIZE, before)
                .await
        }
    };
    let body = Body::from_stream(csv_stream(id, page));
    let mut resp = body.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    // The wallet id is a UUID, so the filename needs no escaping.
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename=\"transactions-{id}.csv\""
    )) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    // Financial records must not linger in shared or browser caches.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Cap the exclusive upper bound at `as_of`, so the export is a fixed set however long it streams.
fn pin_to_snapshot(mut filter: TransactionFilter, as_of: DateTime<Utc>) -> TransactionFilter {
    filter.to = Some(filter.to.map_or(as_of, |to| to.min(as_of)));
    filter
}

/// Where the export is: header not yet sent, mid-history after a cursor, or finished.
enum Cursor {
    Start,
    After(Option<Uuid>),
    Done,
}

/// Lazily yield the header then one CSV chunk per batch; only polled as the client reads.
///
/// `page` fetches one keyset batch given the cursor (`None` = first batch).
fn csv_stream<F, Fut>(
    wallet_id: Uuid,
    mut page: F,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>>
where
    F: FnMut(Option<Uuid>) -> Fut,
    Fut: Future<Output = Result<Vec<Transaction>, StoreError>>,
{
    futures_util::stream::unfold(Cursor::Start, move |cursor| {
        // Start the fetch here, not inside the future, so `page` is never borrowed across an await.
        let fetch = match cursor {
            Cursor::After(before) => Some(page(before)),
            Cursor::Start | Cursor::Done => None,
        };
        async move {
            let Some(fetch) = fetch else {
                return match cursor {
                    Cursor::Start => {
                        let header = Bytes::from_static(HEADER_ROW.as_bytes());
                        Some((Ok(header), Cursor::After(None)))
                    }
                    _ => None,
                };
            };
            let rows = match fetch.await {
                Ok(rows) => rows,
                // Headers are already sent: abort the body so the client sees a broken download,
                // never a silently truncated file that looks complete.
                Err(e) => {
                    tracing::warn!(wallet = %wallet_id, error = ?e, "csv export batch failed");
                    let err = std::io::Error::other("export aborted");
                    return Some((Err(err), Cursor::Done));
                }
            };
            let last = rows.last()?.id;
            let next = if (rows.len() as i64) < BATCH_SIZE {
                Cursor::Done
            } else {
                Cursor::After(Some(last))
            };
            let mut chunk = String::with_capacity(rows.len() * 256);
            for tx in &rows {
                write_row(&mut chunk, tx);
            }
            Some((Ok(Bytes::from(chunk)), next))
        }
    })
}

/// Append one transaction as a CSV record (CRLF-terminated, RFC 4180).
fn write_row(out: &mut String, tx: &Transaction) {
    let num = |n: Option<i64>| n.map(|v| v.to_string()).unwrap_or_default();
    let cells = [
        tx.id.to_string(),
        tx.created_at.to_rfc3339(),
        text_cell(&tx.direction),
        text_cell(&tx.status),
        text_cell(&tx.asset_code),
        text_cell(tx.asset_issuer.as_deref().unwrap_or("")),
        tx.amount_stroops.to_string(),
        text_cell(tx.source_account.as_deref().unwrap_or("")),
        text_cell(tx.destination_account.as_deref().unwrap_or("")),
        text_cell(tx.stellar_tx_hash.as_deref().unwrap_or("")),
        num(tx.operation_index.map(i64::from)),
        num(tx.ledger),
        num(tx.memo_id),
        tx.address_id.map(|a| a.to_string()).unwrap_or_default(),
        text_cell(tx.reference.as_deref().unwrap_or("")),
    ];
    out.push_str(&cells.join(","));
    out.push_str("\r\n");
}

/// Neutralise formula injection, then quote if the value needs it.
///
/// A text cell whose first non-whitespace, non-control character is `=`, `+`, `-` or `@` (or
/// that starts with tab / carriage return, which some spreadsheets strip before evaluating) is
/// prefixed with `'` so it is shown as text and never executed. Only free-text columns go
/// through here; numeric columns are written as numbers.
pub(crate) fn text_cell(value: &str) -> String {
    let visible = value.trim_start_matches(|c: char| c.is_whitespace() || c.is_control());
    let starts_with_formula = matches!(visible.chars().next(), Some('=' | '+' | '-' | '@'));
    let starts_with_control = matches!(value.chars().next(), Some('\t' | '\r'));
    let neutralised = if starts_with_formula || starts_with_control {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if neutralised.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralised.replace('"', "\"\""))
    } else {
        neutralised
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_prefixes_are_escaped() {
        for raw in ["=HYPERLINK(\"x\")", "+1+1", "-2+3", "@SUM(A1)", "\tcmd", "\rcmd"] {
            let cell = text_cell(raw);
            let unquoted = cell.trim_start_matches('"');
            assert!(unquoted.starts_with('\''), "{raw:?} was not neutralised: {cell}");
        }
    }

    #[test]
    fn formula_prefixes_after_leading_control_whitespace_are_escaped() {
        for raw in [" =cmd", "  +1", "\u{1}=cmd", " \t-2+3", "\n@SUM(A1)", "\u{0}\u{7}@x"] {
            let cell = text_cell(raw);
            let unquoted = cell.trim_start_matches('"');
            assert!(unquoted.starts_with('\''), "{raw:?} was not neutralised: {cell}");
        }
    }

    #[test]
    fn export_is_pinned_to_request_time() {
        let now = Utc::now();
        let later = now + chrono::Duration::seconds(60);
        let earlier = now - chrono::Duration::seconds(60);

        let open = pin_to_snapshot(TransactionFilter::default(), now);
        assert_eq!(open.to, Some(now));

        let beyond = TransactionFilter { to: Some(later), ..Default::default() };
        assert_eq!(pin_to_snapshot(beyond, now).to, Some(now));

        let before = TransactionFilter { to: Some(earlier), ..Default::default() };
        assert_eq!(pin_to_snapshot(before, now).to, Some(earlier));
    }

    #[test]
    fn plain_values_pass_through() {
        assert_eq!(text_cell("USDC"), "USDC");
        assert_eq!(text_cell(""), "");
        assert_eq!(text_cell("  USDC"), "  USDC");
        assert_eq!(text_cell("   "), "   ");
    }

    #[test]
    fn delimiters_and_quotes_are_quoted() {
        assert_eq!(text_cell("a,b"), "\"a,b\"");
        assert_eq!(text_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(text_cell("=a,b"), "\"'=a,b\"");
    }

    fn sample_tx() -> Transaction {
        Transaction {
            id: Uuid::new_v4(),
            wallet_id: Uuid::nil(),
            address_id: None,
            direction: "deposit".into(),
            asset_code: "XLM".into(),
            asset_issuer: None,
            amount_stroops: 1,
            source_account: None,
            destination_account: None,
            stellar_tx_hash: None,
            operation_index: None,
            horizon_op_id: None,
            ledger: None,
            memo_id: None,
            status: "confirmed".into(),
            reference: None,
            metadata: serde_json::Value::Null,
            created_at: chrono::Utc::now(),
        }
    }

    /// Drain the stream into its items.
    async fn collect(
        stream: impl futures_util::Stream<Item = Result<Bytes, std::io::Error>>,
    ) -> Vec<Result<Bytes, std::io::Error>> {
        futures_util::StreamExt::collect(stream).await
    }

    #[tokio::test]
    async fn empty_history_is_header_only() {
        let items = collect(csv_stream(Uuid::nil(), |_| async { Ok(Vec::new()) })).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].as_ref().unwrap(), HEADER_ROW.as_bytes());
    }

    #[tokio::test]
    async fn short_final_batch_completes_successfully() {
        let items = collect(csv_stream(Uuid::nil(), |_| async { Ok(vec![sample_tx()]) })).await;
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(Result::is_ok));
    }

    #[tokio::test]
    async fn first_batch_failure_aborts_after_header() {
        let items = collect(csv_stream(Uuid::nil(), |_| async {
            Err::<Vec<Transaction>, _>(StoreError::NotFound)
        }))
        .await;
        assert_eq!(items.len(), 2);
        assert!(items[0].is_ok());
        assert!(items[1].is_err(), "a failed batch must surface as an error, not success");
    }

    #[tokio::test]
    async fn late_batch_failure_is_not_reported_as_complete() {
        // First batch is full, so the stream must continue; the second fetch fails.
        let mut calls = 0;
        let page = move |_: Option<Uuid>| {
            calls += 1;
            let call = calls;
            async move {
                if call == 1 {
                    Ok((0..BATCH_SIZE).map(|_| sample_tx()).collect::<Vec<Transaction>>())
                } else {
                    Err(StoreError::NotFound)
                }
            }
        };
        let items = collect(csv_stream(Uuid::nil(), page)).await;
        assert_eq!(items.len(), 3, "header, one full chunk, then the error");
        assert!(items[1].is_ok());
        assert!(items[2].is_err());
    }
}
