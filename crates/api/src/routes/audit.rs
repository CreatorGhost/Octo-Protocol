use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::state::AppState;

/// Maximum length of a caller-supplied audit search term.
pub const MAX_AUDIT_SEARCH_TERM_LEN: usize = 128;
/// Maximum number of audit records returned per page.
pub const MAX_AUDIT_PAGE_SIZE: u32 = 100;
/// Default number of audit records returned per page.
pub const DEFAULT_AUDIT_PAGE_SIZE: u32 = 20;

#[derive(Debug, Deserialize)]
pub struct AuditSearchQuery {
    pub q: Option<String>,
    pub action: Option<String>,
    pub actor: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub page: Option<u32>,
    pub page_size: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct AuditSearchResponse {
    pub items: Vec<AuditRecord>,
    pub page: u32,
    pub page_size: u32,
    pub total: u64,
}

#[derive(Debug, Serialize)]
pub struct AuditRecord {
    pub id: String,
    pub action: String,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct AuditSearchError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl AuditSearchError {
    fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for AuditSearchError {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": self.code,
                "message": self.message,
            })),
        )
            .into_response()
    }
}

/// Validated, bounded audit search parameters ready for the store.
#[derive(Debug, Clone)]
pub struct ValidatedAuditSearch {
    pub q: Option<String>,
    pub action: Option<String>,
    pub actor: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub page: u32,
    pub page_size: u32,
}

fn validate_term(field: &'static str, value: Option<String>) -> Result<Option<String>, AuditSearchError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_AUDIT_SEARCH_TERM_LEN {
        return Err(AuditSearchError::bad_request(
            "audit_search_term_too_long",
            format!(
                "{field} must be at most {MAX_AUDIT_SEARCH_TERM_LEN} characters"
            ),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(AuditSearchError::bad_request(
            "audit_search_term_invalid_characters",
            format!("{field} contains unsupported control characters"),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_date(field: &'static str, value: Option<String>) -> Result<Option<DateTime<Utc>>, AuditSearchError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(|_| {
            AuditSearchError::bad_request(
                "audit_search_invalid_date",
                format!("{field} must be a valid RFC 3339 timestamp"),
            )
        })
}

/// Validate and bound caller-supplied audit search filters before any store call.
pub fn validate_audit_search(query: AuditSearchQuery) -> Result<ValidatedAuditSearch, AuditSearchError> {
    let q = validate_term("q", query.q)?;
    let action = validate_term("action", query.action)?;
    let actor = validate_term("actor", query.actor)?;
    let from = parse_date("from", query.from)?;
    let to = parse_date("to", query.to)?;

    if let (Some(from), Some(to)) = (from, to) {
        if from > to {
            return Err(AuditSearchError::bad_request(
                "audit_search_invalid_date_range",
                "from must not be later than to",
            ));
        }
    }

    let page = query.page.unwrap_or(1);
    if page == 0 {
        return Err(AuditSearchError::bad_request(
            "audit_search_invalid_page",
            "page must be greater than or equal to 1",
        ));
    }

    let page_size = query.page_size.unwrap_or(DEFAULT_AUDIT_PAGE_SIZE);
    if page_size == 0 || page_size > MAX_AUDIT_PAGE_SIZE {
        return Err(AuditSearchError::bad_request(
            "audit_search_invalid_page_size",
            format!("page_size must be between 1 and {MAX_AUDIT_PAGE_SIZE}"),
        ));
    }

    Ok(ValidatedAuditSearch {
        q,
        action,
        actor,
        from,
        to,
        page,
        page_size,
    })
}

pub async fn search_audit(
    State(state): State<AppState>,
    Query(query): Query<AuditSearchQuery>,
) -> Result<Json<AuditSearchResponse>, AuditSearchError> {
    let params = validate_audit_search(query)?;
    let result = state
        .audit_store
        .search(params)
        .await
        .map_err(|_| AuditSearchError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "audit_search_failed",
            message: "failed to search audit records".to_string(),
        })?;
    Ok(Json(result))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/audit", get(search_audit))
}
