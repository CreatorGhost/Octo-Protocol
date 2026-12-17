//! API error type and the standard JSON response envelope.
//!
//! Every response (success or error) is `{ statusCode, message, data }`; errors add a stable
//! machine-readable `code` (see [`ERROR_CODES`]). Errors never leak internal detail (DB messages,
//! key material, stack traces) — they map to coarse, safe messages.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::json;

/// The uniform API result type.
pub type ApiResult<T> = Result<T, ApiError>;

/// Maximum length (in bytes) of a caller-supplied request ID that is echoed back and recorded in
/// tracing fields. Longer values are truncated to this bound; values containing control
/// characters or other unsafe bytes are rejected and replaced with a generated ID.
pub const MAX_REQUEST_ID_LEN: usize = 128;

/// Normalize a caller-supplied request ID once at the HTTP boundary.
///
/// Returns `Some(id)` when the value is a safe, bounded identifier: non-empty, at most
/// [`MAX_REQUEST_ID_LEN`] bytes, and composed only of visible ASCII characters (no control
/// characters, whitespace, or non-ASCII bytes). Returns `None` for ambiguous or unsafe values so
/// the caller can fall back to a generated ID. The returned value is the single normalized form
/// used for both the response echo and tracing fields.
pub fn sanitize_request_id(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_REQUEST_ID_LEN {
        return None;
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(raw.to_owned())
}

/// Errors that map to HTTP responses.
#[derive(Debug)]
pub enum ApiError {
    /// 400 — the request was malformed (bad address, bad network, etc.).
    BadRequest(String),
    /// 401 — missing or invalid authentication.
    Unauthorized,
    /// 403 — the request is valid but the server refuses to act on it (e.g. sponsorship disabled).
    Forbidden(String),
    /// 404 — resource not found.
    NotFound,
    /// 409 — conflict (e.g. duplicate idempotency key / already exists).
    Conflict,
    /// 409 — a conflict with a specific, actionable message for the client.
    ConflictWith(String),
    /// 410 — the endpoint was removed (custodial signing paths, post non-custodial cutover).
    Gone(String),
    /// 429 — a rate limit or budget would be exceeded. Carries the remaining window (seconds),
    /// emitted as a `Retry-After` header.
    TooManyRequests {
        message: String,
        retry_after_secs: u64,
    },
    /// 400 — inner transaction sequence number does not match current on-chain sequence.
    StaleSequence(String),
    /// 500 — an internal error. The detail is logged, never returned to the client.
    Internal,
    /// 504 — an upstream dependency (e.g. Horizon) did not answer within the route's time budget.
    GatewayTimeout(String),
    /// 503 — a dependency needed to make a safe decision (e.g. Horizon) is unavailable.
    ServiceUnavailable(String),
}

/// The public error-code catalogue: `(code, HTTP status, meaning)`. Codes are a stable contract —
/// never rename or reuse one; add new ones here, in `docs/api.md` and in `docs/openapi.yaml`.
pub const ERROR_CODES: &[(&str, u16, &str)] = &[
    ("bad_request", 400, "The request was malformed or failed validation."),
    ("stale_sequence", 400, "The transaction's sequence number is stale; refresh signing info and rebuild."),
    ("unauthorized", 401, "Missing, invalid or revoked credentials."),
    ("forbidden", 403, "Authenticated, but the server refuses this action for this resource."),
    ("not_found", 404, "The resource or route does not exist, or is not visible to this caller."),
    ("method_not_allowed", 405, "The route exists but not for this HTTP method."),
    ("already_exists", 409, "A resource with this identity already exists (duplicate)."),
    ("conflict", 409, "The resource's current state does not allow this change."),
    ("gone", 410, "The endpoint or resource has been permanently removed or closed."),
    ("payload_too_large", 413, "The request body exceeds the 64 KiB limit."),
    ("unsupported_media_type", 415, "The request body has an unsupported Content-Type."),
    ("too_many_requests", 429, "A rate limit or budget would be exceeded."),
    ("internal_error", 500, "An internal error occurred; details are logged, never returned."),
    ("upstream_timeout", 504, "An upstream dependency (e.g. Horizon) did not answer in time."),
    ("service_unavailable", 503, "A dependency needed to make a safe decision is unavailable."),
];

/// Code for an error raised outside [`ApiError`] (extractor rejections, unknown routes, body limit).
pub fn code_for_status(status: StatusCode) -> &'static str {
    match status.as_u16() {
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        409 => "conflict",
        410 => "gone",
        413 => "payload_too_large",
        415 => "unsupported_media_type",
        429 => "too_many_requests",
        503 => "service_unavailable",
        504 => "upstream_timeout",
        s if s >= 500 => "internal_error",
        _ => "bad_request",
    }
}

/// Build the standard error envelope: `{ statusCode, code, message, data: null }`.
pub fn error_response(status: StatusCode, code: &'static str, message: String) -> Response {
    let body = Json(json!({
        "statusCode": status.as_u16(),
        "code": code,
        "message": message,
        "data": serde_json::Value::Null,
    }));
    (status, body).into_response()
}

impl ApiError {
    /// Stable machine-readable code for this variant — one per variant, listed in [`ERROR_CODES`].
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::BadRequest(_) => "bad_request",
            ApiError::Unauthorized => "unauthorized",
            ApiError::Forbidden(_) => "forbidden",
            ApiError::NotFound => "not_found",
            ApiError::Conflict => "already_exists",
            ApiError::ConflictWith(_) => "conflict",
            ApiError::Gone(_) => "gone",
            ApiError::TooManyRequests { .. } => "too_many_requests",
            ApiError::StaleSequence(_) => "stale_sequence",
            ApiError::Internal => "internal_error",
            ApiError::GatewayTimeout(_) => "upstream_timeout",
            ApiError::ServiceUnavailable(_) => "service_unavailable",
        }
    }

    /// HTTP status and client-safe message.
    pub fn parts(&self) -> (StatusCode, String) {
        match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.clone()),
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".into()),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m.clone()),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".into()),
            ApiError::Conflict => (StatusCode::CONFLICT, "already exists".into()),
            ApiError::ConflictWith(m) => (StatusCode::CONFLICT, m.clone()),
            ApiError::Gone(m) => (StatusCode::GONE, m.clone()),
            ApiError::TooManyRequests { message, .. } => {
                (StatusCode::TOO_MANY_REQUESTS, message.clone())
            }
            ApiError::StaleSequence(m) => (StatusCode::BAD_REQUEST, m.clone()),
            ApiError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal server error".into(),
            ),
            ApiError::GatewayTimeout(m) => (StatusCode::GATEWAY_TIMEOUT, m.clone()),
            ApiError::ServiceUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.clone()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Capture the back-off hint before `parts()` consumes the error.
        let retry_after = match &self {
            ApiError::TooManyRequests {
                retry_after_secs, ..
            } => Some((*retry_after_secs).max(1)),
            _ => None,
        };
        let (status, message) = self.parts();
        let mut response = error_response(status, self.code(), message);
        if let Some(secs) = retry_after {
            if let Ok(value) = axum::http::HeaderValue::from_str(&secs.to_string()) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        response
    }
}

/// Log the cause of an internal failure and map it to the opaque [`ApiError::Internal`].
///
/// Only the error's `Debug` representation is logged — never request bodies, tokens, API keys or
/// addresses — and the client response stays the generic "internal server error".
pub(crate) fn internal(e: impl std::fmt::Debug) -> ApiError {
    tracing::error!(error = ?e, "internal error");
    ApiError::Internal
}

/// Map store errors to API errors without leaking DB internals.
impl From<octo_store::StoreError> for ApiError {
    fn from(e: octo_store::StoreError) -> Self {
        match e {
        

/* … truncated 4670 chars — edit only what you need near the top … */
