//! Webhook endpoint registration.

use crate::auth::{authorize_wallet, authorize_wallet_scope};
use crate::error::{ApiError, ApiResult, Envelope};
use crate::json::parse_optional;
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

/// Most live endpoints one wallet may register.
const MAX_WEBHOOK_ENDPOINTS_PER_WALLET: i64 = 10;

#[derive(Debug, Default, Deserialize)]
pub struct CreateWebhookRequest {
    pub url: Option<String>,
    /// Optional shared secret; one is generated if omitted.
    pub secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WebhookView {
    pub id: Uuid,
    pub url: String,
    /// Returned once on creation so the caller can verify signatures.
    pub secret: String,
    pub active: bool,
    pub recent_failure_count: i64,
    pub last_successful_delivery_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Set when the endpoint was deactivated after too many consecutive dead deliveries.
    pub auto_disabled_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `POST /v1/wallets/:id/webhooks`
pub async fn create_webhook(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Envelope<WebhookView>>)> {
    authorize_wallet_scope(&headers, &state, wallet_id, "write").await?;
    let req: CreateWebhookRequest = parse_optional(&body)?;
    let url = req
        .url
        .filter(|u| !u.is_empty())
        .ok_or_else(|| ApiError::BadRequest("url is required".into()))?;

    if !octo_webhooks::is_safe_url(&url) {
        return Err(ApiError::BadRequest(
            "url must be a public http(s) endpoint".into(),
        ));
    }

    if let Some(api_host) = state.public_api_host() {
        if targets_host(&url, api_host) {
            return Err(ApiError::BadRequest(
                "url must not point to this API's public host".into(),
            ));
        }
    }

    // Confirm the wallet exists (404 otherwise).
    let _ = state.store().get_wallet(wallet_id).await?;

    // Bound endpoints per wallet: every deposit fans out to all of them, so an unbounded list
    // turns one event into unbounded outbound work. Soft-deleted rows don't count against it.
    let existing = state
        .store()
        .count_webhook_endpoints(wallet_id)
        .await
        .map_err(|_| ApiError::Internal)?;
    if existing >= MAX_WEBHOOK_ENDPOINTS_PER_WALLET {
        return Err(ApiError::BadRequest(format!(
            "webhook endpoint limit reached ({MAX_WEBHOOK_ENDPOINTS_PER_WALLET} per wallet);              delete one before adding another"
        )));
    }

    // Generate a secret if none supplied.
    let secret = req.secret.unwrap_or_else(generate_secret);

    let ep = state
        .store()
        .create_webhook_endpoint(wallet_id, &url, &secret)
        .await?;

    let view = WebhookView {
        id: ep.id,
        url: ep.url,
        secret: ep.secret,
        active: ep.active,
        recent_failure_count: 0,
        last_successful_delivery_at: None,
        auto_disabled_at: ep.auto_disabled_at,
    };
    let (status, json) = Envelope::created(view);
    Ok((status, json))
}

// This blocks direct host matches only; an alternate hostname or proxy can still route back here.
fn targets_host(url: &str, expected_host: &str) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|parsed| {
            parsed
                .host_str()
                .map(|host| host.eq_ignore_ascii_case(expected_host))
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::targets_host;

    #[test]
    fn health_window_defaults_and_bounds() {
        assert_eq!(health_window(None).unwrap(), 100);
        assert_eq!(health_window(Some(1)).unwrap(), 1);
        assert_eq!(health_window(Some(500)).unwrap(), 500);
        for bad in [0, -1, 501, i64::MAX, i64::MIN] {
            assert!(
                matches!(health_window(Some(bad)), Err(ApiError::BadRequest(_))),
                "{bad}"
            );
        }
    }

    fn endpoint() -> octo_store::WebhookEndpoint {
        octo_store::WebhookEndpoint {
            id: Uuid::nil(),
            wallet_id: Uuid::nil(),
            url: "https://customer.example/secret-path?token=do-not-leak".into(),
            secret: "whsec-do-not-leak".into(),
            active: false,
            created_at: chrono::Utc::now(),
            deleted_at: None,
            consecutive_dead_deliveries: 3,
            auto_disabled_at: Some(chrono::Utc::now()),
        }
    }

    #[test]
    fn health_view_carries_counts_and_endpoint_state_only() {
        let summary = octo_store::WebhookEndpointHealthSummary {
            sampled: 10,
            delivered: 6,
            failed: 2,
            dead: 1,
            pending: 1,
            ..Default::default()
        };

        let view = health_view(&endpoint(), 100, summary);
        let json = serde_json::to_value(&view).unwrap();

        assert_eq!(json["window_limit"], 100);
        assert_eq!(json["sampled"], 10);
        assert_eq!(json["counts"]["delivered"], 6);
        assert_eq!(json["counts"]["failed"], 2);
        assert_eq!(json["counts"]["dead"], 1);
        assert_eq!(json["counts"]["pending"], 1);
        assert_eq!(json["active"], false);
        assert_eq!(json["consecutive_dead_deliveries"], 3);
        assert!(json["last_successful_delivery_at"].is_null());
    }

    #[test]
    fn health_view_never_exposes_the_url_secret_or_payload() {
        let view = health_view(&endpoint(), 50, Default::default());

        let rendered = serde_json::to_string(&view).unwrap();

        for forbidden in ["do-not-leak", "whsec", "customer.example", "payload", "secret", "url"] {
            assert!(!rendered.contains(forbidden), "{forbidden} leaked: {rendered}");
        }
    }

    #[test]
    fn webhook_host_guard_rejects_only_the_configured_host() {
        assert!(targets_host(
            "https://API.octo.dev:8443/hooks",
            "api.octo.dev"
        ));
        assert!(!targets_host(
            "https://customer.example/hooks",
            "api.octo.dev"
        ));
    }
}

#[derive(Debug, Deserialize)]
pub struct DeliveriesQuery {
    /// Maximum rows to return (default 50, max 200).
    pub limit: Option<i64>,
    /// Only deliveries with this status, e.g. `dead` for the dead-letter queue.
    pub status: Option<String>,
}

/// Statuses a delivery-log row can hold (mirrors the `webhook_deliveries` CHECK constraint).
const DELIVERY_STATUSES: &[&str] = &["pending", "delivered", "failed", "dead"];

/// Generate a random hex secret for HMAC signing.
fn generate_secret() -> String {
    // A v4 UUID (122 bits of randomness) rendered without dashes is a fine webhook secret.
    let a = Uuid::new_v4().simple().to_string();
    let b = Uuid::new_v4().simple().to_string();
    format!("{a}{b}")
}

#[derive(Debug, Serialize)]
pub struct WebhookDeliveryView {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub attempts: i32,
    pub response_code: Option<i32>,
    /// First ≤ 1 KiB of the endpoint's last response body, for self-service diagnosis.
    pub response_body_snippet: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// The outcome of an owner-triggered send (test ping or redelivery).
#[derive(Debug, Serialize)]
pub struct DeliveryResultView {
    /// Delivery-log row; it also appears in `GET .../deliveries`.
    pub delivery_id: Option<Uuid>,
    pub status: String,
    pub delivered: bool,
    pub attempts: i32,
    pub response_code: Option<i32>,
}

impl From<octo_webhooks::DeliveryResult> for DeliveryResultView {
    fn from(r: octo_webhooks::DeliveryResult) -> Self {
        Self {
            delivered: r.is_delivered(),
            delivery_id: r.delivery_id,
            status: r.status.to_string(),
            attempts: r.attempts,
            response_code: r.response_code,
        }
    }
}

/// Load an endpoint that belongs to `wallet_id` and is not soft-deleted; 404 otherwise.
async fn owned_endpoint(
    state: &AppState,
    wallet_id: Uuid,
    endpoint_id: Uuid,
) -> ApiResult<octo_store::WebhookEndpoint> {
    let endpoint = state.store().get_webhook_endpoint(endpoint_id).await?;
    if endpoint.wallet_id != wallet_id || endpoint.deleted_at.is_some() {
        return Err(ApiError::NotFound);
    }
    Ok(endpoint)
}

/// Throttle owner-triggered sends per endpoint.
fn check_send_rate_limit(
    state: &AppState,
    endpoint_id: Uuid,
    class: &'static str,
    limit: u32,
    window: std::time::Duration,
) -> ApiResult<()> {
    if state
        .rate_limiter()
        .check(&endpoint_id.to_string(), class, limit, window)
    {
        Ok(())
    } else {
        Err(ApiError::TooManyRequests(
            "too many requests — slow down and try again shortly".into(),
        ))
    }
}

/// Audit an owner-triggered send against the wallet's owning user, if it has one.
async fn audit_send(
    state: &AppState,
    wallet_id: Uuid,
    action: &str,
    target: Uuid,
    headers: &HeaderMap,
) {
    if let Ok(wallet) = state.store().get_wallet(wallet_id).await {
        if let Some(uid) = wallet.user_id {
            crate::audit::record(
                state,
                uid,
                action,
                crate::audit::category::WEBHOOK,
                Some(&target.to_string()),
                headers,
            )
            .await;
        }
    }
}

/// `POST /v1/wallets/:id/webhooks/:endpoint_id/test` — send a signed `ping` event (#456).
///
/// Uses the same SSRF check and signing as real events, is recorded in the delivery history,
/// and returns the result. Works on an auto-disabled endpoint so a fixed receiver can be checked.
pub async fn test_webhook(
    State(state): State<AppState>,
    Path((wallet_id, endpoint_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<Json<Envelope<DeliveryResultView>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let endpoint = owned_endpoint(&state, wallet_id, endpoint_id).await?;
    check_send_rate_limit(
        &state,
        endpoint_id,
        "webhook_test",
        crate::rate_limit::WEBHOOK_TEST_LIMIT,
        crate::rate_limit::WEBHOOK_TEST_WINDOW,
    )?;

    let result = state.webhooks().send_ping(&endpoint).await;
    audit_send(
        &state,
        wallet_id,
        "sent a webhook test ping",
        endpoint_id,
        &headers,
    )
    .await;
    Ok(Envelope::ok(result.into()))
}

/// `POST /v1/wallets/:id/webhooks/:endpoint_id/deliveries/:delivery_id/redeliver` (#457).
///
/// Re-sends a past event with its original data and a fresh signature. Ownership is checked
/// down the chain (wallet → endpoint → delivery), the endpoint must still be active, and the
/// call is rate limited and audit-logged.
pub async fn redeliver_webhook(
    State(state): State<AppState>,
    Path((wallet_id, endpoint_id, delivery_id)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<Json<Envelope<DeliveryResultView>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let endpoint = owned_endpoint(&state, wallet_id, endpoint_id).await?;
    let original = state
        .store()
        .get_webhook_delivery(endpoint_id, delivery_id)
        .await?;
    if !endpoint.active {
        return Err(ApiError::ConflictWith(
            "endpoint is inactive; fix the receiver and send a test ping first".into(),
        ));
    }
    // Pings are diagnostics, not events — re-sending one is never useful.
    if original.event_type == octo_webhooks::PING_EVENT {
        return Err(ApiError::BadRequest(
            "test pings cannot be redelivered".into(),
        ));
    }
    check_send_rate_limit(
        &state,
        endpoint_id,
        "webhook_redeliver",
        crate::rate_limit::WEBHOOK_REDELIVER_LIMIT,
        crate::rate_limit::WEBHOOK_REDELIVER_WINDOW,
    )?;

    let result = state.webhooks().redeliver(&endpoint, &original).await;
    audit_send(
        &state,
        wallet_id,
        "redelivered a webhook event",
        delivery_id,
        &headers,
    )
    .await;
    Ok(Envelope::ok(result.into()))
}

/// `DELETE /v1/wallets/:id/webhooks/:endpoint_id` — soft-delete an endpoint.
///
/// Soft-deletes rather than hard-deletes so the delivery history (an audit trail) survives.
/// Returns 404 if the endpoint belongs to a different wallet, so existence is not leaked.
pub async fn delete_webhook(
    State(state): State<AppState>,
    Path((wallet_id, endpoint_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<Json<Envelope<serde_json::Value>>> {
    authorize_wallet_scope(&headers, &state, wallet_id, "write").await?;

    let endpoint = state.store().get_webhook_endpoint(endpoint_id).await?;
    if endpoint.wallet_id != wallet_id {
        return Err(ApiError::NotFound);
    }

    state.store().delete_webhook(endpoint_id).await?;

    Ok(Envelope::ok(serde_json::json!({
        "id": endpoint_id,
        "active": false,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct ListWebhooksQuery {
    pub include_deleted: Option<bool>,
}

/// `GET /v1/wallets/:id/webhooks`
pub async fn list_webhooks(
    State(state): State<AppState>,
    Path(wallet_id): Path<Uuid>,
    headers: HeaderMap,
    Query(q): Query<ListWebhooksQuery>,
) -> ApiResult<Json<Envelope<Vec<WebhookView>>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;

    // Confirm the wallet exists (404 otherwise).
    let _ = state.store().get_wallet(wallet_id).await?;

    // Lists inactive endpoints too (the caller owns them); `?include_deleted=` adds soft-deleted.
    let eps = state
        .store()
        .list_webhooks(wallet_id, q.include_deleted.unwrap_or(false))
        .await?;
    let health_map = state
        .store()
        .wallet_webhook_delivery_health(wallet_id)
        .await
        .map_err(crate::error::internal)?;
    let views: Vec<WebhookView> = eps
        .into_iter()
        .map(|ep| {
            let health = health_map.get(&ep.id).cloned().unwrap_or_default();
            WebhookView {
                id: ep.id,
                url: ep.url,
                secret: ep.secret,
                active: ep.active,
                recent_failure_count: health.recent_failure_count,
                last_successful_delivery_at: health.last_successful_delivery_at,
                auto_disabled_at: ep.auto_disabled_at,
            }
        })
        .collect();

    Ok(Envelope::ok(views))
}

/// Default and maximum number of recent deliveries a health summary looks at.
const HEALTH_DEFAULT_WINDOW: i64 = 100;
const HEALTH_MAX_WINDOW: i64 = 500;

#[derive(Debug, Default, Deserialize)]
pub struct HealthQuery {
    /// How many of the newest deliveries to summarize (default 100, max 500).
    pub limit: Option<i64>,
}

/// Delivery counts by status over the summarized window.
#[derive(Debug, Serialize)]
pub struct HealthCountsView {
    pub delivered: i64,
    pub failed: i64,
    pub dead: i64,
    pub pending: i64,
}

/// Health summary for one endpoint: aggregate counts and recent-success metadata only — no
/// payloads, response bodies or URLs.
#[derive(Debug, Serialize)]
pub struct WebhookHealthView {
    pub endpoint_id: Uuid,
    pub active: bool,
    pub auto_disabled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub consecutive_dead_deliveries: i32,
    /// The most deliveries considered (the validated `?limit=`).
    pub window_limit: i64,
    /// How many deliveries were actually considered (≤ `window_limit`).
    pub sampled: i64,
    pub counts: HealthCountsView,
    pub last_delivery_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Latest successful delivery within the window; `null` if none succeeded in it.
    pub last_successful_delivery_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Validate `?limit=` for a health summary; the window is what keeps the query bounded.
fn health_window(limit: Option<i64>) -> ApiResult<i64> {
    let limit = limit.unwrap_or(HEALTH_DEFAULT_WINDOW);
    if !(1..=HEALTH_MAX_WINDOW).contains(&limit) {
        return Err(ApiError::BadRequest(format!(
            "limit must be between 1 and {HEALTH_MAX_WINDOW}"
        )));
    }
    Ok(limit)
}

fn health_view(
    endpoint: &octo_store::WebhookEndpoint,
    window_limit: i64,
    summary: octo_store::WebhookEndpointHealthSummary,
) -> WebhookHealthView {
    WebhookHealthView {
        endpoint_id: endpoint.id,
        active: endpoint.active,
        auto_disabled_at: endpoint.auto_disabled_at,
        consecutive_dead_deliveries: endpoint.consecutive_dead_deliveries,
        window_limit,
        sampled: summary.sampled,
        counts: HealthCountsView {
            delivered: summary.delivered,
            failed: summary.failed,
            dead: summary.dead,
            pending: summary.pending,
        },
        last_delivery_at: summary.last_delivery_at,
        last_successful_delivery_at: summary.last_successful_delivery_at,
    }
}

/// `GET /v1/wallets/:id/webhooks/:endpoint_id/health` — a bounded delivery-health summary:
/// counts by status and the last successful delivery over the newest `?limit=` deliveries
/// (default 100, max 500). Never includes delivery payloads.
pub async fn endpoint_health(
    State(state): State<AppState>,
    Path((wallet_id, endpoint_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(q): Query<HealthQuery>,
) -> ApiResult<Json<Envelope<WebhookHealthView>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;
    let window = health_window(q.limit)?;

    // 404 for a missing, soft-deleted or other-wallet endpoint, so existence is not leaked.
    let endpoint = owned_endpoint(&state, wallet_id, endpoint_id).await?;
    let summary = state
        .store()
        .webhook_endpoint_health_summary(endpoint_id, window)
        .await?;

    Ok(Envelope::ok(health_view(&endpoint, window, summary)))
}

/// `GET /v1/wallets/:id/webhooks/:endpoint_id/deliveries` — an endpoint's delivery history,
/// newest first. `?limit=` (default 50, max 200).
pub async fn list_deliveries(
    State(state): State<AppState>,
    Path((wallet_id, endpoint_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Query(q): Query<DeliveriesQuery>,
) -> ApiResult<Json<Envelope<Vec<WebhookDeliveryView>>>> {
    authorize_wallet(&headers, &state, wallet_id).await?;

    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::BadRequest(
            "limit must be between 1 and 200".into(),
        ));
    }

    // Confirm the wallet exists (404 otherwise).
    let _ = state.store().get_wallet(wallet_id).await?;

    // Confirm the endpoint exists and belongs to the wallet — don't leak whether it exists
    // under a different wallet.
    let endpoint = state.store().get_webhook_endpoint(endpoint_id).await?;
    if endpoint.wallet_id != wallet_id {
        return Err(ApiError::NotFound);
    }

    // Honour the validated `?limit=` (previously ignored in favour of a hardcoded 50).
    let deliveries = match q.status.as_deref() {
        Some(s) if DELIVERY_STATUSES.contains(&s) => {
            state
                .store()
                .list_webhook_deliveries_with_status(endpoint_id, s, limit)
                .await?
        }
        Some(_) => {
            return Err(ApiError::BadRequest(format!(
                "status must be one of: {}",
                DELIVERY_STATUSES.join(", ")
            )))
        }
        None => {
            state
                .store()
                .list_webhook_deliveries(endpoint_id, limit)
                .await?
        }
    };

    let views: Vec<WebhookDeliveryView> = deliveries
        .into_iter()
        .map(|d| WebhookDeliveryView {
            id: d.id,
            endpoint_id: d.endpoint_id,
            event_type: d.event_type,
            payload: d.payload,
            status: d.status,
            attempts: d.attempts,
            response_code: d.response_code,
            response_body_snippet: d.response_body_snippet,
            created_at: d.created_at,
            updated_at: d.updated_at,
        })
        .collect();

    Ok(Envelope::ok(views))
}
