//! Outbound webhooks for octo.
//!
//! Delivers signed JSON events (e.g. `deposit.created`) to a wallet's registered endpoints. Each
//! payload is **HMAC-SHA256 signed** (see [`sign`]) so consumers can authenticate it, retried with
//! backoff on failure, and every attempt is logged to `webhook_deliveries`.
//!
//! SSRF note: endpoint URLs are operator-registered, but [`is_safe_url`] still blocks obvious
//! internal targets (localhost, link-local, private ranges) as defense in depth.
#![forbid(unsafe_code)]

pub mod sign;

use octo_resilience::{CallKind, CircuitBreaker, ResilienceError, Retriable, RetryPolicy};
use octo_store::Store;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

/// A webhook event to deliver.
pub struct Event {
    /// e.g. `"deposit.created"`.
    pub event_type: String,
    /// The JSON payload (the `data` of the event).
    pub data: serde_json::Value,
}

pub const DEFAULT_DELIVERY_TIMEOUT: Duration = Duration::from_secs(20);

/// Most bytes of an endpoint's response body kept in the delivery log (bounds table growth).
pub const RESPONSE_SNIPPET_MAX_BYTES: usize = 1024;

/// Extra bytes read past the snippet cap so a secret straddling the cut is still redacted.
const REDACTION_SLACK_BYTES: usize = 1024;

/// Upper bound on a `Retry-After` hint we will wait for, so a hostile endpoint cannot stall us.
pub const RETRY_AFTER_MAX: Duration = Duration::from_secs(30);

/// Default retry policy: 3 attempts, ~1s then ~2s backoff, bounded by the delivery timeout.
fn default_retry_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        base_delay_ms: 1_000,
        max_delay_ms: 4_000,
        ..RetryPolicy::default()
    }
}

/// What a single HTTP attempt observed — the only response data that is persisted.
#[derive(Debug, Clone, Default)]
struct AttemptOutcome {
    /// HTTP status, or `None` for a connection error / per-request timeout.
    status: Option<u16>,
    /// Redacted, truncated response body.
    body_snippet: Option<String>,
    /// Bounded `Retry-After` hint from the endpoint, if it sent a usable one.
    retry_after: Option<Duration>,
    /// Endpoint was deleted or deactivated mid-delivery, so no request was sent.
    withdrawn: bool,
}

impl AttemptOutcome {
    fn is_success(&self) -> bool {
        matches!(self.status, Some(s) if (200..300).contains(&s))
    }
}

// Transport errors and 5xx are transient; any other non-2xx is the endpoint's final answer.
impl Retriable for AttemptOutcome {
    fn is_retriable(&self) -> bool {
        !self.withdrawn && self.status.is_none_or(|s| s >= 500)
    }
}

/// Parse a `Retry-After` header given in delta-seconds, clamped to [`RETRY_AFTER_MAX`].
///
/// HTTP-date values and anything malformed return `None`, so the caller falls back to backoff.
pub fn parse_retry_after(raw: &str) -> Option<Duration> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = raw.parse().ok()?;
    Some(Duration::from_secs(secs).min(RETRY_AFTER_MAX))
}

/// Sends signed webhooks for a wallet's active endpoints, with retry + delivery logging.
#[derive(Clone)]
pub struct WebhookSender {
    store: Store,
    http: reqwest::Client,
    retry_policy: RetryPolicy,
    delivery_timeout: Duration,
}

impl WebhookSender {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            retry_policy: default_retry_policy(),
            delivery_timeout: DEFAULT_DELIVERY_TIMEOUT,
        }
    }

    /// Set a custom total delivery timeout ceiling per endpoint, across all retries (default 20s).
    pub fn with_delivery_timeout(mut self, timeout: Duration) -> Self {
        self.delivery_timeout = timeout;
        self
    }

    /// Override the retry policy (attempt count and backoff) used for each endpoint.
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Deliver `event` to every active endpoint of `wallet_id`. Best-effort per endpoint: a failing
    /// endpoint is logged and does not block the others. Returns how many endpoints accepted.
    pub async fn dispatch(&self, wallet_id: Uuid, event: &Event) -> usize {
        let endpoints = match self.store.active_webhook_endpoints(wallet_id).await {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = ?e, "could not load webhook endpoints");
                return 0;
            }
        };

        // The signed body wraps the event in the standard envelope.
        let body = json!({
            "event": event.event_type,
            "data": event.data,
        });
        // Fail closed: never sign or send a substitute (e.g. empty) body.
        let body_bytes = match serde_json::to_vec(&body) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::error!(error = ?e, "could not serialize webhook body");
                return 0;
            }
        };

        let mut delivered = 0;
        for ep in endpoints {
            if !is_safe_url(&ep.url) {
                tracing::warn!(endpoint_id = %ep.id, url = %redact_url(&ep.url), "skipping webhook to unsafe URL");
                let _ = self
                    .store
                    .log_webhook_delivery(ep.id, &event.event_type, &body, "failed", 0, None, None)
                    .await;
                continue;
            }
            let result = self
                .send(&ep, &event.event_type, &body, SendKind::Event)
                .await;
            if result.is_delivered() {
                delivered += 1;
            }
        }
        delivered
    }

    /// Send a signed `ping` to one endpoint so its owner can verify their receiver (#456).
    ///
    /// Goes through the same SSRF check, signing and delivery log as real events, but makes a
    /// single attempt and never counts toward auto-disable. Callers enforce ownership.
    pub async fn send_ping(&self, ep: &octo_store::WebhookEndpoint) -> DeliveryResult {
        let body = json!({
            "event": PING_EVENT,
            "data": { "endpoint_id": ep.id, "sent_at": unix_now() },
        });
        self.send(ep, PING_EVENT, &body, SendKind::Ping).await
    }

    /// Re-send a past delivery's event to its endpoint (#457). Callers enforce ownership.
    ///
    /// The original `event` and `data` are reused verbatim; `redelivery_of` and a fresh
    /// `redelivered_at` are added so the body, and therefore the signature, is new.
    pub async fn redeliver(
        &self,
        ep: &octo_store::WebhookEndpoint,
        original: &octo_store::WebhookDelivery,
    ) -> DeliveryResult {
        let body = json!({
            "event": original.event_type,
            "data": original.payload.get("data").cloned().unwrap_or(serde_json::Value::Null),
            "redelivery_of": original.id,
            "redelivered_at": unix_now(),
        });
        self.send(ep, &original.event_type, &body, SendKind::Event)
            .await
    }

    /// SSRF-check, sign and deliver `body` to one endpoint, logging the outcome.
    async fn send(
        &self,
        ep: &octo_store::WebhookEndpoint,
        event_type: &str,
        body: &serde_json::Value,
        kind: SendKind,
    ) -> DeliveryResult {
        if !is_safe_url(&ep.url) {
            tracing::warn!(endpoint_id = %ep.id, url = %redact_url(&ep.url), "skipping webhook to unsafe URL");
            return self.log_unsent(ep.id, event_type, body).await;
        }
        let body_bytes = serde_json::to_vec(body).unwrap_or_default();
        let result = self
            .deliver_with_retry(ep, event_type, body, &body_bytes, kind)
            .await;

        if matches!(kind, SendKind::Event) {
            let dead = !result.is_delivered();
            match self
                .store
                .record_webhook_endpoint_outcome(ep.id, dead, self.auto_disable_after)
                .await
            {
                Ok(true) => tracing::warn!(
                    endpoint_id = %ep.id,
                    threshold = ?self.auto_disable_after,
                    "webhook endpoint auto-disabled after consecutive dead deliveries"
                ),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = ?e, "could not update endpoint delivery streak"),
            }
        }
        result
    }

    async fn log_unsent(
        &self,
        endpoint_id: Uuid,
        event_type: &str,
        body: &serde_json::Value,
    ) -> DeliveryResult {
        let delivery_id = self
            .store
            .log_webhook_delivery(endpoint_id, event_type, body, status::FAILED, 0, None, None)
            .await
            .ok();
        DeliveryResult {
            delivery_id,
            status: status::FAILED,
            attempts: 0,
            response_code: None,
        }
    }

    /// Deliver to one endpoint via `octo_resilience::execute`, then log the final outcome.
    async fn deliver_with_retry(
        &self,
        ep: &octo_store::WebhookEndpoint,
        event_type: &str,
        body: &serde_json::Value,
        body_bytes: &[u8],
    ) -> bool {
        let signature = sign::sign(ep.secret.as_bytes(), body_bytes);
        // Fresh per delivery and never tripping: one endpoint's outage must not gate another's.
        let circuit = CircuitBreaker::new(u32::MAX, Duration::ZERO);
        // Atomic (not Cell) so the dispatch future stays `Send` for callers that spawn it.
        let attempts = AtomicU32::new(0);
        // Last observation, kept so a deadline mid-retry still logs what the endpoint said.
        let last = Mutex::new(AttemptOutcome::default());
        let (attempts_ref, last_ref, signature_ref) = (&attempts, &last, signature.as_str());

        let result = tokio::time::timeout(
            self.delivery_timeout,
            octo_resilience::execute(
                &circuit,
                &policy,
                CallKind::ReadOnly,
                move || {
                    attempts_ref.fetch_add(1, Ordering::Relaxed);
                    async move {
                        // Re-checked before every attempt, so queued retries never reach a deleted endpoint.
                        let outcome = if self.endpoint_withdrawn(ep.id).await {
                            AttemptOutcome {
                                withdrawn: true,
                                ..AttemptOutcome::default()
                            }
                        } else {
                            self.attempt_once(ep, signature_ref, body_bytes).await
                        };
                        *last_ref.lock().unwrap() = outcome.clone();
                        if outcome.is_success() {
                            return Ok(outcome);
                        }
                        // Honor the endpoint's hint before the next attempt; the outer deadline still bounds it.
                        let more =
                            attempts_ref.load(Ordering::Relaxed) < self.retry_policy.max_attempts;
                        if let (true, true, Some(hint)) =
                            (more, outcome.is_retriable(), outcome.retry_after)
                        {
                            tokio::time::sleep(hint).await;
                        }
                        Err(outcome)
                    }
                },
            ),
        )
        .await;

        let (final_status, outcome) = match result {
            Ok(Ok(outcome)) => (status::DELIVERED, outcome),
            Ok(Err(ResilienceError::Exhausted(outcome))) => (failed_status, outcome),
            Ok(Err(ResilienceError::Circuit)) => (failed_status, take_last(&last)),
            Ok(Err(ResilienceError::Cancelled)) => {
                tracing::warn!(
                    endpoint_id = %ep.id,
                    url = %redact_url(&ep.url),
                    "webhook delivery cancelled by caller"
                );
                (failed_status, take_last(&last))
            }
            Err(_) => {
                tracing::warn!(
                    endpoint_id = %ep.id,
                    url = %redact_url(&ep.url),
                    timeout_secs = self.delivery_timeout.as_secs(),
                    "webhook delivery exceeded overall deadline"
                );
                ("failed", take_last(&last))
            }
        };

        let _ = self
            .store
            .log_webhook_delivery(
                ep.id,
                event_type,
                body,
                status,
                attempts.load(Ordering::Relaxed).max(1) as i32,
                outcome.status.map(i32::from),
                outcome.body_snippet.as_deref(),
            )
            .await;
        status == "delivered"
    }

    /// True unless the endpoint is still active; a lookup error fails closed.
    async fn endpoint_withdrawn(&self, id: Uuid) -> bool {
        !matches!(
            self.store.webhook_endpoint_is_dispatchable(id).await,
            Ok(true)
        )
    }

    /// One signed POST. Reads at most a bounded prefix of the response body.
    async fn attempt_once(
        &self,
        ep: &octo_store::WebhookEndpoint,
        signature: &str,
        body_bytes: &[u8],
    ) -> AttemptOutcome {
        if !is_safe_delivery_url(&ep.url).await {
            tracing::warn!(endpoint_id = %ep.id, url = %redact_url(&ep.url), "webhook destination resolved to a non-public address");
            return AttemptOutcome::default();
        }
        let resp = self
            .http
            .post(&ep.url)
            .header("content-type", "application/json")
            .header(sign::SIGNATURE_HEADER, signature)
            .body(body_bytes.to_vec())
            .send()
            .await;
        let Ok(mut resp) = resp else {
            return AttemptOutcome::default();
        };
        let status = resp.status().as_u16();

        // Stream only a bounded prefix so a huge error page can't balloon memory.
        let limit = RESPONSE_SNIPPET_MAX_BYTES + REDACTION_SLACK_BYTES;
        let mut raw = Vec::new();
        while raw.len() < limit {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let take = chunk.len().min(limit - raw.len());
                    raw.extend_from_slice(&chunk[..take]);
                }
                _ => break,
            }
        }

        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        AttemptOutcome {
            status: Some(status),
            body_snippet: response_snippet(&raw, &[signature, ep.secret.as_str()]),
            retry_after,
            withdrawn: false,
        }
    }
}

/// Re-resolve hostnames immediately before each attempt. This closes registration-to-delivery DNS
/// rebinding; production egress policy must constrain the remaining resolver-to-connect window.
async fn is_safe_delivery_url(url: &str) -> bool {
    if !is_safe_url(url) {
        return false;
    }
    if allow_local_webhooks() {
        return true;
    }
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return true;
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let lookup = tokio::net::lookup_host((host, port)).await;
    match lookup {
        Ok(addresses) => {
            let resolved: Vec<_> = addresses.collect();
            !resolved.is_empty()
                && resolved.into_iter().all(|address| match address.ip() {
                    IpAddr::V4(ip) => is_public_ipv4(ip),
                    IpAddr::V6(ip) => is_public_ipv6(ip),
                })
        }
        Err(_) => false,
    }
}

/// Take the last attempt's outcome, tolerating a poisoned lock (logging must still happen).
fn take_last(last: &Mutex<AttemptOutcome>) -> AttemptOutcome {
    std::mem::take(&mut *last.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Scheme, host and port only: paths and queries often carry tokens, so logs never receive them.
fn redact_url(url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return "<unparseable>".to_owned();
    };
    let host = parsed.host_str().unwrap_or("<no-host>");
    match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    }
}

/// Redact `secrets` from a response body and truncate it to [`RESPONSE_SNIPPET_MAX_BYTES`] on a
/// char boundary. An endpoint echoing our headers back must never land the signature in the log.
fn response_snippet(raw: &[u8], secrets: &[&str]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let mut text = String::from_utf8_lossy(raw).into_owned();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        text = text.replace(secret, "[redacted]");
    }
    let mut cut = text.len().min(RESPONSE_SNIPPET_MAX_BYTES);
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    Some(text)
}

/// Reject obviously-internal webhook targets (defense-in-depth against SSRF). Only `http`/`https`
/// to non-loopback, non-private hosts are allowed.
///
/// The host is taken from the WHATWG-normalised URL — the same parse `reqwest` connects with — so
/// alternate encodings (`[::ffff:7f00:1]`, `0x7f.1`, `2130706433`, `0`) are classified by the
/// address they actually reach, not by how they were spelled.
///
/// Scope boundary: `is_safe_url` inspects the URL syntactically and validates literal
/// IP addresses and local domain patterns. It deliberately does not perform asynchronous DNS
/// lookups to resolve hostnames to IP addresses; full DNS resolution and rebinding protections
/// are delegated to the HTTP client and egress network policies.
pub fn is_safe_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return false;
    }
    // Refuse an empty authority (`http:///host`) before anything parses it: the `url` crate
    // promotes the first path segment to the host, so the target checked below would not be the
    // one every HTTP client connects to. Ambiguous input is rejected, not guessed at.
    if !has_authority(url) {
        return false;
    }
    // Dev/test escape hatch: allow loopback/private targets only when explicitly opted in.
    if allow_local_webhooks() {
        return true;
    }
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    // IPv6 hosts come back bracketed; strip before parsing as an address.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_public_ipv4(v4),
        Ok(IpAddr::V6(v6)) => is_public_ipv6(v6),
        Err(_) => is_public_hostname(host),
    }
}

/// Whether the URL carries a non-empty authority between `://` and the start of the path.
fn has_authority(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.find(['/', '?', '#']).map_or(rest, |end| &rest[..end]);
    !authority.is_empty()
}

pub fn allow_local_webhooks() -> bool {
    std::env::var("OCTO_ALLOW_LOCAL_WEBHOOKS").as_deref() == Ok("1")
}

/// Hostname blocklist; a trailing root dot (`localhost.`) resolves identically so is ignored.
fn is_public_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    !(host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local"))
}

/// IPv4: reject unspecified/"this network" (0/8), loopback, private, link-local (incl. cloud
/// metadata 169.254.169.254), CGNAT (100.64/10), reserved/documentation ranges, broadcast and
/// multicast.
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && ip.octets()[2] == 0)
        || (a == 192 && b == 0 && ip.octets()[2] == 2)
        || (a == 198 && b == 51 && ip.octets()[2] == 100)
        || (a == 203 && b == 0 && ip.octets()[2] == 113)
        || (a == 198 && (18..=19).contains(&b))
        || a >= 240
        || ip.is_broadcast()
        || ip.is_multicast())
}

/// IPv6: an address embedding an IPv4 one — mapped (`::ffff:a.b.c.d`) or compatible
/// (`::a.b.c.d`) — is judged by that IPv4, since that's what the socket reaches. Otherwise
/// reject unspecified (`::`), loopback, link-local (fe80::/10), unique-local (fc00::/7) and
/// multicast.
fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    // `to_ipv4` covers the IPv4-mapped (`::ffff:a.b.c.d`) *and* the deprecated IPv4-compatible
    // (`::a.b.c.d`) forms; `to_ipv4_mapped` misses the latter, which let `::127.0.0.1` through.
    if let Some(v4) = ip.to_ipv4() {
        return is_public_ipv4(v4);
    }
    let first = ip.segments()[0];
    !(ip.is_unspecified()
        || ip.is_loopback()
        || (first & 0xffc0) == 0xfe80
        || (first & 0xfe00) == 0xfc00
        || ip.is_multicast())
}

#[cfg(test)]
mod tests {
    use super::{
        is_safe_url, parse_auto_disable_after, parse_retry_after, redact_url, response_snippet,
        RESPONSE_SNIPPET_MAX_BYTES,
    };
    use std::time::Duration;

    #[test]
    fn auto_disable_threshold_parses_only_positive_integers() {
        assert_eq!(parse_auto_disable_after(Some("5")), Some(5));
        assert_eq!(parse_auto_disable_after(Some(" 3 ")), Some(3));
        assert_eq!(parse_auto_disable_after(Some("0")), None);
        assert_eq!(parse_auto_disable_after(Some("-2")), None);
        assert_eq!(parse_auto_disable_after(Some("ten")), None);
        assert_eq!(parse_auto_disable_after(None), None);
    }

    #[test]
    fn retry_after_accepts_delta_seconds_and_clamps_to_the_ceiling() {
        assert_eq!(parse_retry_after("0"), Some(Duration::ZERO));
        assert_eq!(parse_retry_after(" 5 "), Some(Duration::from_secs(5)));
        assert_eq!(parse_retry_after("3600"), Some(super::RETRY_AFTER_MAX));
        assert_eq!(parse_retry_after("99999999999999999999999"), None);
    }

    #[test]
    fn retry_after_falls_back_on_malformed_or_date_values() {
        for raw in [
            "",
            "-1",
            "+5",
            "1.5",
            "soon",
            "Wed, 21 Oct 2026 07:28:00 GMT",
        ] {
            assert_eq!(parse_retry_after(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn redact_url_logs_only_scheme_host_and_port() {
        // Query tokens, path secrets, userinfo and fragments must not reach logs.
        assert_eq!(
            redact_url("https://hooks.example.com/services/T0/SECRET?token=abc#frag"),
            "https://hooks.example.com"
        );
        assert_eq!(
            redact_url("https://user:pass@example.org:8443/x"),
            "https://example.org:8443"
        );
        assert_eq!(redact_url("not a url"), "<unparseable>");
    }

    // --- Standard Public URLs ---
    #[test]
    fn test_standard_public_urls() {
        assert!(is_safe_url("https://api.customer.com/webhooks"));
        assert!(is_safe_url("http://example.org:8080/hook"));
        assert!(is_safe_url("http://172.15.0.1/x"));
        assert!(is_safe_url("http://172.32.0.1/x"));
        assert!(is_safe_url("https://93.184.216.34/webhook"));
    }

    #[test]
    fn reserved_ipv4_ranges_are_rejected() {
        for url in [
            "http://192.0.0.1/hook",
            "http://192.0.2.1/hook",
            "http://198.51.100.1/hook",
            "http://203.0.113.1/hook",
            "http://198.18.0.1/hook",
            "http://198.19.255.255/hook",
            "http://240.0.0.1/hook",
            "http://255.255.255.254/hook",
        ] {
            assert!(!is_safe_url(url), "{url} should be rejected");
        }
        assert!(is_safe_url("https://8.8.8.8/hook"));
    }

    // --- IPv4 Literal Forms (Dotted, Decimal, Hex, Octal) ---
    #[test]
    fn test_ipv4_literal_forms() {
        // Standard dotted decimal loopback
        assert!(!is_safe_url("http://127.0.0.1:9000"));
        assert!(!is_safe_url("http://127.0.0.2/hook"));
        assert!(!is_safe_url("http://127.1.2.3/hook"));

        // Private ranges (RFC 1918)
        assert!(!is_safe_url("http://10.0.0.5/x"));
        assert!(!is_safe_url("http://192.168.1.10/x"));
        assert!(!is_safe_url("http://172.16.5.5/x"));
        assert!(!is_safe_url("http://172.31.255.255/x"));

        // Carrier-grade NAT (100.64.0.0/10)
        assert!(!is_safe_url("http://100.64.5.5/x"));
        assert!(!is_safe_url("http://100.127.255.255/x"));

        // Alternative representations (decimal integer, hex, octal)
        assert!(!is_safe_url("http://2130706433/hook"));
        assert!(!is_safe_url("http://0x7f000001/hook"));
        assert!(!is_safe_url("http://0x7f.0.0.1/hook"));
        assert!(!is_safe_url("http://0177.0.0.1/hook"));
    }

    // --- IPv6 Forms (Loopback, Unique Local) ---
    #[test]
    fn test_ipv6_forms() {
        // Loopback
        assert!(!is_safe_url("http://[::1]/hook"));
        assert!(!is_safe_url("http://[0:0:0:0:0:0:0:1]/hook"));

        // Unique local (fc00::/7)
        assert!(!is_safe_url("http://[fc00::1]/hook"));
        assert!(!is_safe_url("http://[fd00::1]/hook"));
        assert!(!is_safe_url("http://[fd12:3456:789a::1]/hook"));
    }

    // --- IPv4-Mapped and IPv4-Compatible IPv6 Forms ---
    #[test]
    fn test_ipv4_mapped_and_compatible_ipv6_forms() {
        // IPv4-mapped with dotted decimal
        assert!(!is_safe_url("http://[::ffff:127.0.0.1]/hook"));
        assert!(!is_safe_url("http://[::ffff:10.0.0.1]/hook"));
        assert!(!is_safe_url("http://[::ffff:192.168.1.1]/hook"));
        assert!(!is_safe_url("http://[::ffff:169.254.169.254]/hook"));

        // IPv4-mapped with hex representation (7f00:1 == 127.0.0.1)
        assert!(!is_safe_url("http://[::ffff:7f00:1]/hook"));

        // IPv4-compatible
        assert!(!is_safe_url("http://[::127.0.0.1]/hook"));
        assert!(!is_safe_url("http://[::10.0.0.1]/hook"));
    }

    // --- Link-Local Addresses (IPv4 and IPv6) ---
    #[test]
    fn test_link_local_addresses() {
        // IPv4 link-local (169.254.0.0/16 including AWS/cloud metadata)
        assert!(!is_safe_url("http://169.254.169.254/latest/meta-data"));
        assert!(!is_safe_url("http://169.254.1.1/x"));

        // IPv6 link-local (fe80::/10)
        assert!(!is_safe_url("http://[fe80::1]/hook"));
        assert!(!is_safe_url("http://[febf::ffff]/hook"));
    }

    // --- Unspecified Addresses (0.0.0.0 and ::) ---
    #[test]
    fn test_unspecified_addresses() {
        // IPv4 0.0.0.0
        assert!(!is_safe_url("http://0.0.0.0/hook"));
        assert!(!is_safe_url("http://0.0.0.0:8080/hook"));
        assert!(!is_safe_url("http://0/hook"));

        // IPv6 ::
        assert!(!is_safe_url("http://[::]/hook"));
        assert!(!is_safe_url("http://[0:0:0:0:0:0:0:0]/hook"));
    }

    // --- Hostnames, Local Domains, and DNS Boundary Scope ---
    #[test]
    fn test_hostnames_and_dns_scope_boundary() {
        // Obvious local hostnames and mDNS domains are blocked syntactically
        assert!(!is_safe_url("http://localhost/hook"));
        assert!(!is_safe_url("http://localhost:3000/hook"));
        assert!(!is_safe_url("http://app.localhost/hook"));
        assert!(!is_safe_url("http://db.internal.local/x"));
        assert!(!is_safe_url("http://service.local/webhook"));

        // Scope boundary: arbitrary hostnames (e.g., custom domains that might resolve
        // to private IPs via DNS) are permitted by syntactic validation; DNS resolution
        // and rebind protection are explicitly the responsibility of the HTTP client.
        assert!(is_safe_url("https://internal-service.example.com/webhook"));
        assert!(is_safe_url("https://webhook.acme-corp.com/events"));
    }

    // --- Invalid and Malformed URLs ---
    #[test]
    fn test_invalid_and_malformed_urls() {
        assert!(!is_safe_url("ftp://example.com"));
        assert!(!is_safe_url("javascript:alert(1)"));
        assert!(!is_safe_url("not-a-url"));
        assert!(!is_safe_url("http:///empty-host"));
        assert!(!is_safe_url("http://[invalid-ipv6]/hook"));
    }

    #[test]
    fn is_safe_url_rejects_ipv4_mapped_ipv6_loopback() {
        assert!(!is_safe_url("http://[::ffff:127.0.0.1]/hook"));
        // The hex spelling reqwest normalises to — previously slipped past the string check.
        assert!(!is_safe_url("http://[::ffff:7f00:1]/hook"));
        assert!(!is_safe_url("http://[::ffff:10.0.0.1]/hook"));
        assert!(!is_safe_url(
            "http://[::ffff:169.254.169.254]/latest/meta-data"
        ));
        assert!(!is_safe_url("http://[::ffff:a9fe:a9fe]/latest/meta-data"));
    }

    #[test]
    fn is_safe_url_rejects_the_unspecified_address() {
        assert!(!is_safe_url("http://0.0.0.0/hook"));
        assert!(!is_safe_url("http://0.0.0.0:8080/hook"));
        assert!(!is_safe_url("http://[::]/hook"));
        assert!(!is_safe_url("http://[::ffff:0.0.0.0]/hook"));
        // Shorthand forms the URL parser expands to 0.0.0.0 / 127.0.0.1.
        assert!(!is_safe_url("http://0/hook"));
        assert!(!is_safe_url("http://2130706433/hook"));
        assert!(!is_safe_url("http://0x7f.1/hook"));
    }

    #[test]
    fn is_safe_url_still_accepts_a_normal_public_https_url() {
        assert!(is_safe_url("https://api.customer.com/webhooks"));
        assert!(is_safe_url("https://8.8.8.8/hook"));
        assert!(is_safe_url("https://[2606:4700:4700::1111]/hook"));
        assert!(is_safe_url("https://[::ffff:8.8.8.8]/hook"));
    }

    #[test]
    fn blocks_trailing_dot_localhost() {
        assert!(!is_safe_url("http://localhost./hook"));
    }

    #[test]
    fn response_snippet_redacts_secrets_and_caps_size() {
        let body = format!("echo sig=abc123 secret=s3cr3t {}", "x".repeat(4096));
        let snippet = response_snippet(body.as_bytes(), &["abc123", "s3cr3t"]).unwrap();
        assert!(!snippet.contains("abc123") && !snippet.contains("s3cr3t"));
        assert!(snippet.len() <= RESPONSE_SNIPPET_MAX_BYTES);
        assert_eq!(response_snippet(b"", &["abc123"]), None);
    }

    #[test]
    fn response_snippet_truncates_on_a_char_boundary() {
        let body = "é".repeat(RESPONSE_SNIPPET_MAX_BYTES);
        let snippet = response_snippet(body.as_bytes(), &[]).unwrap();
        assert!(snippet.len() <= RESPONSE_SNIPPET_MAX_BYTES);
        assert!(snippet.chars().all(|c| c == 'é'));
    }

    #[test]
    fn response_snippet_cut_lands_inside_a_two_byte_char() {
        // "a" + 1000×"é" is 2001 bytes; the byte-1024 cut falls inside an "é", so it backs off to 1023.
        let body = format!("a{}", "é".repeat(1000));
        let snippet = response_snippet(body.as_bytes(), &[]).unwrap();
        assert_eq!(snippet.len(), 1023);
        assert!(snippet.starts_with('a') && snippet[1..].chars().all(|c| c == 'é'));
    }

    #[test]
    fn response_snippet_cut_lands_inside_a_three_byte_char() {
        // 1024 % 3 == 1, so the cut lands one byte into a "€" and must back off to 1023.
        let snippet = response_snippet("€".repeat(500).as_bytes(), &[]).unwrap();
        assert_eq!(snippet.len(), 1023);
        assert!(snippet.chars().all(|c| c == '€'));
    }

    #[test]
    fn response_snippet_cut_lands_inside_a_four_byte_char() {
        // Prefix of 2 bytes shifts the cut to 1024 - 2 = 1022 within the 4-byte emoji run.
        let body = format!("ab{}", "😀".repeat(400));
        let snippet = response_snippet(body.as_bytes(), &[]).unwrap();
        assert!(snippet.len() <= RESPONSE_SNIPPET_MAX_BYTES);
        assert_eq!(snippet.len(), 1022);
        assert!(snippet.starts_with("ab") && snippet[2..].chars().all(|c| c == '😀'));
    }

    #[test]
    fn response_snippet_handles_a_raw_prefix_cut_mid_character() {
        // The network reader can stop mid-char; the lossy decode must still yield valid UTF-8 within the cap.
        let raw = "€".repeat(1000);
        let cut = &raw.as_bytes()[..2048];
        let snippet = response_snippet(cut, &[]).unwrap();
        assert!(snippet.len() <= RESPONSE_SNIPPET_MAX_BYTES);
        assert!(snippet.chars().all(|c| c == '€'));
    }
}
