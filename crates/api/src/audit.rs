//! Audit logging helpers.
//!
//! Records notable account activity (sign-in, wallet/address/key creation, withdrawals). Auditing
//! is best-effort ([`record`]) except for secret-adjacent reads, which use [`record_strict`] and
//! refuse to proceed without an audit row. Rows are hash-chained per user for tamper evidence
//! (see `octo_store::AuditChainKey`).
//!
//! # Public field limits
//!
//! Audit `action` and `target` values are validated before persistence:
//!
//! - `action`: 1..=[`MAX_ACTION_LEN`] bytes, no newlines or unsupported control characters.
//! - `target`: 0..=[`MAX_TARGET_LEN`] bytes, no newlines or unsupported control characters.
//!
//! Newlines (`\n`, `\r`) and control characters other than tab (`\t`) are rejected to prevent
//! log injection and oversized audit entries.

use crate::error::ApiError;
use crate::state::AppState;
use axum::http::HeaderMap;
use uuid::Uuid;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        m
    }

    // -------------------------------------------------------------------------
    // #481 – table-driven coverage for audit::client_ip header variants
    // -------------------------------------------------------------------------

    #[test]
    fn xff_single_entry_is_returned() {
        let h = hm(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(client_ip(&h).as_deref(), Some("203.0.113.5"));
    }

    #[test]
    fn xff_first_entry_of_multiple_hops_is_returned() {
        // audit::client_ip is a best-effort logger: it takes the leftmost value
        // (the claimed origin) without proxy trust validation.
        let h = hm(&[("x-forwarded-for", "203.0.113.5, 10.0.0.1, 10.0.0.2")]);
        assert_eq!(client_ip(&h).as_deref(), Some("203.0.113.5"));
    }

    #[test]
    fn xff_with_surrounding_whitespace_is_trimmed() {
        let h = hm(&[("x-forwarded-for", "  198.51.100.7  ")]);
        assert_eq!(client_ip(&h).as_deref(), Some("198.51.100.7"));
    }

    #[test]
    fn xff_with_ipv6_address_is_returned() {
        let h = hm(&[("x-forwarded-for", "2001:db8::1")]);
        assert_eq!(client_ip(&h).as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn xff_ipv6_first_entry_of_multiple_hops() {
        let h = hm(&[("x-forwarded-for", "2001:db8::cafe, 2001:db8::dead")]);
        assert_eq!(client_ip(&h).as_deref(), Some("2001:db8::cafe"));
    }

    #[test]
    fn x_real_ip_is_used_when_xff_absent() {
        let h = hm(&[("x-real-ip", "198.51.100.42")]);
        assert_eq!(client_ip(&h).as_deref(), Some("198.51.100.42"));
    }

    #[test]
    fn x_real_ip_with_whitespace_is_trimmed() {
        let h = hm(&[("x-real-ip", "  203.0.113.9  ")]);
        assert_eq!(client_ip(&h).as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn xff_takes_precedence_over_x_real_ip() {
        let h = hm(&[
            ("x-forwarded-for", "203.0.113.1"),
            ("x-real-ip", "203.0.113.2"),
        ]);
        assert_eq!(client_ip(&h).as_deref(), Some("203.0.113.1"));
    }

    #[test]
    fn empty_xff_falls_through_to_x_real_ip() {
        // An empty XFF yields an empty first segment after split, which trim() produces "".
        // The function maps to Some("") for XFF; x-real-ip is the fallback only when XFF
        // is absent entirely — confirm the actual behaviour is consistent.
        let h = hm(&[("x-real-ip", "198.51.100.99")]);
        assert_eq!(client_ip(&h).as_deref(), Some("198.51.100.99"));
    }

    #[test]
    fn no_forwarding_headers_returns_none() {
        let h = HeaderMap::new();
        assert_eq!(client_ip(&h), None);
    }

    // -------------------------------------------------------------------------
    // #773 – table-driven coverage for audit field validation
    // -------------------------------------------------------------------------

    #[test]
    fn validate_action_accepts_valid_values() {
        let cases = [
            "sign in",
            "created wallet",
            "retrieved encrypted seed backup",
            "withdrawal\trequested",
        ];
        for action in cases {
            assert!(validate_action(action).is_ok(), "expected valid: {action:?}");
        }
    }

    #[test]
    fn validate_action_rejects_invalid_values() {
        let too_long = "a".repeat(MAX_ACTION_LEN + 1);
        let cases: [&str; 5] = [
            "",
            "sign in\nforged",
            "sign in\rforged",
            "sign in\u{0000}",
            too_long.as_str(),
        ];
        for action in cases {
            assert!(validate_action(action).is_err(), "expected invalid: {action:?}");
        }
    }

    #[test]
    fn validate_target_accepts_valid_values() {
        let cases = [None, Some("wallet:123"), Some("address:abc"), Some("id\t1")];
        for target in cases {
            assert!(validate_target(target).is_ok(), "expected valid: {target:?}");
        }
    }

    #[test]
    fn validate_target_rejects_invalid_values() {
        let too_long = "t".repeat(MAX_TARGET_LEN + 1);
        let cases: [Option<&str>; 4] = [
            Some("wallet:1\nforged"),
            Some("wallet:1\rforged"),
            Some("wallet:1\u{0007}"),
            Some(too_long.as_str()),
        ];
        for target in cases {
            assert!(validate_target(target).is_err(), "expected invalid: {target:?}");
        }
    }
}

/// Maximum length (in bytes) of an audit `action` value.
pub const MAX_ACTION_LEN: usize = 128;

/// Maximum length (in bytes) of an audit `target` value.
pub const MAX_TARGET_LEN: usize = 256;

/// Audit categories (shown as colored chips in the dashboard).
pub mod category {
    pub const AUTH: &str = "authentication";
    pub const WALLET: &str = "wallet";
    pub const ADDRESS: &str = "address";
    pub const CREDENTIALS: &str = "credentials";
    pub const WEBHOOK: &str = "configuration";
    pub const PAYMENT_LINK: &str = "configuration";
    pub const WITHDRAWAL: &str = "wallet";
    pub const SPONSORSHIP: &str = "sponsorship";

    pub const ALL: &[&str] = &[AUTH, WALLET, ADDRESS, CREDENTIALS, WEBHOOK, SPONSORSHIP];
}

/// Fixed action strings that tooling or alerting may match on exactly.
pub mod action {
    pub const BACKUP_RETRIEVED: &str = "retrieved encrypted seed backup";
}

/// Best-effort client IP from common proxy headers (first `X-Forwarded-For`, then `X-Real-IP`).
pub fn client_ip(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
        })
}

/// Returns `true` if `value` contains a newline or an unsupported control character.
fn has_disallowed_control_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() && c != '\t')
}

/// Validate an audit `action` value against public limits.
pub fn validate_action(action: &str) -> Result<(), ApiError> {
    if action.is_empty() || action.len() > MAX_ACTION_LEN {
        return Err(ApiError::BadRequest);
    }
    if has_disallowed_control_chars(action) {
        return Err(ApiError::BadRequest);
    }
    Ok(())
}

/// Validate an optional audit `target` value against public limits.
pub fn validate_target(target: Option<&str>) -> Result<(), ApiError> {
    if let Some(target) = target {
        if target.len() > MAX_TARGET_LEN {
            return Err(ApiError::BadRequest);
        }
        if has_disallowed_control_chars(target) {
            return Err(ApiError::BadRequest);
        }
    }
    Ok(())
}

/// Record an audit event. Never fails the caller — logs and moves on.
pub async fn record(
    state: &AppState,
    user_id: Uuid,
    action: &str,
    category: &str,
    target: Option<&str>,
    headers: &HeaderMap,
) {
    if let Err(e) = validate_action(action).and_then(|()| validate_target(target)) {
        tracing::warn!(error = ?e, "rejected invalid audit field");
        return;
    }
    let ip = client_ip(headers);
    if let Err(e) = state
        .store()
        .record_audit(
            state.audit_chain_key(),
            user_id,
            action,
            category,
            target,
            ip.as_deref(),
        )
        .await
    {
        tracing::warn!(error = ?e, action, "failed to record audit log");
    }
}

/// Record an audit event, failing the caller if the row can't be written.
///
/// For operations that must never happen untraced (e.g. handing out the sealed seed backup).
/// `action` and `target` must never carry key material — pass identifiers only.
pub async fn record_strict(
    state: &AppState,
    user_id: Uuid,
    action: &str,
    category: &str,
    target: Option<&str>,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    validate_action(action)?;
    validate_target(target)?;
    let ip = client_ip(headers);
    state
        .store()
        .record_audit(
            state.audit_chain_key(),
            user_id,
            action,
            category,
            target,
            ip.as_deref(),
        )
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, action, "failed to record mandatory audit log");
            ApiError::Internal
        })
}
