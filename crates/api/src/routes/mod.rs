//! HTTP route handlers.

pub mod account;
pub mod addresses;
pub mod apikeys;
pub mod audit;
pub mod payment_links;
pub mod sessions;
pub mod sponsor;
pub mod sponsorship;
pub mod submit;
pub mod transactions_csv;
pub mod trustlines;
pub mod uploads;
pub mod wallets;
pub mod webhooks;
pub mod whitelist;
pub mod withdrawals;

use axum::http::Uri;

/// Error returned when a query string is malformed or ambiguous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryValidationError {
    pub message: String,
}

impl QueryValidationError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Validate a raw query string at the route boundary before route-specific parsing.
///
/// Rejects duplicate parameter names, malformed percent-escapes, and invalid
/// key/value encodings so ambiguous caller-controlled input never reaches the
/// store or tracing layers.
pub fn validate_query(raw_query: Option<&str>) -> Result<(), QueryValidationError> {
    let Some(query) = raw_query else {
        return Ok(());
    };

    if query.is_empty() {
        return Ok(());
    }

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(QueryValidationError::new("malformed query parameter"));
        }

        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (pair, None),
        };

        let key = decode_query_component(raw_key)?;
        if key.is_empty() {
            return Err(QueryValidationError::new("empty query parameter name"));
        }

        if let Some(value) = raw_value {
            decode_query_component(value)?;
        }

        if !seen.insert(key) {
            return Err(QueryValidationError::new("duplicate query parameter"));
        }
    }

    Ok(())
}

/// Validate the query string of a request URI.
pub fn validate_uri_query(uri: &Uri) -> Result<(), QueryValidationError> {
    validate_query(uri.query())
}

fn decode_query_component(raw: &str) -> Result<String, QueryValidationError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(QueryValidationError::new("malformed percent-escape"));
                }
                let hi = hex_value(bytes[i + 1])
                    .ok_or_else(|| QueryValidationError::new("malformed percent-escape"))?;
                let lo = hex_value(bytes[i + 2])
                    .ok_or_else(|| QueryValidationError::new("malformed percent-escape"))?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }

    String::from_utf8(out).map_err(|_| QueryValidationError::new("invalid utf-8 in query"))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_query() {
        assert!(validate_query(Some("limit=10&offset=20")).is_ok());
        assert!(validate_query(Some("name=hello+world&tag=a%20b")).is_ok());
        assert!(validate_query(None).is_ok());
        assert!(validate_query(Some("")).is_ok());
    }

    #[test]
    fn rejects_duplicate_keys() {
        assert!(validate_query(Some("limit=10&limit=20")).is_err());
        assert!(validate_query(Some("a=1&b=2&a=3")).is_err());
        assert!(validate_query(Some("name=x&na%6De=y")).is_err());
    }

    #[test]
    fn rejects_malformed_escapes() {
        assert!(validate_query(Some("name=%")).is_err());
        assert!(validate_query(Some("name=%2")).is_err());
        assert!(validate_query(Some("name=%zz")).is_err());
        assert!(validate_query(Some("name=%FF")).is_err());
    }

    #[test]
    fn rejects_empty_or_unknown_shapes() {
        assert!(validate_query(Some("=value")).is_err());
        assert!(validate_query(Some("a=1&&b=2")).is_err());
    }
}
