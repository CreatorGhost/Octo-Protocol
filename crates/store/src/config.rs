//! Connection-pool tuning, read from the environment at startup.

use std::time::Duration;

/// Pool sizing and per-connection timeouts for [`crate::Store::connect_with`].
///
/// | Variable | Default | Meaning |
/// |---|---|---|
/// | `DB_MAX_CONNECTIONS` | 10 | Pool size shared by the API and ingest in one process |
/// | `DB_ACQUIRE_TIMEOUT_SECS` | 30 | Max wait for a free pooled connection |
/// | `DB_IDLE_TIMEOUT_SECS` | 600 | Idle connections above the minimum are closed after this |
/// | `DB_STATEMENT_TIMEOUT_SECS` | 30 | Server-side cap per statement; `0` disables it |
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreConfig {
    pub max_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Duration,
    /// Zero means no statement timeout (Postgres semantics).
    pub statement_timeout: Duration,
}

/// Upper bound on `DB_MAX_CONNECTIONS`; Postgres' own default `max_connections` is 100.
const MAX_POOL_SIZE: u32 = 1_000;

/// Largest whole-second statement timeout Postgres accepts (`i32::MAX` ms, rounded down).
const MAX_STATEMENT_TIMEOUT_SECS: u64 = 2_147_483;

/// An env var held a value outside its accepted range.
#[derive(Debug, thiserror::Error)]
#[error("{var} must be {expected} (got {value:?})")]
pub struct StoreConfigError {
    pub var: &'static str,
    pub expected: &'static str,
    pub value: String,
}

impl Default for StoreConfig {
    /// Pool values match sqlx's defaults and the previously hardcoded `max_connections(10)`.
    fn default() -> Self {
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(600),
            statement_timeout: Duration::from_secs(30),
        }
    }
}

impl StoreConfig {
    /// Read the `DB_*` variables; unset falls back to [`StoreConfig::default`], invalid fails.
    pub fn from_env() -> Result<Self, StoreConfigError> {
        let d = Self::default();
        Ok(Self {
            max_connections: parse_env(
                "DB_MAX_CONNECTIONS",
                d.max_connections,
                "an integer between 1 and 1000",
                |n: &u32| (1..=MAX_POOL_SIZE).contains(n),
            )?,
            acquire_timeout: secs_env(
                "DB_ACQUIRE_TIMEOUT_SECS",
                d.acquire_timeout,
                "a whole number of seconds >= 1",
                |s| *s >= 1,
            )?,
            idle_timeout: secs_env(
                "DB_IDLE_TIMEOUT_SECS",
                d.idle_timeout,
                "a whole number of seconds >= 1",
                |s| *s >= 1,
            )?,
            statement_timeout: secs_env(
                "DB_STATEMENT_TIMEOUT_SECS",
                d.statement_timeout,
                "a whole number of seconds between 0 and 2147483 (0 disables)",
                |s| *s <= MAX_STATEMENT_TIMEOUT_SECS,
            )?,
        })
    }
}

/// Parse a duration-in-seconds env var with a range check.
fn secs_env(
    var: &'static str,
    default: Duration,
    expected: &'static str,
    valid: impl Fn(&u64) -> bool,
) -> Result<Duration, StoreConfigError> {
    parse_env(var, default.as_secs(), expected, valid).map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each test uses its own variable name so parallel tests never race on the environment.
    fn statement_timeout(var: &'static str, raw: &str) -> Result<Duration, StoreConfigError> {
        std::env::set_var(var, raw);
        secs_env(var, Duration::ZERO, "x", |s| *s <= MAX_STATEMENT_TIMEOUT_SECS)
    }

    #[test]
    fn statement_timeout_accepts_zero_and_postgres_max() {
        assert_eq!(statement_timeout("OCTO_TEST_STMT_ZERO", "0").unwrap(), Duration::ZERO);
        let max = statement_timeout("OCTO_TEST_STMT_MAX", "2147483");
        assert_eq!(max.unwrap(), Duration::from_secs(2_147_483));
    }

    #[test]
    fn statement_timeout_rejects_value_postgres_cannot_store() {
        let err = statement_timeout("OCTO_TEST_STMT_OVER", "2147484").unwrap_err();
        assert_eq!(err.var, "OCTO_TEST_STMT_OVER");
        assert_eq!(err.value, "2147484");
    }

    #[test]
    fn unset_falls_back_to_default_and_garbage_is_rejected() {
        std::env::remove_var("OCTO_TEST_UNSET");
        let d = Duration::from_secs(7);
        assert_eq!(secs_env("OCTO_TEST_UNSET", d, "x", |s| *s >= 1).unwrap(), d);
        assert!(statement_timeout("OCTO_TEST_GARBAGE", "soon").is_err());
    }
}

/// Read `var`, returning `default` when unset and an error when unparsable or out of range.
fn parse_env<T: std::str::FromStr>(
    var: &'static str,
    default: T,
    expected: &'static str,
    valid: impl Fn(&T) -> bool,
) -> Result<T, StoreConfigError> {
    let Ok(raw) = std::env::var(var) else {
        return Ok(default);
    };
    match raw.trim().parse::<T>() {
        Ok(v) if valid(&v) => Ok(v),
        _ => Err(StoreConfigError {
            var,
            expected,
            value: raw,
        }),
    }
}
