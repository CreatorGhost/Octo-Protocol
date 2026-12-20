//! Shared resilience primitives for Horizon HTTP calls.
//!
//! # Components
//!
//! - [`RetryPolicy`]: exponential backoff with jitter for transient failures. Used exclusively on
//!   **read-only** Horizon calls (balances, account sequence, payments). Never applied to
//!   `submit_transaction` — see the "Submit asymmetry" section below.
//!
//! - [`CircuitBreaker`]: after `failure_threshold` consecutive failures the circuit **opens**,
//!   short-circuiting further calls with [`CircuitError::Open`] for `reset_timeout` seconds.
//!   After the cool-down the circuit moves to **half-open**: exactly one probe call is attempted
//!   (concurrent callers still see `Open`); success closes it, failure re-opens it.
//!
//! - [`execute`] / [`execute_cancellable`]: run an upstream call through the breaker and the
//!   retry policy. Dropping the returned future cancels it (the in-flight upstream future and
//!   any pending backoff sleep are dropped with it), and the cancellable variant additionally
//!   watches a `CancellationToken`, so a caller that gives up stops retries **promptly**: the
//!   in-flight upstream call is abandoned, the rest of the backoff delay is skipped, and the
//!   abandoned attempt is not recorded as a breaker failure.
//!
//! # Submit asymmetry — why submit_transaction is never retried
//!
//! Horizon's `POST /transactions` is **not idempotent** from the client's perspective:
//!
//! 1. Horizon receives the XDR and broadcasts it to the network.
//! 2. The network accepts it and closes the ledger.
//! 3. **Before** Horizon can send back `200 OK`, the client's TCP connection times out (or the
//!    Horizon node restarts, crashes, etc.).
//! 4. The client sees an error — but the transaction has already landed on-chain.
//!
//! If the client retries, it submits the same transaction a second time. For a payment this is
//! catastrophic: the second submission will either:
//!   - succeed (double-spend), because the sequence number was bumped by the first, or more
//!     commonly
//!   - fail with `tx_bad_seq` — but by then the caller has already wasted time retrying and the
//!     caller-level error-handling is confused about whether the payment landed.
//!
//! The correct response to a transport error on `submit_transaction` is to **query the ledger**
//! by hash to determine whether the transaction actually landed, and act accordingly. That query
//! path lives in the caller (API route / withdrawal handler) and is outside this crate's scope.
//!
//! The circuit breaker **does** apply to submission (it counts failures and opens when Horizon is
//! clearly down), but the retry policy explicitly does not.
#![forbid(unsafe_code)]

use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::warn;

// ---------------------------------------------------------------------------
// Trace-context propagation
// ---------------------------------------------------------------------------

/// Produces trace-context headers (W3C `traceparent` / `tracestate`) for the current span.
pub type TraceInjector = fn() -> Vec<(String, String)>;

static TRACE_INJECTOR: OnceLock<TraceInjector> = OnceLock::new();

/// Install the process-wide injector used by every Horizon client (issue #468). Set once by the
/// binary when trace export is enabled; returns `false` if one was already installed.
pub fn set_trace_injector(injector: TraceInjector) -> bool {
    TRACE_INJECTOR.set(injector).is_ok()
}

/// Headers to attach to an outbound call so the callee joins the current trace. Empty (and free)
/// unless an injector is installed. Carries trace ids only — never baggage or span attributes.
pub fn trace_headers() -> Vec<(String, String)> {
    TRACE_INJECTOR.get().map(|inject| inject()).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Policy controlling retry behaviour for **read-only** Horizon calls.
///
/// # Defaults
/// - `max_attempts`: 3 (initial attempt + 2 retries)
/// - `base_delay_ms`: 200 ms
/// - `max_delay_ms`: 5 000 ms
/// - `multiplier`: 2.0 (doubles each attempt)
/// - `jitter_factor`: 0.2 (±20 % random jitter to avoid thundering herd)
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Total number of attempts (including the first). Must be ≥ 1.
    pub max_attempts: u32,
    /// Initial delay before the first retry, in milliseconds.
    pub base_delay_ms: u64,
    /// Upper bound on the delay, in milliseconds.
    pub max_delay_ms: u64,
    /// Backoff multiplier applied to the delay on each retry.
    pub multiplier: f64,
    /// Jitter fraction — a random value in `[0, jitter_factor)` of the current delay is added
    /// (or subtracted) so concurrent requests don't all retry at the same moment.
    pub jitter_factor: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 200,
            max_delay_ms: 5_000,
            multiplier: 2.0,
            jitter_factor: 0.2,
        }
    }
}

impl RetryPolicy {
    /// Compute the delay before attempt number `attempt` (0-indexed: attempt 0 = first retry).
    ///
    /// Invariant: never panics and never exceeds `max_delay_ms`, whatever `attempt` is passed.
    pub fn delay_for(&self, attempt: u32) -> Duration {
        let base = self.base_delay_ms as f64;
        let max = self.max_delay_ms as f64;
        // Saturate rather than wrap: `attempt as i32` turned huge attempts into negative powers.
        let exponent = i32::try_from(attempt).unwrap_or(i32::MAX);
        // A zero base stays zero instead of becoming 0 × ∞ = NaN once the power overflows.
        let exp = if base == 0.0 {
            0.0
        } else {
            base * self.multiplier.powi(exponent)
        };
        // Clamp before any further arithmetic; a NaN (bad multiplier) backs off fully.
        let capped = if exp.is_nan() {
            max
        } else {
            exp.clamp(0.0, max)
        };
        // Simple pseudo-jitter: use the attempt index as a cheap entropy source.
        // In production this is fine — the goal is just to spread bursts out, not
        // to be cryptographically random.
        // A NaN or infinite jitter factor would otherwise collapse the delay to zero.
        let jitter_factor = if self.jitter_factor.is_finite() { self.jitter_factor } else { 0.0 };
        let jitter_range = capped * jitter_factor;
        let jitter = if attempt % 2 == 0 {
            jitter_range * 0.5
        } else {
            jitter_range * -0.5
        };
        // Jitter must not push past the documented upper bound either.
        // Compare in integers: `max` as f64 can round above `max_delay_ms` past 2^53.
        let ms = ((capped + jitter).clamp(0.0, max) as u64).min(self.max_delay_ms);
        Duration::from_millis(ms)
    }
}

// ---------------------------------------------------------------------------
// Circuit breaker state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CbState {
    Closed,
    Open {
        opened_at: Instant,
    },
    /// A single probe is in flight; it was claimed at `probe_started`.
    HalfOpen {
        probe_started: Instant,
    },
}

/// Shared, thread-safe circuit-breaker state.
#[derive(Debug)]
struct CbInner {
    state: CbState,
    consecutive_failures: u32,
}

/// A circuit breaker that wraps concurrent Horizon calls.
///
/// # State machine
///
/// ```text
///  Closed ──[failure_threshold failures]──▶ Open
///    ▲                                         │
///    │                                    [reset_timeout]
///    │                                         │
///    └──[success]── HalfOpen ◀────────────────┘
///                     │
///               [next failure]
///                     │
///                     ▼
///                   Open (re-opens)
/// ```
///
/// In the **Closed** state every call passes through. In the **Open** state every call returns
/// [`CircuitError::Open`] immediately — no network request is made. After `reset_timeout` the
/// breaker becomes **HalfOpen** and allows one probe call through; success → Closed, failure →
/// Open again.
///
/// Results reported while **Open** are stale (calls admitted before the trip) and are ignored, so
/// they cannot close the circuit early or extend the cool-down.
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    inner: Arc<Mutex<CbInner>>,
    /// How many consecutive failures before opening.
    pub failure_threshold: u32,
    /// How long the circuit stays open before allowing a probe.
    pub reset_timeout: Duration,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, reset_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CbInner {
                state: CbState::Closed,
                consecutive_failures: 0,
            })),
            failure_threshold,
            reset_timeout,
        }
    }

    /// Check whether a call may proceed. Returns `Err(CircuitError::Open)` when the circuit is
    /// open and the cool-down has not elapsed yet.
    ///
    /// Single-probe guarantee: once the cool-down elapses, exactly one caller claims the probe
    /// slot — the Open → HalfOpen transition and the claim happen under one lock. Every other
    /// caller gets `CircuitError::Open` until that probe reports via `on_success`/`on_failure`.
    /// A probe that never reports (cancelled future, non-retriable error) frees the slot after
    /// another `reset_timeout`, so a lost probe cannot wedge the breaker half-open forever.
    pub fn check(&self) -> Result<(), CircuitError> {
        let mut inner = self.inner.lock().unwrap();
        let since = match inner.state {
            CbState::Closed => return Ok(()),
            CbState::Open { opened_at } => opened_at,
            CbState::HalfOpen { probe_started } => probe_started,
        };
        if since.elapsed() >= self.reset_timeout {
            inner.state = CbState::HalfOpen {
                probe_started: Instant::now(),
            };
            Ok(())
        } else {
            Err(CircuitError::Open)
        }
    }

    /// Record a successful call. Resets the failure counter and closes a half-open circuit.
    /// Ignored while open: a call admitted before the trip must not bypass the cool-down.
    pub fn on_success(&self) {
        let mut inner = self.inner.lock().unwrap();
        if matches!(inner.state, CbState::Open { .. }) {
            return;
        }
        inner.consecutive_failures = 0;
        inner.state = CbState::Closed;
    }

    /// Record a failed call. Increments the consecutive failure counter and potentially opens the
    /// circuit. Ignored while open, so a late failure cannot extend the cool-down.
    pub fn on_failure(&self) {
        let mut inner = self.inner.lock().unwrap();
        if matches!(inner.state, CbState::Open { .. }) {
            return;
        }
        inner.consecutive_failures += 1;
        if inner.consecutive_failures >= self.failure_threshold {
            inner.state = CbState::Open {
                opened_at: Instant::now(),
            };
            warn!(
                failures = inner.consecutive_failures,
                "circuit breaker opened"
            );
        }
    }

    /// Returns `true` when the circuit is currently open (refusing calls).
    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        matches!(inner.state, CbState::Open { .. })
    }

    /// Side-effect-free check: `true` while calls are refused. Unlike [`Self::check`], never
    /// claims the probe slot.
    fn is_rejecting(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        let since = match inner.state {
            CbState::Closed => return false,
            CbState::Open { opened_at } => opened_at,
            CbState::HalfOpen { probe_started } => probe_started,
        };
        since.elapsed() < self.reset_timeout
    }

    /// Returns `true` when the circuit is closed (normal operation).
    #[cfg(test)]
    pub fn is_closed(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.state == CbState::Closed
    }
}

/// Errors produced by the circuit breaker / retry wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitError {
    /// The circuit is open — call was short-circuited without hitting the network.
    Open,
}

// ---------------------------------------------------------------------------
// Combined retry + circuit-breaker executor
// ---------------------------------------------------------------------------

/// The category of a call — controls whether the retry policy is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    /// A read-only, idempotent call. Eligible for retry-with-backoff.
    ReadOnly,
    /// A non-idempotent call (e.g. `submit_transaction`). Only the circuit breaker is applied;
    /// the retry policy is **not** applied even on transient failures, because a successful
    /// submission that resulted in a client-visible timeout must not be re-submitted.
    Submit,
}

/// Whether a given error is worth retrying.
///
/// Without this, `execute` would retry *every* failure — including permanent ones like a 404.
/// That both wastes attempts and, worse, lets a handful of legitimate "not found" responses trip
/// the circuit breaker, so the caller sees `Circuit` instead of the real error.
///
/// Error types passed to [`execute`] implement this to say which failures are transient.
pub trait Retriable {
    /// `true` if this error is transient and the call may be retried.
    fn is_retriable(&self) -> bool;
}

// Convenience impls for error types used directly in tests.
impl Retriable for &str {
    fn is_retriable(&self) -> bool {
        true
    }
}

impl Retriable for () {
    fn is_retriable(&self) -> bool {
        true
    }
}

/// Execute `f` with retry-and-circuit-breaker protection.
///
/// - If `kind == CallKind::Submit`, `f` is attempted at most **once** regardless of the retry
///   policy (the circuit breaker still applies).
/// - If `kind == CallKind::ReadOnly`, `f` is retried up to `policy.max_attempts` times with
///   exponential backoff, stopping early on an error that reports itself non-retriable.
///
/// The closure receives no arguments and must return `Ok(T)` on success or `Err(E)` on failure.
///
/// Returns:
/// - `Ok(T)` — the call succeeded.
/// - `Err(ResilienceError::Circuit)` — the circuit was open (no network call made).
/// - `Err(ResilienceError::Exhausted(e))` — all attempts failed; `e` is the last error.
///
/// Cancelling means dropping the returned future: the in-flight upstream call and any pending
/// backoff sleep are dropped with it. Callers that prefer an explicit stop signal (shutdown
/// tokens, request deadlines) should use [`execute_cancellable`] instead.
// NOTE: no `F` type parameter here — the closure is taken as `impl FnMut() -> Fut`, so a
// declared-but-unused `F` would be uninferable and every call site would fail with E0282.
pub async fn execute<Fut, T, E>(
    circuit: &CircuitBreaker,
    policy: &RetryPolicy,
    kind: CallKind,
    f: impl FnMut() -> Fut,
) -> Result<T, ResilienceError<E>>
where
    Fut: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Debug + Retriable,
{
    execute_cancellable(circuit, policy, kind, CancellationToken::new(), f).await
}

/// Like [`execute`], but stops retrying **promptly** when `stop` is cancelled.
///
/// Cancellation is observed at every point the executor would otherwise keep working, so
/// nothing continues after the caller gives up:
///
/// - checked before the first attempt: an already-cancelled call never reaches the breaker or
///   the upstream (`Err(ResilienceError::Cancelled)` without side effects);
/// - raced against every upstream call: the moment the token fires, the in-flight upstream
///   future is dropped, releasing the request instead of letting it finish in the background;
/// - raced against each backoff sleep: the remainder of the delay is skipped, no further
///   attempt is made.
///
/// An attempt abandoned this way is **not** recorded as a circuit-breaker failure: giving up is
/// the caller's decision, not evidence that Horizon is unhealthy. Successful and exhausted
/// outcomes, the submit asymmetry and the error mapping are identical to [`execute`].
pub async fn execute_cancellable<Fut, T, E>(
    circuit: &CircuitBreaker,
    policy: &RetryPolicy,
    kind: CallKind,
    stop: CancellationToken,
    mut f: impl FnMut() -> Fut,
) -> Result<T, ResilienceError<E>>
where
    Fut: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Debug + Retriable,
{
    // An already-cancelled call is refused before it can touch the breaker or the upstream.
    if stop.is_cancelled() {
        return Err(ResilienceError::Cancelled);
    }
    circuit.check().map_err(|_| ResilienceError::Circuit)?;

    let max_attempts = if kind == CallKind::Submit {
        1
    } else {
        policy.max_attempts.max(1)
    };

    let mut last_err: Option<E> = None;
    for attempt in 0..max_attempts {
        // `biased` polls the cancellation arm first, so a token that fires wins even when an
        // upstream result became ready on the same poll.
        let outcome = tokio::select! {
            biased;
            _ = stop.cancelled() => return Err(ResilienceError::Cancelled),
            out = f() => out,
        };
        match outcome {
            Ok(val) => {
                circuit.on_success();
                return Ok(val);
            }
            Err(e) => {
                // A permanent error (e.g. Horizon 404) is the *answer*, not a fault: retrying it
                // wastes attempts and would let a few of them trip the breaker, masking the real
                // error behind `Circuit`. Return it immediately without counting a failure.
                if !e.is_retriable() {
                    return Err(ResilienceError::Exhausted(e));
                }
                circuit.on_failure();
                last_err = Some(e);
                if attempt + 1 < max_attempts {
                    // If this failure just opened the circuit, stop retrying.
                    if circuit.is_rejecting() {
                        return Err(ResilienceError::Circuit);
                    }
                    let delay = policy.delay_for(attempt);
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Err(ResilienceError::Cancelled),
                        _ = sleep(delay) => {}
                    }
                }
            }
        }
    }
    Err(ResilienceError::Exhausted(last_err.unwrap()))
}

/// Errors returned by [`execute`] and [`execute_cancellable`].
#[derive(Debug)]
pub enum ResilienceError<E> {
    /// The circuit breaker was open — the call was not attempted.
    Circuit,
    /// The caller cancelled the operation; retries stopped promptly and no further upstream call
    /// was made. Only [`execute_cancellable`] returns this variant.
    Cancelled,
    /// All retry attempts were exhausted; this is the last observed error.
    Exhausted(E),
}

impl<E: std::fmt::Display> std::fmt::Display for ResilienceError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Circuit => write!(f, "circuit breaker open"),
            Self::Cancelled => write!(f, "operation cancelled by caller"),
            Self::Exhausted(e) => write!(f, "all attempts exhausted: {e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Config struct (for use by bin/server)
// ---------------------------------------------------------------------------

/// Resilience configuration for Horizon calls, read from environment variables.
#[derive(Debug, Clone)]
pub struct ResilienceConfig {
    /// Maximum number of attempts for read-only calls (including the initial attempt).
    pub max_attempts: u32,
    /// Base backoff delay in milliseconds.
    pub base_delay_ms: u64,
    /// Maximum backoff delay in milliseconds.
    pub max_delay_ms: u64,
    /// Number of consecutive failures before the circuit opens.
    pub cb_failure_threshold: u32,
    /// How many seconds the circuit stays open before allowing a probe.
    pub cb_reset_timeout_secs: u64,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 200,
            max_delay_ms: 5_000,
            cb_failure_threshold: 5,
            cb_reset_timeout_secs: 30,
        }
    }
}

/// Error returned when a `HORIZON_*` tuning variable is unparsable or out of range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Name of the offending environment variable.
    pub variable: &'static str,
    /// Human-readable reason the value was rejected.
    pub reason: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}: {}", self.variable, self.reason)
    }
}

impl std::error::Error for ConfigError {}

impl ResilienceConfig {
    /// Read configuration from environment variables, falling back to defaults when unset.
    ///
    /// Unparsable or out-of-range values are rejected with a [`ConfigError`] naming the variable
    /// rather than silently defaulting.
    ///
    /// | Variable | Default | Accepted range |
    /// |---|---|---|
    /// | `HORIZON_MAX_ATTEMPTS` | 3 | `>= 1` |
    /// | `HORIZON_BASE_DELAY_MS` | 200 | `>= 1`, `<= HORIZON_MAX_DELAY_MS` |
    /// | `HORIZON_MAX_DELAY_MS` | 5000 | `>= 1`, `>= HORIZON_BASE_DELAY_MS` |
    /// | `HORIZON_CB_FAILURE_THRESHOLD` | 5 | `>= 1` |
    /// | `HORIZON_CB_RESET_TIMEOUT_SECS` | 30 | `>= 1` |
    pub fn from_env() -> Result<Self, ConfigError> {
        fn parse<T: std::str::FromStr>(key: &'static str, default: T) -> Result<T, ConfigError> {
            match std::env::var(key) {
                Ok(v) => v.parse().map_err(|_| ConfigError {
                    variable: key,
                    reason: "value is not a valid number".to_string(),
                }),
                Err(_) => Ok(default),
            }
        }
        fn require_min(key: &'static str, value: u64, min: u64) -> Result<(), ConfigError> {
            if value < min {
                return Err(ConfigError {
                    variable: key,
                    reason: format!("must be >= {min}, got {value}"),
                });
            }
            Ok(())
        }

        let max_attempts: u32 = parse("HORIZON_MAX_ATTEMPTS", 3)?;
        let base_delay_ms: u64 = parse("HORIZON_BASE_DELAY_MS", 200)?;
        let max_delay_ms: u64 = parse("HORIZON_MAX_DELAY_MS", 5_000)?;
        let cb_failure_threshold: u32 = parse("HORIZON_CB_FAILURE_THRESHOLD", 5)?;
        let cb_reset_timeout_secs: u64 = parse("HORIZON_CB_RESET_TIMEOUT_SECS", 30)?;

        require_min("HORIZON_MAX_ATTEMPTS", u64::from(max_attempts), 1)?;
        require_min("HORIZON_BASE_DELAY_MS", base_delay_ms, 1)?;
        require_min("HORIZON_MAX_DELAY_MS", max_delay_ms, 1)?;
        require_min("HORIZON_CB_FAILURE_THRESHOLD", u64::from(cb_failure_threshold), 1)?;
        require_min("HORIZON_CB_RESET_TIMEOUT_SECS", cb_reset_timeout_secs, 1)?;
        if base_delay_ms > max_delay_ms {
            return Err(ConfigError {
                variable: "HORIZON_BASE_DELAY_MS",
                reason: format!(
                    "must be <= HORIZON_MAX_DELAY_MS ({max_delay_ms}), got {base_delay_ms}"
                ),
            });
        }

        Ok(Self {
            max_attempts,
            base_delay_ms,
            max_delay_ms,
            cb_failure_threshold,
            cb_reset_timeout_secs,
        })
    }

    /// Build a [`RetryPolicy`] from this config.
    pub fn retry_policy(&self) -> RetryPolicy {
        RetryPolicy {
            max_attempts: self.max_attempts,
            base_delay_ms: self.base_delay_ms,
            max_delay_ms: self.max_delay_ms,
            ..Default::default()
        }
    }

    /// Build a [`CircuitBreaker`] from this config.
    pub fn circuit_breaker(&self) -> CircuitBreaker {
        CircuitBreaker::new(
            self.cb_failure_threshold,
            Duration::from_secs(self.cb_reset_timeout_secs),
        )
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    // --- ResilienceConfig::from_env -----------------------------------------

    /// Serializes tests that mutate process-wide environment variables.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const ENV_KEYS: [&str; 5] = [
        "HORIZON_MAX_ATTEMPTS",
        "HORIZON_BASE_DELAY_MS",
        "HORIZON_MAX_DELAY_MS",
        "HORIZON_CB_FAILURE_THRESHOLD",
        "HORIZON_CB_RESET_TIMEOUT_SECS",
    ];

    /// Run `f` with every `HORIZON_*` variable cleared, restoring the previous values afterwards.
    fn with_clean_env(f: impl FnOnce()) {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<(&str, Option<String>)> = ENV_KEYS
            .iter()
            .map(|k| (*k, std::env::var(k).ok()))
            .collect();
        for k in ENV_KEYS {
            std::env::remove_var(k);
        }
        f();
        for (k, v) in saved {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn config_from_env_uses_defaults_when_unset() {
        with_clean_env(|| {
            let cfg = ResilienceConfig::from_env().expect("defaults are valid");
            assert_eq!(cfg.max_attempts, 3);
            assert_eq!(cfg.base_delay_ms, 200);
            assert_eq!(cfg.max_delay_ms, 5_000);
            assert_eq!(cfg.cb_failure_threshold, 5);
            assert_eq!(cfg.cb_reset_timeout_secs, 30);
        });
    }

    #[test]
    fn config_from_env_accepts_valid_values() {
        with_clean_env(|| {
            std::env::set_var("HORIZON_MAX_ATTEMPTS", "5");
            std::env::set_var("HORIZON_BASE_DELAY_MS", "100");
            std::env::set_var("HORIZON_MAX_DELAY_MS", "1000");
            std::env::set_var("HORIZON_CB_FAILURE_THRESHOLD", "2");
            std::env::set_var("HORIZON_CB_RESET_TIMEOUT_SECS", "10");
            let cfg = ResilienceConfig::from_env().expect("valid values accepted");
            assert_eq!(cfg.max_attempts, 5);
            assert_eq!(cfg.base_delay_ms, 100);
            assert_eq!(cfg.max_delay_ms, 1_000);
            assert_eq!(cfg.cb_failure_threshold, 2);
            assert_eq!(cfg.cb_reset_timeout_secs, 10);
        });
    }

    #[test]
    fn config_from_env_rejects_malformed_value() {
        with_clean_env(|| {
            std::env::set_var("HORIZON_MAX_ATTEMPTS", "not-a-number");
            let err = ResilienceConfig::from_env().expect_err("malformed value rejected");
            assert_eq!(err.variable, "HORIZON_MAX_ATTEMPTS");
        });
    }

    #[test]
    fn config_from_env_rejects_zero_attempts() {
        with_clean_env(|| {
            std::env::set_var("HORIZON_MAX_ATTEMPTS", "0");
            let err = ResilienceConfig::from_env().expect_err("zero attempts rejected");
            assert_eq!(err.variable, "HORIZON_MAX_ATTEMPTS");
        });
    }

    #[test]
    fn config_from_env_rejects_inverted_delays() {
        with_clean_env(|| {
            std::env::set_var("HORIZON_BASE_DELAY_MS", "5000");
            std::env::set_var("HORIZON_MAX_DELAY_MS", "100");
            let err = ResilienceConfig::from_env().expect_err("inverted delays rejected");
            assert_eq!(err.variable, "HORIZON_BASE_DELAY_MS");
        });
    }

    #[test]
    fn config_from_env_rejects_zero_threshold() {
        with_clean_env(|| {
            std::env::set_var("HORIZON_CB_FAILURE_THRESHOLD", "0");
            let err = ResilienceConfig::from_env().expect_err("zero threshold rejected");
            assert_eq!(err.variable, "HORIZON_CB_FAILURE_THRESHOLD");
        });
    }

    // --- RetryPolicy ---------------------------------------------------------

    #[test]
    fn delay_grows_with_multiplier() {
        let p = RetryPolicy {
            base_delay_ms: 100,
            multiplier: 2.0,
            max_delay_ms: 10_000,
            jitter_factor: 0.0,
            ..Default::default()
        };
        // attempt 0 → 100 ms, attempt 1 → 200 ms, attempt 2 → 400 ms
        assert_eq!(p.delay_for(0), Duration::from_millis(100));
        assert_eq!(p.delay_for(1), Duration::from_millis(200));
        assert_eq!(p.delay_for(2), Duration::from_millis(400));
    }

    #[test]
    fn delay_is_capped_at_max() {
        let p = RetryPolicy {
            base_delay_ms: 1_000,
            multiplier: 100.0,
            max_delay_ms: 2_000,
            jitter_factor: 0.0,
            ..Default::default()
        };
        assert_eq!(p.delay_for(5), Duration::from_millis(2_000));
    }

    #[test]
    fn delay_stays_within_jitter_band() {
        let p = RetryPolicy {
            base_delay_ms: 100,
            multiplier: 2.0,
            max_delay_ms: 10_000,
            jitter_factor: 0.2,
            ..Default::default()
        };
        for attempt in 0..10 {
            let expected = (100.0 * 2f64.powi(attempt as i32)).min(10_000.0);
            let half_band = expected * p.jitter_factor / 2.0;
            let delay = p.delay_for(attempt).as_millis() as f64;
            assert!(
                delay >= expected - half_band && delay <= expected + half_band,
                "attempt {attempt}: delay {delay}ms outside jitter band [{}, {}]",
                expected - half_band,
                expected + half_band
            );
            assert!(
                delay <= p.max_delay_ms as f64,
                "attempt {attempt}: delay {delay}ms exceeds max {}ms",
                p.max_delay_ms
            );
        }
    }

    #[test]
    fn non_finite_jitter_does_not_zero_the_delay() {
        for jitter_factor in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let p = RetryPolicy {
                base_delay_ms: 100,
                max_delay_ms: 10_000,
                jitter_factor,
                ..Default::default()
            };
            assert_eq!(p.delay_for(0), Duration::from_millis(100), "jitter {jitter_factor}");
        }
    }

    #[test]
    fn delay_never_exceeds_max_above_f64_precision() {
        // 2^53 + 3 is not representable as f64 and rounds up to 2^53 + 4.
        let max_delay_ms = (1u64 << 53) + 3;
        let p = RetryPolicy {
            base_delay_ms: max_delay_ms,
            max_delay_ms,
            multiplier: 1.0,
            jitter_factor: 0.0,
            ..Default::default()
        };
        assert_eq!(p.delay_for(0), Duration::from_millis(max_delay_ms));
    }

    #[test]
    fn zero_jitter_matches_exponential_delay() {
        let p = RetryPolicy {
            base_delay_ms: 100,
            multiplier: 2.0,
            max_delay_ms: 10_000,
            jitter_factor: 0.0,
            ..Default::default()
        };
        for attempt in 0..10 {
            let expected = (100u64 * 2u64.pow(attempt)).min(10_000);
            assert_eq!(
                p.delay_for(attempt),
                Duration::from_millis(expected),
                "attempt {attempt}: zero jitter must equal the exponential delay"
            );
        }
    }

    // --- RetryPolicy property tests (#488) -----------------------------------

    use proptest::prelude::*;

    proptest! {
        /// Delay must be monotonically non-decreasing up to the cap (ignoring jitter).
        #[test]
        fn delay_grows_monotonically_up_to_cap(
            base_ms in 1u64..=5_000u64,
            max_ms in 1_000u64..=50_000u64,
            multiplier in 1.1f64..=10.0f64,
            attempts in 0u32..20u32,
        ) {
            let policy = RetryPolicy {
                base_delay_ms: base_ms,
                max_delay_ms: max_ms,
                multiplier,
                jitter_factor: 0.0, // no jitter for monotonicity check
                ..Default::default()
            };

            if attempts > 0 {
                let prev = policy.delay_for(attempts - 1);
                let curr = policy.delay_for(attempts);
                
                // Current delay should be >= previous (monotone) or capped at max
                prop_assert!(
                    curr >= prev || curr.as_millis() == max_ms as u128,
                    "delay should grow monotonically or hit cap: prev={:?}, curr={:?}, max={}ms",
                    prev, curr, max_ms
                );
            }
        }

        /// Delay must never exceed max_delay_ms, regardless of attempt number.
        #[test]
        fn delay_never_exceeds_max(
            base_ms in 1u64..=10_000u64,
            max_ms in 100u64..=50_000u64,
            multiplier in 1.0f64..=100.0f64,
            jitter in 0.0f64..=0.5f64,
            attempt in 0u32..100u32,
        ) {
            let policy = RetryPolicy {
                base_delay_ms: base_ms,
                max_delay_ms: max_ms,
                multiplier,
                jitter_factor: jitter,
                ..Default::default()
            };

            let delay = policy.delay_for(attempt);
            prop_assert!(
                delay.as_millis() <= max_ms as u128,
                "delay {:?} exceeded max {}ms at attempt {}",
                delay, max_ms, attempt
            );
        }

        /// Jitter must keep the delay within bounds (never negative, never > max).
        #[test]
        fn jitter_stays_within_bounds(
            base_ms in 100u64..=5_000u64,
            max_ms in 1_000u64..=50_000u64,
            jitter in 0.0f64..=1.0f64,
            attempt in 0u32..50u32,
        ) {
            let policy = RetryPolicy {
                base_delay_ms: base_ms,
                max_delay_ms: max_ms,
                multiplier: 2.0,
                jitter_factor: jitter,
                ..Default::default()
            };

            let delay = policy.delay_for(attempt);
            
            // Delay must be non-negative (Duration enforces this, but verify it's > 0)
            prop_assert!(delay.as_millis() >= 0);
            
            // Delay must not exceed max even with jitter
            prop_assert!(
                delay.as_millis() <= max_ms as u128,
                "jittered delay {:?} exceeded max {}ms",
                delay, max_ms
            );
        }

        /// Extreme inputs (zero base, huge multiplier, max attempt) must not panic.
        #[test]
        fn extreme_inputs_do_not_panic(
            base_ms in 0u64..=100_000u64,
            max_ms in 0u64..=100_000u64,
            multiplier in 0.0f64..=1000.0f64,
            jitter in 0.0f64..=2.0f64,
            attempt in 0u32..u32::MAX,
        ) {
            let policy = RetryPolicy {
                base_delay_ms: base_ms,
                max_delay_ms: max_ms,
                multiplier,
                jitter_factor: jitter,
                ..Default::default()
            };

            // Should not panic regardless of inputs
            let delay = policy.delay_for(attempt);
            
            // If max is set, delay must respect it
            if max_ms > 0 {
                prop_assert!(delay.as_millis() <= max_ms as u128);
            }
        }

        /// Zero base delay should always produce zero delay regardless of multiplier/attempt.
        #[test]
        fn zero_base_stays_zero(
            multiplier in 0.0f64..=1000.0f64,
            attempt in 0u32..100u32,
        ) {
            let policy = RetryPolicy {
                base_delay_ms: 0,
                max_delay_ms: 10_000,
                multiplier,
                jitter_factor: 0.0,
                ..Default::default()
            };

            let delay = policy.delay_for(attempt);
            prop_assert_eq!(
                delay.as_millis(), 0,
                "zero base should produce zero delay regardless of multiplier"
            );
        }
    }

    // --- CircuitBreaker ------------------------------------------------------

    #[test]
    fn circuit_opens_after_threshold() {
        let cb = CircuitBreaker::new(3, Duration::from_secs(60));
        assert!(cb.is_closed());
        cb.on_failure();
        cb.on_failure();
        assert!(cb.is_closed(), "not yet at threshold");
        cb.on_failure();
        assert!(cb.is_open(), "should open at threshold");
        assert_eq!(cb.check(), Err(CircuitError::Open));
    }

    #[test]
    fn circuit_resets_on_success() {
        let cb = CircuitBreaker::new(2, Duration::from_secs(60));
        cb.on_failure();
        cb.on_failure();
        assert!(cb.is_open());
        // Manually force to half-open by pretending the timeout elapsed.
        {
            let mut inner = cb.inner.lock().unwrap();
            inner.state = CbState::HalfOpen {
                probe_started: Instant::now(),
            };
        }
        cb.on_success();
        assert!(cb.is_closed());
    }

    // --- Late (stale) outcomes must not corrupt breaker state ---------------

    #[test]
    fn late_success_does_not_close_open_circuit() {
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        cb.on_failure();
        assert!(cb.is_open());
        // A call admitted before the trip completes successfully after it.
        cb.on_success();
        assert!(cb.is_open(), "only the cool-down may close an open circuit");
        assert_eq!(cb.check(), Err(CircuitError::Open));
    }

    #[tokio::test(start_paused = true)]
    async fn late_failure_does_not_extend_cooldown() {
        let cb = CircuitBreaker::new(1, Duration::from_secs(5));
        cb.on_failure();
        tokio::time::advance(Duration::from_secs(3)).await;
        // A stale failure arrives mid-cool-down.
        cb.on_failure();
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(cb.check(), Ok(()), "cool-down runs from the original trip");
    }

    #[test]
    fn success_while_closed_resets_failure_count() {
        let cb = CircuitBreaker::new(2, Duration::from_secs(60));
        cb.on_failure();
        cb.on_success();
        cb.on_failure();
        assert!(cb.is_closed(), "failures before a success must not accumulate");
    }

    #[tokio::test]
    async fn failure_that_opens_circuit_stops_retries_with_circuit_error() {
        let call_count = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        let cc = call_count.clone();
        let result: Result<(), _> = execute(&cb, &policy, CallKind::ReadOnly, || {
            let cc = cc.clone();
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                Err("fail")
            }
        })
        .await;

        assert!(matches!(result, Err(ResilienceError::Circuit)));
        assert_eq!(call_count.load(Ordering::SeqCst), 1, "no retry once open");
    }

    // --- execute: ReadOnly retries ------------------------------------------

    #[tokio::test]
    async fn read_only_call_retries_on_failure_then_succeeds() {
        let call_count = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(10, Duration::from_secs(60)); // high threshold
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 0, // no delay in tests
            max_delay_ms: 0,
            ..Default::default()
        };

        let cc = call_count.clone();
        let result = execute(&cb, &policy, CallKind::ReadOnly, || {
            let cc = cc.clone();
            async move {
                let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 3 {
                    Err("transient error")
                } else {
                    Ok("success")
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), "success");
        assert_eq!(call_count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn read_only_call_exhausts_retries() {
        let call_count = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(100, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        let cc = call_count.clone();
        let result: Result<&str, _> = execute(&cb, &policy, CallKind::ReadOnly, || {
            let cc = cc.clone();
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                Err("always fails")
            }
        })
        .await;

        assert!(matches!(result, Err(ResilienceError::Exhausted(_))));
        assert_eq!(call_count.load(Ordering::SeqCst), 3);
    }

    // --- execute: Submit is NOT retried -------------------------------------

    #[tokio::test]
    async fn submit_call_is_never_retried_even_on_error() {
        // This test guards the double-submission-risk asymmetry explicitly.
        // A Submit call must be attempted exactly once regardless of errors.
        let call_count = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(100, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 5, // high — must be ignored for Submit
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        let cc = call_count.clone();
        let result: Result<&str, _> = execute(&cb, &policy, CallKind::Submit, || {
            let cc = cc.clone();
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                Err("timeout")
            }
        })
        .await;

        assert!(matches!(result, Err(ResilienceError::Exhausted(_))));
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            1,
            "submit_transaction must never be retried; double-submission risk"
        );
    }

    // --- execute: circuit breaker short-circuits ----------------------------

    #[tokio::test]
    async fn open_circuit_short_circuits_without_calling_f() {
        let call_count = Arc::new(AtomicU32::new(0));
        // Threshold of 1 so the first failure opens it.
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 1,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        // First call: fails and opens the circuit.
        let cc = call_count.clone();
        let _ = execute(&cb, &policy, CallKind::ReadOnly, || {
            let cc = cc.clone();
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>("fail")
            }
        })
        .await;

        assert!(cb.is_open());
        let count_before = call_count.load(Ordering::SeqCst);

        // Second call: circuit is open — f must not be invoked.
        let cc2 = call_count.clone();
        let result: Result<(), _> = execute(&cb, &policy, CallKind::ReadOnly, || {
            let cc2 = cc2.clone();
            async move {
                cc2.fetch_add(1, Ordering::SeqCst);
                Err("should not be called")
            }
        })
        .await;

        assert!(matches!(result, Err(ResilienceError::Circuit)));
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            count_before,
            "no network call should be made when circuit is open"
        );
    }

    // --- execute: circuit closes after cool-down ----------------------------

    #[tokio::test]
    async fn circuit_closes_after_cooldown_and_successful_probe() {
        let cb = CircuitBreaker::new(1, Duration::from_millis(50));
        let policy = RetryPolicy {
            max_attempts: 1,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        // Open the circuit.
        let _ = execute::<_, (), _>(&cb, &policy, CallKind::ReadOnly, || async {
            Err("open it")
        })
        .await;
        assert!(cb.is_open());

        // Wait for the cool-down.
        sleep(Duration::from_millis(100)).await;

        // Next call should be allowed through as a probe.
        let result = execute(&cb, &policy, CallKind::ReadOnly, || async {
            Ok::<_, &str>(42)
        })
        .await;
        assert_eq!(result.unwrap(), 42);
        assert!(cb.is_closed());
    }

    // --- execute / execute_cancellable: prompt cancellation (#814) ----------

    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};

    /// An upstream future that never resolves and flags its own drop, so tests can prove the
    /// executor abandons the in-flight call instead of letting it finish in the background.
    struct HangingUpstream {
        dropped: Arc<AtomicBool>,
    }

    impl Drop for HangingUpstream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl std::future::Future for HangingUpstream {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn dropping_the_execute_future_cancels_the_in_flight_upstream_call() {
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_for_closure = dropped.clone();
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };
        let attempts = execute(&cb, &policy, CallKind::ReadOnly, move || {
            let dropped = dropped_for_closure.clone();
            async move {
                HangingUpstream { dropped }.await;
                Err::<(), _>("hangs until the caller gives up")
            }
        });
        let outcome = tokio::time::timeout(Duration::from_millis(50), attempts).await;
        assert!(
            outcome.is_err(),
            "the hang must be bounded by the caller's deadline"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "dropping the executor future must drop the upstream future"
        );
        assert!(
            cb.is_closed(),
            "no breaker failure is recorded for a dropped call"
        );
    }

    #[tokio::test]
    async fn cancelling_between_attempts_skips_the_rest_of_the_backoff_sleep() {
        let calls = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(100, Duration::from_secs(60));
        // A delay that would stall this test for minutes if cancellation were ignored.
        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay_ms: 60_000,
            max_delay_ms: 60_000,
            jitter_factor: 0.0,
            ..Default::default()
        };
        let token = CancellationToken::new();
        let cancel = token.clone();
        let calls_for_closure = calls.clone();
        let started = Instant::now();
        let result: Result<(), _> = execute_cancellable(
            &cb,
            &policy,
            CallKind::ReadOnly,
            token,
            move || {
                let calls = calls_for_closure.clone();
                let cancel = cancel.clone();
                async move {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        // The caller gives up as soon as this attempt reports failure.
                        cancel.cancel();
                    }
                    Err("transient")
                }
            },
        )
        .await;
        assert!(matches!(result, Err(ResilienceError::Cancelled)));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "no retry after cancellation"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the pending backoff sleep must be abandoned, not waited out"
        );
        assert!(
            cb.is_closed(),
            "one recorded failure stays below the threshold"
        );
    }

    #[tokio::test]
    async fn cancelling_mid_call_drops_the_in_flight_upstream_call() {
        let calls = Arc::new(AtomicU32::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        // Threshold 1: recording a failure for the abandoned attempt would open the breaker.
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };
        let token = CancellationToken::new();
        let cancel = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancel.cancel();
        });
        let calls_for_closure = calls.clone();
        let dropped_for_closure = dropped.clone();
        let result: Result<(), _> = execute_cancellable(
            &cb,
            &policy,
            CallKind::ReadOnly,
            token,
            move || {
                let calls = calls_for_closure.clone();
                let dropped = dropped_for_closure.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    HangingUpstream { dropped }.await;
                    Err("unreachable")
                }
            },
        )
        .await;
        assert!(matches!(result, Err(ResilienceError::Cancelled)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            dropped.load(Ordering::SeqCst),
            "the in-flight upstream future must be dropped immediately"
        );
        assert!(
            cb.is_closed(),
            "an abandoned attempt is not a breaker failure"
        );
        assert_eq!(cb.check(), Ok(()));
    }

    #[tokio::test]
    async fn an_already_cancelled_call_never_reaches_the_breaker_or_upstream() {
        let calls = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        let policy = RetryPolicy::default();
        let token = CancellationToken::new();
        token.cancel();
        let calls_for_closure = calls.clone();
        let result: Result<(), _> = execute_cancellable(
            &cb,
            &policy,
            CallKind::ReadOnly,
            token,
            move || {
                let calls = calls_for_closure.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err("never reached")
                }
            },
        )
        .await;
        assert!(matches!(result, Err(ResilienceError::Cancelled)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(cb.is_closed());
        assert_eq!(cb.check(), Ok(()));
    }

    #[tokio::test]
    async fn a_cancelled_submit_attempt_is_abandoned_without_recording_a_failure() {
        let calls = Arc::new(AtomicU32::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let cb = CircuitBreaker::new(1, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };
        let token = CancellationToken::new();
        let cancel = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancel.cancel();
        });
        let calls_for_closure = calls.clone();
        let dropped_for_closure = dropped.clone();
        let result: Result<(), _> = execute_cancellable(
            &cb,
            &policy,
            CallKind::Submit,
            token,
            move || {
                let calls = calls_for_closure.clone();
                let dropped = dropped_for_closure.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    HangingUpstream { dropped }.await;
                    Err("submit transport error")
                }
            },
        )
        .await;
        assert!(matches!(result, Err(ResilienceError::Cancelled)));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "submit stays single-attempt even when cancelled"
        );
        assert!(dropped.load(Ordering::SeqCst));
        assert!(cb.is_closed());
    }

    #[tokio::test]
    async fn an_uncancelled_cancellable_execute_retries_then_succeeds() {
        let calls = Arc::new(AtomicU32::new(0));
        let cb = CircuitBreaker::new(100, Duration::from_secs(60));
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };
        let calls_for_closure = calls.clone();
        let result = execute_cancellable(
            &cb,
            &policy,
            CallKind::ReadOnly,
            CancellationToken::new(),
            move || {
                let calls = calls_for_closure.clone();
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n < 3 {
                        Err("transient error")
                    } else {
                        Ok("success")
                    }
                }
            },
        )
        .await;
        assert_eq!(result.unwrap(), "success");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(cb.is_closed());
    }

    // --- Deterministic circuit-breaker tests with paused time (#487) --------

    #[tokio::test(start_paused = true)]
    async fn circuit_breaker_state_transitions_with_paused_time() {
        let cb = CircuitBreaker::new(3, Duration::from_secs(10));
        let policy = RetryPolicy {
            max_attempts: 1,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        // Initial state: Closed
        assert!(cb.is_closed());
        assert_eq!(cb.check(), Ok(()));

        // Transition: Closed → Open (after threshold failures)
        for _ in 0..3 {
            let _ = execute::<_, (), _>(&cb, &policy, CallKind::ReadOnly, || async {
                Err("fail")
            })
            .await;
        }
        assert!(cb.is_open());
        assert_eq!(cb.check(), Err(CircuitError::Open));

        // Still open before timeout elapses
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(cb.is_open());
        assert_eq!(cb.check(), Err(CircuitError::Open));

        // Transition: Open → HalfOpen (after reset_timeout)
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(!cb.is_closed()); // Not closed yet
        assert!(!cb.is_open()); // No longer open after timeout
        assert_eq!(cb.check(), Ok(()), "first check after timeout claims probe");

        // Transition: HalfOpen → Closed (successful probe)
        let result = execute(&cb, &policy, CallKind::ReadOnly, || async {
            Ok::<_, &str>(42)
        })
        .await;
        assert_eq!(result.unwrap(), 42);
        assert!(cb.is_closed());

        // Circuit stays closed on subsequent successes
        for _ in 0..5 {
            let _ = execute(&cb, &policy, CallKind::ReadOnly, || async {
                Ok::<_, &str>(())
            })
            .await;
        }
        assert!(cb.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn circuit_breaker_reopens_on_failed_probe() {
        let cb = CircuitBreaker::new(2, Duration::from_secs(5));
        let policy = RetryPolicy {
            max_attempts: 1,
            base_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        // Open the circuit
        for _ in 0..2 {
            let _ = execute::<_, (), _>(&cb, &policy, CallKind::ReadOnly, || async {
                Err("fail")
            })
            .await;
        }
        assert!(cb.is_open());

        // Wait for reset timeout
        tokio::time::advance(Duration::from_secs(6)).await;

        // Transition: Open → HalfOpen → Open (failed probe)
        let result = execute::<_, (), _>(&cb, &policy, CallKind::ReadOnly, || async {
            Err("probe fails")
        })
        .await;
        assert!(matches!(result, Err(ResilienceError::Exhausted(_))));

        // Circuit should be open again after failed probe
        // Need to advance time slightly for the re-opened timestamp to be set
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(cb.check(), Err(CircuitError::Open));
    }

    #[tokio::test(start_paused = true)]
    async fn circuit_breaker_concurrent_callers_during_half_open() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let cb = CircuitBreaker::new(2, Duration::from_secs(5));
        let attempts = Arc::new(AtomicU32::new(0));

        // Open the circuit
        cb.on_failure();
        cb.on_failure();
        assert!(cb.is_open());

        // Wait for reset timeout
        tokio::time::advance(Duration::from_secs(6)).await;

        // Spawn 10 concurrent callers
        let mut handles = vec![];
        for i in 0..10 {
            let cb_clone = cb.clone();
            let attempts_clone = attempts.clone();
            let handle = tokio::spawn(async move {
                // Small stagger to simulate near-simultaneous arrivals
                tokio::time::sleep(Duration::from_micros(i * 100)).await;
                
                match cb_clone.check() {
                    Ok(()) => {
                        // This caller got through as the probe or after circuit closed
                        attempts_clone.fetch_add(1, Ordering::SeqCst);
                        cb_clone.on_success(); // Simulate successful call
                        Ok(())
                    }
                    Err(CircuitError::Open) => {
                        // Circuit was still open for this caller
                        Err(())
                    }
                }
            });
            handles.push(handle);
        }

        // Wait for all callers to complete
        let results: Vec<_> = futures::future::join_all(handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();

        // Exactly one probe should have been allowed through initially
        // (the first caller after timeout), and it succeeded, closing the circuit.
        // Subsequent callers may have seen the circuit as closed.
        let successful = results.iter().filter(|r| r.is_ok()).count();
        let probe_attempts = attempts.load(Ordering::SeqCst);

        assert!(
            probe_attempts >= 1,
            "at least the probe caller should have gotten through"
        );
        assert_eq!(
            successful, probe_attempts as usize,
            "successful check calls should match attempts"
        );
        
        // After a successful probe, circuit should be closed
        assert!(cb.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn circuit_breaker_lost_probe_recovers_after_another_timeout() {
        let cb = CircuitBreaker::new(2, Duration::from_secs(5));

        // Open the circuit
        cb.on_failure();
        cb.on_failure();
        assert!(cb.is_open());

        // Wait for reset timeout and claim the probe
        tokio::time::advance(Duration::from_secs(6)).await;
        assert_eq!(cb.check(), Ok(()), "probe claimed");

        // Simulate a lost probe (caller dies without calling on_success/on_failure)
        // Other callers should see Open during this window
        assert_eq!(
            cb.check(),
            Err(CircuitError::Open),
            "second caller during half-open sees Open"
        );

        // After another reset_timeout, a new probe should be allowed
        tokio::time::advance(Duration::from_secs(6)).await;
        assert_eq!(
            cb.check(),
            Ok(()),
            "new probe allowed after lost probe timeout"
        );

        // This probe succeeds
        cb.on_success();
        assert!(cb.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_success_while_open_does_not_bypass_cooldown_or_probe_limit() {
        let cb = CircuitBreaker::new(2, Duration::from_secs(5));

        cb.on_failure();
        cb.on_failure();
        assert!(cb.is_open());

        // A call admitted before the trip reports success late; it must not close the circuit.
        cb.on_success();
        assert!(cb.is_open(), "stale success must not close an open circuit");
        assert_eq!(cb.check(), Err(CircuitError::Open), "cool-down still in force");

        tokio::time::advance(Duration::from_secs(6)).await;
        assert_eq!(cb.check(), Ok(()), "single probe claimed after cool-down");
        assert_eq!(
            cb.check(),
            Err(CircuitError::Open),
            "concurrent caller is refused while the probe is in flight"
        );
    }
}
