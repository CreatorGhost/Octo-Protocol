//! Delivery backends behind [`EmailTransport`]: Resend for production, plus capture, log-only and
//! failing fakes that need no feature flags.

use crate::EmailError;
use octo_resilience::{execute, CallKind, CircuitBreaker, ResilienceError, RetryPolicy};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const RESEND_URL: &str = "https://api.resend.com/emails";
/// Hard cap on one `deliver` call across every attempt and backoff sleep.
const SEND_DEADLINE: Duration = Duration::from_secs(25);
/// Per-request timeout so a hung Resend connection can't stall until `SEND_DEADLINE`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// One outbound message.
#[derive(Clone)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub html: String,
    /// Plain-text alternative sent as the second multipart part.
    pub text: String,
}

// Manual Debug: the body can carry an OTP, so only routing metadata is ever formatted.
impl std::fmt::Debug for Email {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Email")
            .field("to", &self.to)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

/// Boxed future so the trait stays object-safe without an `async-trait` dependency.
pub type DeliverFuture<'a> = Pin<Box<dyn Future<Output = Result<(), EmailError>> + Send + 'a>>;

/// A backend that can deliver an [`Email`].
pub trait EmailTransport: Send + Sync {
    /// Deliver one message, returning an error the caller can act on if it could not be sent.
    fn deliver<'a>(&'a self, email: &'a Email) -> DeliverFuture<'a>;

    /// Messages retained for inspection; empty for transports that don't keep any.
    fn sent(&self) -> Vec<Email> {
        Vec::new()
    }
}

/// Sends via Resend's HTTP API, retrying transient failures within a bounded deadline.
pub struct ResendTransport {
    api_key: String,
    from_address: String,
    http: reqwest::Client,
    endpoint: String,
    policy: RetryPolicy,
    circuit: CircuitBreaker,
}

impl ResendTransport {
    pub fn new(api_key: String, from_address: String) -> Self {
        Self {
            api_key,
            from_address,
            http: build_http_client(),
            endpoint: RESEND_URL.to_string(),
            policy: RetryPolicy::default(),
            // High threshold: email outages shouldn't lock out sends for unrelated users for long.
            circuit: CircuitBreaker::new(20, Duration::from_secs(10)),
        }
    }

    /// One POST to Resend, classifying the response as success, transient or permanent.
    ///
    /// `idempotency_key` is shared by every attempt of one `deliver` call, so a retry after an
    /// ambiguous failure (e.g. a timeout after Resend accepted the message) can't send a duplicate.
    async fn post_once(&self, email: &Email, idempotency_key: &str) -> Result<(), EmailError> {
        let body = serde_json::json!({
            "from": self.from_address,
            "to": email.to,
            "subject": email.subject,
            "html": email.html,
            "text": email.text,
        });

        let resp = self
            .http
            .post(&self.endpoint)
            .bearer_auth(&self.api_key)
            .header("Idempotency-Key", idempotency_key)
            .json(&body)
            .send()
            .await
            .map_err(transport_error)?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let detail = resp.text().await.unwrap_or_default();
        tracing::warn!(to = %email.to, subject = %email.subject, %status, detail, "Resend rejected an email send");
        if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            Err(EmailError::Unavailable(detail))
        } else {
            Err(EmailError::Rejected(detail))
        }
    }
}

/// A fresh 128-bit random key (hex) identifying one message across its retries.
fn new_idempotency_key() -> String {
    use rand::Rng;
    format!("{:032x}", rand::rngs::OsRng.gen::<u128>())
}

/// Map a reqwest failure to a typed error, dropping the URL so request details stay out of logs.
fn transport_error(err: reqwest::Error) -> EmailError {
    if err.is_timeout() {
        EmailError::Timeout
    } else {
        EmailError::Request(err.without_url())
    }
}

/// Build the Resend HTTP client, always carrying [`REQUEST_TIMEOUT`].
///
/// If the builder fails we log the error (never the API key) and fall back to a client that still
/// sets the timeout, so a hung connection can't stall a request until the outer deadline.
fn build_http_client() -> reqwest::Client {
    match reqwest::Client::builder().timeout(REQUEST_TIMEOUT).build() {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(error = %err, "failed to build Resend HTTP client; falling back to a timeout-bounded client");
            reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        }
    }
}

impl EmailTransport for ResendTransport {
    fn deliver<'a>(&'a self, email: &'a Email) -> DeliverFuture<'a> {
        Box::pin(async move {
            // Generated once per message, outside the retry loop, so every attempt reuses it.
            let idempotency_key = new_idempotency_key();
            let attempts = execute(&self.circuit, &self.policy, CallKind::ReadOnly, || {
                self.post_once(email, &idempotency_key)
            });
            match tokio::time::timeout(SEND_DEADLINE, attempts).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(ResilienceError::Exhausted(e))) => Err(e),
                Ok(Err(ResilienceError::Circuit)) => {
                    Err(EmailError::Unavailable("circuit breaker open".into()))
                }
                Err(_) => Err(EmailError::DeadlineExceeded),
            }
        })
    }
}

/// Records messages in memory instead of sending them — for tests and local runs.
#[derive(Default)]
pub struct CaptureTransport {
    messages: Mutex<Vec<Email>>,
}

impl EmailTransport for CaptureTransport {
    fn deliver<'a>(&'a self, email: &'a Email) -> DeliverFuture<'a> {
        Box::pin(async move {
            // Recover from a poisoned lock so one panicking test can't cascade into later ones.
            self.messages
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(email.clone());
            Ok(())
        })
    }

    fn sent(&self) -> Vec<Email> {
        // Recover from a poisoned lock so one panicking test can't cascade into later ones.
        self.messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// Logs recipient and subject only (never the body, which may hold an OTP) and drops the message.
pub struct LogOnlyTransport;

impl EmailTransport for LogOnlyTransport {
    fn deliver<'a>(&'a self, email: &'a Email) -> DeliverFuture<'a> {
        Box::pin(async move {
            tracing::info!(to = %email.to, subject = %email.subject, "email not sent (log-only transport)");
            Ok(())
        })
    }
}

/// Always rejects — simulates a provider refusal (e.g. unverified domain) for rollback tests.
pub struct FailingTransport;

impl EmailTransport for FailingTransport {
    fn deliver<'a>(&'a self, _email: &'a Email) -> DeliverFuture<'a> {
        Box::pin(async { Err(EmailError::Rejected("simulated failure".into())) })
    }
}

/// Shared handle type used by [`crate::EmailSender`].
pub type SharedTransport = Arc<dyn EmailTransport>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Raw request heads seen by the mock, one per connection.
    type Requests = Arc<Mutex<Vec<String>>>;

    /// Serve `statuses` in order, one per connection (500 afterwards), counting and recording requests.
    async fn mock_resend(statuses: Vec<u16>) -> (String, Arc<AtomicUsize>, Requests) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/emails", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let requests: Requests = Arc::default();
        let (counter, seen) = (hits.clone(), requests.clone());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let status = statuses.get(n).copied().unwrap_or(500);
                let mut buf = [0u8; 4096];
                let read = sock.read(&mut buf).await.unwrap_or(0);
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf[..read]).into_owned());
                let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (url, hits, requests)
    }

    /// The `Idempotency-Key` header value in a recorded request head, if present.
    fn idempotency_key(head: &str) -> Option<String> {
        head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim().eq_ignore_ascii_case("idempotency-key").then(|| value.trim().to_string())
        })
    }

    fn msg() -> Email {
        Email { to: "u@x.test".into(), subject: "s".into(), html: "<p>h</p>".into(), text: "h".into() }
    }

    fn fast_sender(endpoint: String) -> ResendTransport {
        let mut s = ResendTransport::new("k".into(), "a@b.test".into());
        s.endpoint = endpoint;
        s.policy = RetryPolicy {
            base_delay_ms: 1,
            max_delay_ms: 5,
            ..Default::default()
        };
        s
    }

    #[test]
    fn new_builds_a_client_without_panicking() {
        let transport = ResendTransport::new("test-key".into(), "a@b.test".into());
        assert_eq!(transport.endpoint, RESEND_URL);
    }

    #[tokio::test]
    async fn send_retries_transient_failures_until_success() {
        let (url, hits, requests) = mock_resend(vec![503, 429, 200]).await;
        fast_sender(url).deliver(&msg()).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        // Every retry must reuse one key, or the provider can't dedupe an ambiguous attempt.
        let keys: Vec<_> = requests.lock().unwrap().iter().map(|h| idempotency_key(h)).collect();
        assert!(keys[0].is_some(), "first attempt must carry an Idempotency-Key");
        assert!(keys.iter().all(|k| k == &keys[0]), "retries must reuse one key: {keys:?}");
    }

    #[tokio::test]
    async fn send_never_retries_a_4xx_response() {
        let (url, hits, _) = mock_resend(vec![422, 200]).await;
        let err = fast_sender(url).deliver(&msg()).await.unwrap_err();
        assert!(matches!(err, EmailError::Rejected(_)), "got {err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn send_stops_at_max_attempts_on_persistent_outage() {
        let (url, hits, _) = mock_resend(vec![503, 503, 503, 200]).await;
        let sender = fast_sender(url);
        let err = sender.deliver(&msg()).await.unwrap_err();
        assert!(matches!(err, EmailError::Unavailable(_)), "got {err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), sender.policy.max_attempts as usize);
    }

    #[tokio::test]
    async fn each_message_gets_its_own_idempotency_key() {
        let (url, _, requests) = mock_resend(vec![200, 200]).await;
        let sender = fast_sender(url);
        sender.deliver(&msg()).await.unwrap();
        sender.deliver(&msg()).await.unwrap();
        let keys: Vec<_> = requests.lock().unwrap().iter().filter_map(|h| idempotency_key(h)).collect();
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0], keys[1]);
    }

    /// Accept connections and never respond, so every attempt runs into the client timeout.
    async fn mock_hanging_resend() -> String {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/emails", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        url
    }

    #[tokio::test]
    async fn timeout_surfaces_as_typed_error_without_request_details() {
        let mut transport = fast_sender(mock_hanging_resend().await);
        transport.api_key = "re_secret_test_key".into();
        transport.http = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();

        let err = transport.deliver(&msg()).await.unwrap_err();

        assert!(matches!(err, EmailError::Timeout), "got {err:?}");
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("re_secret_test_key"), "API key leaked: {rendered}");
        assert!(!rendered.contains("127.0.0.1"), "endpoint leaked: {rendered}");
    }

    #[tokio::test]
    async fn non_timeout_transport_failure_drops_the_url() {
        // Nothing listens on port 1, so the connect fails immediately and is not a timeout.
        let mut transport = fast_sender("http://127.0.0.1:1/emails".into());
        transport.policy.max_attempts = 1;

        let err = transport.deliver(&msg()).await.unwrap_err();

        assert!(matches!(err, EmailError::Request(_)), "got {err:?}");
        assert!(!format!("{err:?}").contains("127.0.0.1"), "endpoint leaked: {err:?}");
    }
}
