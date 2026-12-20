//! Transport contract tests: what every [`EmailTransport`] must guarantee to `EmailSender` and to
//! the retry layer above it, verified with a scripted fake transport (no network).
//!
//! Covered: provider error propagation, retry classification (`Retriable`) of every `EmailError`
//! variant including real timeout/connect `reqwest` errors, redaction of message bodies and OTPs
//! from `Debug`/`Display`, bounded waits (a hung transport can be timed out by the caller), and
//! cancellation (dropping an in-flight send releases the transport's work and records nothing).

use octo_email::{
    CaptureTransport, DeliverFuture, Email, EmailError, EmailSender, EmailTransport,
    FailingTransport, SharedTransport,
};
use octo_resilience::{execute, CallKind, CircuitBreaker, ResilienceError, Retriable, RetryPolicy};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Fake transport
// ---------------------------------------------------------------------------

/// What the fake does on the n-th `deliver` call (the last step repeats once the script runs out).
#[derive(Clone)]
enum Step {
    Ok,
    Rejected(&'static str),
    Unavailable(&'static str),
    DeadlineExceeded,
    /// Never completes; flags `dropped` when the in-flight future is dropped.
    Hang,
    /// Completes after the delay.
    Slow(Duration),
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct FakeTransport {
    script: Mutex<VecDeque<Step>>,
    last: Mutex<Step>,
    calls: AtomicUsize,
    sent: Mutex<Vec<Email>>,
    dropped: Arc<AtomicBool>,
}

impl FakeTransport {
    fn new(script: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            last: Mutex::new(script.last().cloned().unwrap_or(Step::Ok)),
            script: Mutex::new(script.into()),
            calls: AtomicUsize::new(0),
            sent: Mutex::new(Vec::new()),
            dropped: Arc::new(AtomicBool::new(false)),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn next_step(&self) -> Step {
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.last.lock().unwrap().clone())
    }
}

impl EmailTransport for FakeTransport {
    fn deliver<'a>(&'a self, email: &'a Email) -> DeliverFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.next_step() {
                Step::Ok => {}
                Step::Rejected(detail) => return Err(EmailError::Rejected(detail.into())),
                Step::Unavailable(detail) => return Err(EmailError::Unavailable(detail.into())),
                Step::DeadlineExceeded => return Err(EmailError::DeadlineExceeded),
                Step::Hang => {
                    let _guard = DropFlag(self.dropped.clone());
                    std::future::pending::<()>().await;
                }
                Step::Slow(delay) => {
                    let _guard = DropFlag(self.dropped.clone());
                    tokio::time::sleep(delay).await;
                    std::mem::forget(_guard); // completed normally: not a cancellation
                }
            }
            self.sent.lock().unwrap().push(email.clone());
            Ok(())
        })
    }

    fn sent(&self) -> Vec<Email> {
        self.sent.lock().unwrap().clone()
    }
}

fn sender(transport: &Arc<FakeTransport>) -> EmailSender {
    let shared: SharedTransport = transport.clone();
    EmailSender::with_transport(shared)
}

fn fast_policy(max_attempts: u32) -> RetryPolicy {
    RetryPolicy {
        max_attempts,
        base_delay_ms: 1,
        max_delay_ms: 5,
        ..RetryPolicy::default()
    }
}

// ---------------------------------------------------------------------------
// Provider errors reach the caller unchanged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_rejection_is_propagated_to_the_caller_with_its_detail() {
    let fake = FakeTransport::new(vec![Step::Rejected("domain not verified")]);

    let err = sender(&fake).send_otp("u@x.test", "signup", "123456").await.unwrap_err();

    assert!(matches!(&err, EmailError::Rejected(d) if d == "domain not verified"), "{err:?}");
    assert_eq!(err.to_string(), "Resend rejected the request: domain not verified");
    assert!(fake.sent().is_empty(), "a failed send must not be recorded as sent");
}

#[tokio::test]
async fn every_error_variant_is_propagated_without_being_reclassified() {
    for (step, expect) in [
        (Step::Unavailable("overloaded"), "Resend is temporarily unavailable: overloaded"),
        (Step::DeadlineExceeded, "email send exceeded its overall deadline"),
    ] {
        let fake = FakeTransport::new(vec![step]);

        let err = sender(&fake).send_otp("u@x.test", "signup", "123456").await.unwrap_err();

        assert_eq!(err.to_string(), expect);
    }
}

#[tokio::test]
async fn the_failing_transport_always_rejects_and_the_capture_transport_always_accepts() {
    let failing = EmailSender::with_transport(Arc::new(FailingTransport));
    let capture = Arc::new(CaptureTransport::default());
    let capturing = EmailSender::with_transport(capture.clone());

    assert!(matches!(
        failing.send_otp("u@x.test", "signup", "123456").await,
        Err(EmailError::Rejected(_))
    ));
    capturing.send_otp("u@x.test", "signup", "123456").await.unwrap();
    assert_eq!(capture.sent().len(), 1);
}

// ---------------------------------------------------------------------------
// Retry classification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn only_transient_variants_are_retriable() {
    assert!(EmailError::Unavailable("429".into()).is_retriable());
    assert!(!EmailError::Rejected("invalid from".into()).is_retriable());
    assert!(!EmailError::DeadlineExceeded.is_retriable());
}

#[tokio::test]
async fn a_connect_failure_is_retriable_and_its_display_does_not_leak_the_url() {
    // Port 1 on loopback is closed: a deterministic connection refusal.
    let url = "http://127.0.0.1:1/emails?api_key=hunter2";
    let err: EmailError = reqwest::Client::new().post(url).send().await.unwrap_err().into();

    assert!(err.is_retriable(), "connect errors are transient");
    let shown = err.to_string();
    assert_eq!(shown, "request to Resend failed");
    assert!(!shown.contains("127.0.0.1") && !shown.contains("hunter2"));
}

#[tokio::test]
async fn a_request_timeout_is_retriable() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/emails", listener.local_addr().unwrap());
    // Accept and never answer, so the client's own timeout is what fires.
    tokio::spawn(async move {
        let _held = listener.accept().await;
        std::future::pending::<()>().await;
    });

    let err: EmailError = reqwest::Client::builder()
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap()
        .post(url)
        .send()
        .await
        .unwrap_err()
        .into();

    assert!(err.is_retriable(), "timeouts are transient");
}

#[tokio::test]
async fn the_retry_layer_retries_transient_errors_until_the_fake_recovers() {
    let fake = FakeTransport::new(vec![
        Step::Unavailable("503"),
        Step::Unavailable("429"),
        Step::Ok,
    ]);
    let mail = sender(&fake);
    let circuit = CircuitBreaker::new(20, Duration::from_secs(10));

    let result = execute(&circuit, &fast_policy(3), CallKind::ReadOnly, || {
        mail.send_otp("u@x.test", "signup", "123456")
    })
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fake.calls(), 3);
    assert_eq!(fake.sent().len(), 1, "exactly one message is delivered");
}

#[tokio::test]
async fn the_retry_layer_never_retries_a_rejection() {
    let fake = FakeTransport::new(vec![Step::Rejected("invalid recipient")]);
    let mail = sender(&fake);
    let circuit = CircuitBreaker::new(20, Duration::from_secs(10));

    let result = execute(&circuit, &fast_policy(5), CallKind::ReadOnly, || {
        mail.send_otp("u@x.test", "signup", "123456")
    })
    .await;

    assert!(matches!(result, Err(ResilienceError::Exhausted(EmailError::Rejected(_)))));
    assert_eq!(fake.calls(), 1, "a permanent error is the answer, not a fault");
}

#[tokio::test]
async fn the_retry_layer_gives_up_after_its_attempt_budget_and_returns_the_last_error() {
    let fake = FakeTransport::new(vec![Step::Unavailable("still down")]);
    let mail = sender(&fake);
    let circuit = CircuitBreaker::new(20, Duration::from_secs(10));

    let result = execute(&circuit, &fast_policy(3), CallKind::ReadOnly, || {
        mail.send_otp("u@x.test", "signup", "123456")
    })
    .await;

    assert!(matches!(result, Err(ResilienceError::Exhausted(EmailError::Unavailable(_)))));
    assert_eq!(fake.calls(), 3);
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_debug_form_of_an_email_never_contains_the_body_or_the_otp() {
    let capture = Arc::new(CaptureTransport::default());
    EmailSender::with_transport(capture.clone())
        .send_otp("u@x.test", "withdrawal", "424242")
        .await
        .unwrap();

    let email = capture.sent().remove(0);
    let debug = format!("{email:?} {:?}", vec![email.clone()]);

    assert!(debug.contains("u@x.test"), "routing metadata is shown");
    assert!(!debug.contains("424242"), "the OTP must never be formatted: {debug}");
    assert!(!debug.contains("<div") && !debug.contains("verification code"), "no body: {debug}");
    assert!(email.html.contains("424242") && email.text.contains("424242"), "body itself is intact");
}

#[tokio::test]
async fn error_messages_do_not_echo_the_recipient_or_the_otp() {
    let fake = FakeTransport::new(vec![Step::Rejected("provider said no")]);

    let err = sender(&fake).send_otp("secret.user@x.test", "signup", "909090").await.unwrap_err();

    let rendered = format!("{err} {err:?}");
    assert!(!rendered.contains("909090"), "{rendered}");
    assert!(!rendered.contains("secret.user@x.test"), "{rendered}");
}

// ---------------------------------------------------------------------------
// Timeouts and cancellation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_hung_transport_can_be_bounded_by_the_caller() {
    let fake = FakeTransport::new(vec![Step::Hang]);

    let outcome = tokio::time::timeout(
        Duration::from_millis(50),
        sender(&fake).send_otp("u@x.test", "signup", "123456"),
    )
    .await;

    assert!(outcome.is_err(), "the send must not block past the caller's deadline");
}

#[tokio::test]
async fn timing_out_a_send_drops_the_in_flight_transport_work() {
    let fake = FakeTransport::new(vec![Step::Hang]);

    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        sender(&fake).send_otp("u@x.test", "signup", "123456"),
    )
    .await;

    assert!(fake.dropped.load(Ordering::SeqCst), "the transport future must be cancelled");
    assert!(fake.sent().is_empty(), "a cancelled send is never recorded as delivered");
    assert_eq!(fake.calls(), 1);
}

#[tokio::test]
async fn aborting_the_sending_task_cancels_delivery() {
    let fake = FakeTransport::new(vec![Step::Hang]);
    let mail = sender(&fake);
    let task = tokio::spawn(async move { mail.send_otp("u@x.test", "signup", "123456").await });
    while fake.calls() == 0 {
        tokio::task::yield_now().await;
    }

    task.abort();
    let joined = task.await;

    assert!(joined.unwrap_err().is_cancelled());
    assert!(fake.dropped.load(Ordering::SeqCst));
    assert!(fake.sent().is_empty());
}

#[tokio::test]
async fn a_send_that_finishes_inside_the_deadline_is_not_treated_as_cancelled() {
    let fake = FakeTransport::new(vec![Step::Slow(Duration::from_millis(10))]);

    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        sender(&fake).send_otp("u@x.test", "signup", "123456"),
    )
    .await;

    assert!(outcome.unwrap().is_ok());
    assert!(!fake.dropped.load(Ordering::SeqCst));
    assert_eq!(fake.sent().len(), 1);
}

#[tokio::test]
async fn concurrent_sends_are_independent_and_all_delivered() {
    let capture = Arc::new(CaptureTransport::default());
    let mail = EmailSender::with_transport(capture.clone());

    let mut tasks = Vec::new();
    for i in 0..20 {
        let mail = mail.clone();
        tasks.push(tokio::spawn(async move {
            mail.send_otp(&format!("u{i}@x.test"), "signup", &format!("{i:06}")).await
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    assert_eq!(capture.sent().len(), 20);
    for i in 0..20 {
        assert_eq!(mail.last_otp_for(&format!("u{i}@x.test")), Some(format!("{i:06}")));
    }
}
