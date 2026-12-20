//! Redirects must not bypass destination validation (#803).
//!
//! Loopback targets need the dev opt-in, so this file sets `OCTO_ALLOW_LOCAL_WEBHOOKS`. It holds
//! the only test in its binary, so the environment change cannot race other tests.

use chrono::Utc;
use octo_store::{Store, WebhookEndpoint};
use octo_webhooks::WebhookSender;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

fn sender() -> WebhookSender {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://octo@127.0.0.1:1/octo")
        .expect("lazy pool");
    WebhookSender::new(Store::from_pool(pool))
}

fn endpoint(url: String) -> WebhookEndpoint {
    WebhookEndpoint {
        id: Uuid::new_v4(),
        wallet_id: Uuid::new_v4(),
        url,
        secret: "test-secret".to_owned(),
        active: true,
        created_at: Utc::now(),
        deleted_at: None,
        consecutive_dead_deliveries: 0,
        auto_disabled_at: None,
    }
}

/// A 302 to another URL is returned as the final answer and its target is never requested.
#[tokio::test]
async fn redirect_target_is_never_requested() {
    std::env::set_var("OCTO_ALLOW_LOCAL_WEBHOOKS", "1");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&sink_hits);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            let reply = if head.starts_with("POST /sink") {
                hits.fetch_add(1, Ordering::SeqCst);
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
            } else {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{addr}/sink\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            };
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });

    let result = sender()
        .send_ping(&endpoint(format!("http://{addr}/start")))
        .await;

    assert_eq!(
        result.response_code,
        Some(302),
        "the 302 must be the recorded answer"
    );
    assert!(
        !result.is_delivered(),
        "a redirect is not a successful delivery"
    );
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "the redirect target must not receive the webhook"
    );
}
