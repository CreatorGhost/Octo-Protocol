//! Retention sweep tests: each configured grace window keeps exactly the rows inside it.
//!
//! Requires Postgres via `DATABASE_URL` (from `.env`). Skips gracefully if absent.
//!
//! Each test seeds rows one hour either side of a window boundary and asserts only the rows
//! past the boundary are removed. Sweeps touch every table, so tests here run under one lock
//! to keep their assertions independent of each other.

use std::sync::Once;
use std::time::Duration;

use octo_store::retention::RetentionConfig;
use octo_store::{NewWallet, Store};
use uuid::Uuid;

static LOAD_ENV: Once = Once::new();
static SWEEP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const DAY: u64 = 24 * 3600;

fn database_url() -> Option<String> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    std::env::var("DATABASE_URL").ok()
}

async fn store() -> Option<Store> {
    let Some(url) = database_url() else {
        eprintln!("SKIPPED: DATABASE_URL is not set (no .env found).");
        return None;
    };
    let store = Store::connect(&url)
        .await
        .unwrap_or_else(|e| panic!("could not connect to {url}: {e}"));
    store.migrate().await.expect("migrate");
    Some(store)
}

async fn fresh_user(store: &Store) -> Uuid {
    let email = format!("retention-{}@example.test", Uuid::new_v4().simple());
    store
        .create_user(&email, "test-password-hash")
        .await
        .expect("create user")
        .id
}

async fn fresh_wallet(store: &Store) -> Uuid {
    let acct = format!("G{}", Uuid::new_v4().simple()); // unique, not a real strkey
    store
        .create_wallet(NewWallet {
            network: "testnet",
            stellar_account_g: &acct,
            sealed_ciphertext: b"ciphertext",
            sealed_nonce: b"nonce12bytes",
            sealed_salt: b"saltsaltsaltsalt",
            sealed_scheme: 1, // octo_crypto::SCHEME_V1
            label: Some("test"),
            user_id: None,
            description: None,
        })
        .await
        .expect("create wallet")
        .id
}

/// Config that only changes one window, so the other tables keep their defaults.
fn with(f: impl FnOnce(&mut RetentionConfig)) -> RetentionConfig {
    let mut cfg = RetentionConfig::default();
    f(&mut cfg);
    cfg
}

#[tokio::test]
async fn otp_grace_keeps_expired_and_consumed_rows_inside_the_window() {
    let Some(store) = store().await else { return };
    let _serial = SWEEP_LOCK.lock().await;
    let user = fresh_user(&store).await;

    // Each row: (expires_at offset, consumed_at offset). Offsets are relative to now().
    let insert = |expires: &'static str, consumed: Option<&'static str>| {
        let store = &store;
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO email_otps (user_id, purpose, code_hash, expires_at, consumed_at)
                 VALUES ($1, 'signup', $2, now() + $3::interval,
                         CASE WHEN $4::text IS NULL THEN NULL ELSE now() + $4::interval END)
                 RETURNING id",
            )
            .bind(user)
            .bind(Uuid::new_v4().simple().to_string())
            .bind(expires)
            .bind(consumed)
            .fetch_one(store.pool())
            .await
            .expect("insert otp")
        }
    };

    // Grace is 7 days: expired/consumed 7d+1h ago is eligible; 7d-1h ago is not.
    let expired_old = insert("-7 days -1 hour", None).await;
    let expired_recent = insert("-6 days -23 hours", None).await;
    let consumed_old = insert("+1 hour", Some("-7 days -1 hour")).await;
    let consumed_recent = insert("+1 hour", Some("-6 days -23 hours")).await;
    let live = insert("+1 day", None).await;

    let report = store
        .run_retention_sweep(&RetentionConfig::default())
        .await
        .expect("sweep");
    assert!(report.otps_deleted >= 2, "both eligible OTP rows must be counted");

    let survivors: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM email_otps WHERE id = ANY($1)")
        .bind(vec![expired_old, expired_recent, consumed_old, consumed_recent, live])
        .fetch_all(store.pool())
        .await
        .expect("query otps");
    assert!(!survivors.contains(&expired_old), "expired OTP past grace must be removed");
    assert!(!survivors.contains(&consumed_old), "consumed OTP past grace must be removed");
    assert!(survivors.contains(&expired_recent), "expired OTP inside grace must be kept");
    assert!(survivors.contains(&consumed_recent), "consumed OTP inside grace must be kept");
    assert!(survivors.contains(&live), "live OTP must be kept");
}

#[tokio::test]
async fn denylist_grace_keeps_tokens_expired_within_the_window() {
    let Some(store) = store().await else { return };
    let _serial = SWEEP_LOCK.lock().await;
    let user = fresh_user(&store).await;

    let insert = |hash: &str, expires: &'static str| {
        let (store, hash) = (&store, hash.to_owned());
        async move {
            sqlx::query(
                "INSERT INTO token_denylist (token_hash, expires_at, user_id)
                 VALUES ($1, now() + $2::interval, $3)",
            )
            .bind(&hash)
                .bind(expires)
                .bind(user)
                .execute(store.pool())
                .await
                .expect("insert denylist row");
            hash
        }
    };

    // Grace is 1 day: a token expired 1d+1h ago is eligible; one expired 23h ago is not.
    // With the default zero grace the 23h-old row would be removed, so this also proves the
    // configured window is honoured.
    let expired_old = insert(&format!("old-{}", Uuid::new_v4().simple()), "-1 day -1 hour").await;
    let expired_recent =
        insert(&format!("recent-{}", Uuid::new_v4().simple()), "-23 hours").await;
    let live = insert(&format!("live-{}", Uuid::new_v4().simple()), "+1 hour").await;

    let cfg = with(|c| c.denylist_grace = Duration::from_secs(DAY));
    let report = store.run_retention_sweep(&cfg).await.expect("sweep");
    assert!(report.denylist_deleted >= 1, "the eligible denylist row must be counted");

    assert!(!store.is_token_denylisted(&expired_old).await.expect("check"), "past grace: removed");
    assert!(store.is_token_denylisted(&expired_recent).await.expect("check"), "inside grace: kept");
    assert!(store.is_token_denylisted(&live).await.expect("check"), "live: kept");
}

#[tokio::test]
async fn session_grace_keeps_sessions_expired_within_the_window() {
    let Some(store) = store().await else { return };
    let _serial = SWEEP_LOCK.lock().await;
    let user = fresh_user(&store).await;

    let insert = |expires: &'static str| {
        let store = &store;
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO sessions (user_id, expires_at) VALUES ($1, now() + $2::interval) RETURNING id",
            )
            .bind(user)
            .bind(expires)
            .fetch_one(store.pool())
            .await
            .expect("insert session")
        }
    };

    // Grace is 2 days: expired 2d+1h ago is eligible; expired 1d23h ago is not. The old
    // hard-coded 1-day purge would have removed the second row.
    let expired_old = insert("-2 days -1 hour").await;
    let expired_recent = insert("-1 day -23 hours").await;
    let live = insert("+1 day").await;

    let cfg = with(|c| c.session_grace = Duration::from_secs(2 * DAY));
    let report = store.run_retention_sweep(&cfg).await.expect("sweep");
    assert!(report.sessions_deleted >= 1, "the eligible session must be counted");

    let survivors: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM sessions WHERE id = ANY($1)")
        .bind(vec![expired_old, expired_recent, live])
        .fetch_all(store.pool())
        .await
        .expect("query sessions");
    assert!(!survivors.contains(&expired_old), "past grace: removed");
    assert!(survivors.contains(&expired_recent), "inside grace: kept");
    assert!(survivors.contains(&live), "live: kept");
}

#[tokio::test]
async fn idempotency_grace_keeps_keys_expired_within_the_window() {
    let Some(store) = store().await else { return };
    let _serial = SWEEP_LOCK.lock().await;
    let wallet = fresh_wallet(&store).await;

    let insert = |expires: &'static str| {
        let store = &store;
        async move {
            let key = Uuid::new_v4().simple().to_string();
            sqlx::query(
                "INSERT INTO idempotency_keys (wallet_id, scope, key, request_hash, expires_at)
                 VALUES ($1, 'test', $2, 'hash', now() + $3::interval)",
            )
            .bind(wallet)
                .bind(&key)
                .bind(expires)
                .execute(store.pool())
                .await
                .expect("insert idempotency key");
            key
        }
    };

    // Grace is 6 hours: expired 6h+1m ago is eligible; expired 5h59m ago is not.
    let expired_old = insert("-6 hours -1 minute").await;
    let expired_recent = insert("-5 hours -59 minutes").await;
    let live = insert("+1 hour").await;

    let cfg = with(|c| c.idempotency_grace = Duration::from_secs(6 * 3600));
    let report = store.run_retention_sweep(&cfg).await.expect("sweep");
    assert!(report.idempotency_keys_deleted >= 1, "the eligible key must be counted");

    let survivors: Vec<String> =
        sqlx::query_scalar(
            "SELECT key FROM idempotency_keys WHERE wallet_id = $1 AND key = ANY($2)",
        )
        .bind(wallet)
            .bind(vec![expired_old.clone(), expired_recent.clone(), live.clone()])
            .fetch_all(store.pool())
            .await
            .expect("query idempotency keys");
    assert!(!survivors.contains(&expired_old), "past grace: removed");
    assert!(survivors.contains(&expired_recent), "inside grace: kept");
    assert!(survivors.contains(&live), "live: kept");
}

#[tokio::test]
async fn webhook_retention_keeps_recent_rows_and_the_per_endpoint_window() {
    let Some(store) = store().await else { return };
    let _serial = SWEEP_LOCK.lock().await;
    let wallet = fresh_wallet(&store).await;
    let endpoint = store
        .create_webhook_endpoint(
            wallet,
            &format!("https://example.test/hook/{}", Uuid::new_v4().simple()),
            &format!("whsec-test-{}", Uuid::new_v4().simple()),
        )
        .await
        .expect("create endpoint");

    // Newest first. Keep 2 per endpoint, minimum age 30 days.
    // Rank 1-2 are kept by the keep window; rank 3 and 5 are past both windows; rank 4 is
    // beyond the keep window but younger than 30 days, so it must be kept.
    let offsets = ["-0 seconds", "-2 days", "-31 days", "-29 days", "-40 days"];
    let mut ids = Vec::new();
    for offset in offsets {
        let id = store
            .log_webhook_delivery(
                endpoint.id,
                "payment.confirmed",
                &serde_json::json!({}),
                "delivered",
                1,
                Some(200),
                None,
            )
            .await
            .expect("log delivery");
        sqlx::query("UPDATE webhook_deliveries SET created_at = now() + $2::interval WHERE id = $1")
            .bind(id)
            .bind(offset)
            .execute(store.pool())
            .await
            .expect("backdate delivery");
        ids.push(id);
    }

    let cfg = with(|c| {
        c.webhook_deliveries_keep_per_endpoint = 2;
        c.webhook_deliveries_min_age = Duration::from_secs(30 * DAY);
    });
    store.run_retention_sweep(&cfg).await.expect("sweep");

    let survivors: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM webhook_deliveries WHERE endpoint_id = $1")
            .bind(endpoint.id)
            .fetch_all(store.pool())
            .await
            .expect("query deliveries");
    assert_eq!(survivors.len(), 3, "exactly the three retained deliveries must remain");
    assert!(survivors.contains(&ids[0]), "newest delivery kept");
    assert!(survivors.contains(&ids[1]), "inside keep window kept");
    assert!(!survivors.contains(&ids[2]), "beyond keep window and past min age: removed");
    assert!(survivors.contains(&ids[3]), "beyond keep window but younger than min age: kept");
    assert!(!survivors.contains(&ids[4]), "beyond keep window and past min age: removed");
}
