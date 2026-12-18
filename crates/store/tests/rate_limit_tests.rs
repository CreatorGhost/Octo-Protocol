//! Rate-limit bucket integration tests (#800, #801). Require a running Postgres.
//!
//! `DATABASE_URL` is read from the workspace `.env` (via dotenvy). If no URL is configured the
//! tests print a SKIPPED message and pass, so a DB-less `cargo test` stays green. The database
//! must already hold the `rate_limit_buckets` table (migration 0028).

use octo_store::Store;
use std::sync::Once;
use std::time::Duration;
use uuid::Uuid;

static LOAD_ENV: Once = Once::new();

async fn store() -> Option<Store> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("SKIPPED: DATABASE_URL is not set; rate-limit tests not run.");
        return None;
    };
    let store = Store::connect(&url)
        .await
        .unwrap_or_else(|e| panic!("could not connect to {url}: {e}"));
    Some(store)
}

/// #800: concurrent hits racing an expired window must not lose increments.
#[tokio::test]
async fn concurrent_hits_on_expired_bucket_do_not_lose_increments() {
    let Some(store) = store().await else { return };
    let key = format!("rl-{}", Uuid::new_v4().simple());
    // A zero-length window is born expired, so the next hit restarts it.
    store
        .rate_limit_hit(&key, "login", Duration::ZERO)
        .await
        .expect("seed expired bucket");
    tokio::time::sleep(Duration::from_millis(20)).await;

    const HITS: usize = 32;
    let handles: Vec<_> = (0..HITS)
        .map(|_| {
            let (store, key) = (store.clone(), key.clone());
            tokio::spawn(async move {
                store
                    .rate_limit_hit(&key, "login", Duration::from_secs(60))
                    .await
            })
        })
        .collect();

    let mut counts = Vec::with_capacity(HITS);
    for handle in handles {
        counts.push(handle.await.expect("join").expect("rate_limit_hit"));
    }
    counts.sort_unstable();
    let expected: Vec<i64> = (1..=HITS as i64).collect();
    assert_eq!(
        counts, expected,
        "every concurrent hit must observe a distinct count"
    );
}
