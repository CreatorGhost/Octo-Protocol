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

/// #801: sweeping expired buckets removes only expired windows and is safe to repeat.
#[tokio::test]
async fn prune_keeps_active_counters_and_is_repeatable() {
    let Some(store) = store().await else { return };
    let expired = format!("rl-exp-{}", Uuid::new_v4().simple());
    let active = format!("rl-live-{}", Uuid::new_v4().simple());
    let window = Duration::from_secs(3600);

    // Zero-length window: born expired. The active key gets two hits in a live window.
    store
        .rate_limit_hit(&expired, "login", Duration::ZERO)
        .await
        .expect("seed expired bucket");
    store
        .rate_limit_hit(&active, "login", window)
        .await
        .expect("hit 1");
    store
        .rate_limit_hit(&active, "login", window)
        .await
        .expect("hit 2");
    tokio::time::sleep(Duration::from_millis(20)).await;

    let removed = store.prune_rate_limit_buckets().await.expect("prune");
    assert!(removed >= 1, "the expired bucket must be removed");

    // The live counter survives the sweep with its count intact.
    let next = store
        .rate_limit_hit(&active, "login", window)
        .await
        .expect("hit 3");
    assert_eq!(
        next, 3,
        "an active counter must not be deleted or reset by the sweep"
    );

    // The swept key starts a fresh window at 1.
    let fresh = store
        .rate_limit_hit(&expired, "login", window)
        .await
        .expect("hit after sweep");
    assert_eq!(fresh, 1, "a swept key must start a new window");

    // A repeated sweep must not disturb the active counter.
    store
        .prune_rate_limit_buckets()
        .await
        .expect("second prune");
    let still = store
        .rate_limit_hit(&active, "login", window)
        .await
        .expect("hit 4");
    assert_eq!(
        still, 4,
        "a repeated sweep must still keep the active counter"
    );
}
