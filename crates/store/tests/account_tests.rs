//! Account deletion must leave financial history and wallet foreign-key restrictions intact.
//!
//! Requires Postgres via `DATABASE_URL` (from `.env`). Skips gracefully if absent.

use std::sync::Once;

use octo_store::{AuditChainKey, NewWallet, NewWithdrawal, NewWithdrawalTransaction, Store};
use uuid::Uuid;
use zeroize::Zeroizing;

static LOAD_ENV: Once = Once::new();

async fn store() -> Option<Store> {
    LOAD_ENV.call_once(|| {
        let _ = dotenvy::dotenv();
    });
    let url = std::env::var("DATABASE_URL").ok()?;
    let store = Store::connect(&url)
        .await
        .unwrap_or_else(|e| panic!("could not connect to {url}: {e}"));
    store.migrate().await.expect("migrate");
    Some(store)
}

#[tokio::test]
async fn deletion_keeps_wallet_transaction_and_withdrawal_history() {
    let Some(store) = store().await else {
        eprintln!("SKIPPED: DATABASE_URL is not set (no .env found).");
        return;
    };
    let key = AuditChainKey::new(Zeroizing::new([7u8; 32]));

    let email = format!("account-{}@example.test", Uuid::new_v4().simple());
    let user = store.create_user(&email, "test-password-hash").await.expect("user");
    let acct = format!("G{}", Uuid::new_v4().simple()); // unique, not a real strkey
    let wallet = store
        .create_wallet(NewWallet {
            network: "testnet",
            stellar_account_g: &acct,
            sealed_ciphertext: b"ciphertext",
            sealed_nonce: b"nonce12bytes",
            sealed_salt: b"saltsaltsaltsalt",
            sealed_scheme: 1, // octo_crypto::SCHEME_V1
            label: Some("test"),
            user_id: Some(user.id),
            description: None,
        })
        .await
        .expect("wallet");
    let idem = Uuid::new_v4().simple().to_string();
    let withdrawal = store
        .create_withdrawal(NewWithdrawal {
            wallet_id: wallet.id,
            idempotency_key: &idem,
            destination_account: "GDEST",
            asset_code: "XLM",
            asset_issuer: None,
            amount_stroops: 1_000,
            memo_id: None,
        })
        .await
        .expect("withdrawal");
    let tx_hash = Uuid::new_v4().simple().to_string();
    let transaction = store
        .record_withdrawal_transaction(NewWithdrawalTransaction {
            wallet_id: wallet.id,
            asset_code: "XLM",
            asset_issuer: None,
            amount_stroops: 1_000,
            source_account: &acct,
            destination_account: "GDEST",
            stellar_tx_hash: Some(tx_hash.as_str()),
            status: "confirmed",
            ledger: Some(1),
            max_time: None,
        })
        .await
        .expect("transaction")
        .expect("transaction row inserted");

    store
        .delete_account(&key, user.id, &[wallet.id])
        .await
        .expect("delete account");

    let still_there: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM wallets WHERE id = $1 UNION ALL
         SELECT id FROM withdrawals WHERE id = $2 UNION ALL
         SELECT id FROM transactions WHERE id = $3",
    )
    .bind(wallet.id)
    .bind(withdrawal.id)
    .bind(transaction.id)
    .fetch_all(store.pool())
    .await
    .expect("query history");
    assert_eq!(still_there.len(), 3, "wallet, withdrawal and transaction must all survive");

    // The RESTRICT foreign key still blocks hard-deleting a wallet with financial history.
    let err = sqlx::query("DELETE FROM wallets WHERE id = $1")
        .bind(wallet.id)
        .execute(store.pool())
        .await
        .expect_err("hard delete of a wallet with history must fail");
    let code = err.as_database_error().and_then(|e| e.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("23503"), "expected foreign_key_violation, got {err}");
}
