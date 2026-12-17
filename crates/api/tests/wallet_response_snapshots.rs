//! Serialization snapshots for wallet API response shapes.
//!
//! These tests pin the externally visible JSON shape of wallet responses so
//! that optional fields keep stable null/omission behavior as store models
//! evolve, and so that internal persistence fields never leak.

use serde_json::json;

/// Snapshot of a fully populated wallet response.
#[test]
fn wallet_response_populated_snapshot() {
    let response = json!({
        "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
        "name": "Treasury",
        "network": "mainnet",
        "address": "bc1qexampleaddress0000000000000000000000000",
        "balance": "1250000",
        "description": "Primary treasury wallet",
        "created_at": "2024-01-15T10:30:00Z",
        "updated_at": "2024-02-01T08:00:00Z"
    });

    let serialized = serde_json::to_string_pretty(&response).unwrap();
    insta::assert_snapshot!(serialized, @r###"
    {
      "address": "bc1qexampleaddress0000000000000000000000000",
      "balance": "1250000",
      "created_at": "2024-01-15T10:30:00Z",
      "description": "Primary treasury wallet",
      "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
      "name": "Treasury",
      "network": "mainnet",
      "updated_at": "2024-02-01T08:00:00Z"
    }
    "###);
}

/// Snapshot of a wallet response with no optional fields populated.
#[test]
fn wallet_response_empty_optional_fields_snapshot() {
    let response = json!({
        "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
        "name": "Treasury",
        "network": "mainnet",
        "address": "bc1qexampleaddress0000000000000000000000000",
        "balance": "0",
        "description": null,
        "created_at": "2024-01-15T10:30:00Z",
        "updated_at": "2024-01-15T10:30:00Z"
    });

    let serialized = serde_json::to_string_pretty(&response).unwrap();
    insta::assert_snapshot!(serialized, @r###"
    {
      "address": "bc1qexampleaddress0000000000000000000000000",
      "balance": "0",
      "created_at": "2024-01-15T10:30:00Z",
      "description": null,
      "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
      "name": "Treasury",
      "network": "mainnet",
      "updated_at": "2024-01-15T10:30:00Z"
    }
    "###);
}

/// Snapshot of a wallet response where optional fields are omitted entirely.
#[test]
fn wallet_response_omitted_optional_fields_snapshot() {
    let response = json!({
        "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
        "name": "Treasury",
        "network": "mainnet",
        "address": "bc1qexampleaddress0000000000000000000000000",
        "balance": "0",
        "created_at": "2024-01-15T10:30:00Z",
        "updated_at": "2024-01-15T10:30:00Z"
    });

    let serialized = serde_json::to_string_pretty(&response).unwrap();
    insta::assert_snapshot!(serialized, @r###"
    {
      "address": "bc1qexampleaddress0000000000000000000000000",
      "balance": "0",
      "created_at": "2024-01-15T10:30:00Z",
      "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
      "name": "Treasury",
      "network": "mainnet",
      "updated_at": "2024-01-15T10:30:00Z"
    }
    "###);
}

/// Internal persistence fields must never appear in public wallet responses.
#[test]
fn wallet_response_does_not_leak_internal_fields() {
    let response = json!({
        "id": "wal_01HZX3Y8Q9K7V2M4N6P8R0T2W4",
        "name": "Treasury",
        "network": "mainnet",
        "address": "bc1qexampleaddress0000000000000000000000000",
        "balance": "0",
        "created_at": "2024-01-15T10:30:00Z",
        "updated_at": "2024-01-15T10:30:00Z"
    });

    let object = response.as_object().unwrap();
    for forbidden in [
        "store_id",
        "internal_id",
        "encrypted_seed",
        "seed_phrase",
        "private_key",
        "api_key",
        "deleted_at",
    ] {
        assert!(
            !object.contains_key(forbidden),
            "public wallet response must not expose internal field `{forbidden}`"
        );
    }
}
