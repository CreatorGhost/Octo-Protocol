//! Property tests for Horizon paging-token round trips.
//!
//! Paging tokens are opaque: the exact bytes Horizon sends must survive parsing, storage, and
//! being sent back as the `cursor` query parameter. These tests run fully offline.

use octo_ingest::horizon::{HorizonPayments, PaymentRecord};
use proptest::prelude::*;
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ACCOUNT: &str = "GTESTACCOUNTXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";

/// A minimal Horizon operation record carrying `paging_token`.
fn record_json(paging_token: &str) -> serde_json::Value {
    json!({
        "id": "1",
        "paging_token": paging_token,
        "type": "payment",
        "transaction_successful": true,
        "to": "GRECEIVER",
        "asset_type": "native",
        "amount": "10.0000000",
    })
}

/// Arbitrary text plus tokens that stress URL-query and JSON escaping.
fn token_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        ".*",
        "[0-9]{1,19}-[0-9]{1,10}",
        Just("a&limit=1".to_string()),
        Just("x#fragment".to_string()),
        Just("50%41 +\u{20ac}".to_string()),
        Just("\"quoted\"\\".to_string()),
    ]
}

proptest! {
    #[test]
    fn paging_token_survives_parse_and_serialize(token in token_strategy()) {
        let record: PaymentRecord = serde_json::from_value(record_json(&token)).unwrap();
        assert_eq!(record.paging_token, token);

        let reserialized = serde_json::to_string(&record).unwrap();
        let reparsed: PaymentRecord = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(reparsed.paging_token, token);
    }

    #[test]
    fn cursor_reaches_horizon_verbatim(
        token in token_strategy().prop_filter("empty cursor is never sent", |t| !t.is_empty())
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let server = MockServer::start().await;
            // Unmatched requests get a 404, which reads as an empty page, so `expect(1)` is
            // what proves the cursor arrived unchanged.
            Mock::given(method("GET"))
                .and(path(format!("/accounts/{ACCOUNT}/operations")))
                .and(query_param("cursor", token.as_str()))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({ "_embedded": { "records": [] } })),
                )
                .expect(1)
                .mount(&server)
                .await;

            let client = HorizonPayments::new(server.uri());
            let records = client
                .payments_after(ACCOUNT, Some(token.as_str()), 10)
                .await
                .unwrap();
            assert!(records.is_empty());
            server.verify().await;
        });
    }
}

#[test]
fn record_without_paging_token_is_rejected() {
    let mut value = record_json("1");
    value.as_object_mut().unwrap().remove("paging_token");
    assert!(serde_json::from_value::<PaymentRecord>(value).is_err());
}

#[test]
fn non_string_paging_token_is_rejected() {
    let mut value = record_json("1");
    value["paging_token"] = json!(12345);
    assert!(serde_json::from_value::<PaymentRecord>(value).is_err());
}
