//! Signed Cloudinary upload parameters for client-side image uploads.
//!
//! The browser cannot hold the Cloudinary API secret, and routing image bytes through this API
//! would mean multipart handling and a much larger body limit. Instead the client asks for a
//! short-lived signature here and uploads directly to Cloudinary with it — the secret stays
//! server-side and only the resulting URL is ever sent back to Octo.

use crate::auth::authenticate;
use crate::error::{internal, ApiError, ApiResult, Envelope};
use crate::state::AppState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Folder every payment-link image lands in, so uploads can't scatter across the account.
const UPLOAD_FOLDER: &str = "octo/payment-links";

/// The only upload params Octo signs or accepts, in the exact set Cloudinary must see.
fn permitted_upload_params(timestamp: i64) -> Vec<(&'static str, String)> {
    vec![("folder", UPLOAD_FOLDER.to_string()), ("timestamp", timestamp.to_string())]
}

/// Cloudinary signature over `params`, sorted by key, joined as `k=v` with `&`, then the secret.
/// Pure so the exact signed payload is testable without credentials or an HTTP server.
pub fn cloudinary_signature(params: &[(&str, String)], api_secret: &str) -> String {
    let mut sorted: Vec<_> = params.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let joined = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    hex::encode(Sha256::digest(format!("{joined}{api_secret}").as_bytes()))
}

/// Unix seconds to sign; fails closed on a pre-epoch clock instead of signing a bogus `0`.
fn signing_timestamp(now: SystemTime) -> ApiResult<i64> {
    let secs = now.duration_since(UNIX_EPOCH).map_err(internal)?.as_secs();
    i64::try_from(secs)
        .ok()
        .filter(|&t| t > 0)
        .ok_or_else(|| internal("signing timestamp out of range"))
}

#[derive(Debug, Serialize)]
pub struct UploadSignature {
    pub cloud_name: String,
    pub api_key: String,
    pub timestamp: i64,
    pub folder: String,
    pub signature: String,
}

/// `GET /v1/uploads/signature` — signed params for a direct-to-Cloudinary image upload.
///
/// Login required: an open signature endpoint would let anyone upload into the account.
pub async fn upload_signature(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Envelope<UploadSignature>>> {
    authenticate(&headers, &state).await?;

    let cfg = state.cloudinary().ok_or_else(|| {
        ApiError::ServiceUnavailable(
            "image uploads are not configured on this server (set CLOUDINARY_CLOUD_NAME, \
             CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET)"
                .into(),
        )
    })?;

    let timestamp = signing_timestamp(SystemTime::now())?;

    // Client must send exactly these params; any extra or altered one fails Cloudinary's check.
    let params = permitted_upload_params(timestamp);
    let signature = cloudinary_signature(&params, &cfg.api_secret);

    Ok(Envelope::ok(UploadSignature {
        cloud_name: cfg.cloud_name,
        api_key: cfg.api_key,
        timestamp,
        folder: UPLOAD_FOLDER.to_string(),
        signature,
    }))
}

#[cfg(test)]
mod tests {
    use super::{cloudinary_signature, permitted_upload_params, signing_timestamp, UPLOAD_FOLDER};
    use std::time::{Duration, UNIX_EPOCH};

    fn canonical() -> Vec<(&'static str, String)> {
        permitted_upload_params(1_700_000_000)
    }

    #[test]
    fn cloudinary_signature_matches_known_answer() {
        assert_eq!(
            cloudinary_signature(&canonical(), "test-secret"),
            "dc35a5c6293acd15c03beb32429415160bcb09f30e7a10d7ffa933c69908a443"
        );
    }

    #[test]
    fn permitted_params_are_exactly_folder_and_timestamp() {
        let keys: Vec<_> = canonical().iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, vec!["folder", "timestamp"]);
        assert_eq!(canonical()[0].1, UPLOAD_FOLDER);
    }

    #[test]
    fn signature_ignores_caller_param_order() {
        let mut reversed = canonical();
        reversed.reverse();
        assert_eq!(
            cloudinary_signature(&reversed, "test-secret"),
            cloudinary_signature(&canonical(), "test-secret")
        );
    }

    #[test]
    fn extra_param_changes_signature() {
        // An unsigned extra param (e.g. `overwrite=true`) must not verify against the same signature.
        let mut extra = canonical();
        extra.push(("overwrite", "true".to_string()));
        assert_ne!(
            cloudinary_signature(&extra, "test-secret"),
            cloudinary_signature(&canonical(), "test-secret")
        );
    }

    #[test]
    fn folder_or_timestamp_change_invalidates_signature() {
        let base = cloudinary_signature(&canonical(), "test-secret");
        let other_folder = vec![
            ("folder", "octo/other".to_string()),
            ("timestamp", "1700000000".to_string()),
        ];
        let other_time = permitted_upload_params(1_700_000_001);
        assert_ne!(cloudinary_signature(&other_folder, "test-secret"), base);
        assert_ne!(cloudinary_signature(&other_time, "test-secret"), base);
    }

    #[test]
    fn signing_timestamp_accepts_a_current_clock() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(signing_timestamp(now).unwrap(), 1_700_000_000);
    }

    #[test]
    fn signing_timestamp_accepts_smallest_positive_second() {
        assert_eq!(signing_timestamp(UNIX_EPOCH + Duration::from_secs(1)).unwrap(), 1);
    }

    #[test]
    fn signing_timestamp_rejects_epoch_zero() {
        assert!(signing_timestamp(UNIX_EPOCH).is_err());
    }

    #[test]
    fn signing_timestamp_rejects_clock_before_epoch() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert!(signing_timestamp(before).is_err());
    }
}
