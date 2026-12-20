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

/// Build the canonical Cloudinary signature for the fixed upload parameter set. Keeping this
/// pure makes the exact signed payload testable without credentials or an HTTP server.
pub fn cloudinary_signature(folder: &str, timestamp: i64, api_secret: &str) -> String {
    let to_sign = format!("folder={folder}&timestamp={timestamp}{api_secret}");
    hex::encode(Sha256::digest(to_sign.as_bytes()))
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

    // Cloudinary's signature: every upload param except file/cloud_name/resource_type/api_key,
    // sorted by key, joined as `k=v` with `&`, then the API secret appended with no delimiter.
    // Cloudinary validates both SHA-1 (its SDK default) and SHA-256; SHA-256 is used here as the
    // stronger option — the client must not send any param that isn't signed below, or the
    // signature check fails, which is exactly what pins uploads to this folder.
    let signature = cloudinary_signature(UPLOAD_FOLDER, timestamp, &cfg.api_secret);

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
    use super::{cloudinary_signature, signing_timestamp};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn cloudinary_signature_matches_known_answer() {
        assert_eq!(
            cloudinary_signature("octo/payment-links", 1_700_000_000, "test-secret"),
            "dc35a5c6293acd15c03beb32429415160bcb09f30e7a10d7ffa933c69908a443"
        );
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
