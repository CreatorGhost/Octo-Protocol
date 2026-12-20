//! Shared application state: DB handle, master key, network, and Horizon config.

use crate::error::ApiError;
use crate::horizon::Horizon;
use crate::signing_policy::SigningPolicy;
use base64::Engine;
use octo_crypto::{CryptoError, MASTER_KEY_LEN};
use octo_email::EmailSender;
use octo_resilience::{CircuitBreaker, RetryPolicy};
use octo_store::{AuditChainKey, Store, AUDIT_CHAIN_KEY_LEN};
use octo_wallet_core::StellarNetwork;
use octo_webhooks::WebhookSender;
use std::sync::Arc;
use std::{collections::HashMap, fmt, fmt::Formatter};
use zeroize::Zeroizing;

/// Cloneable, shared API state.
#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

impl fmt::Debug for AppState {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppState")
            .field("network", &self.inner.network)
            .field("horizon_url", &self.inner.horizon_url)
            .field("signing_policy", &self.inner.signing_policy)
            .field("friendbot_url", &self.inner.friendbot_url)
            .field("public_app_url", &self.inner.public_app_url)
            .field("public_api_host", &self.inner.public_api_host)
            .field("master_key", &"[REDACTED]")
            .field("master_key_next", &self.inner.master_key_next.as_ref().map(|_| "[REDACTED]"))
            .field("jwt_secret", &"[REDACTED]")
            .field("cloudinary", &self.inner.cloudinary.as_ref().map(|_| "[REDACTED]"))
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Inner {
    store: Store,
    /// AES-256 master key used to seal/open seeds. Held zeroized.
    master_key: Zeroizing<[u8; MASTER_KEY_LEN]>,
    /// Optional next master key present only during a rotation window.
    /// When set, the server seals new records under it, tries it first when opening (for
    /// already-migrated rows), and falls back to `master_key` for rows not yet re-sealed.
    master_key_next: Option<Zeroizing<[u8; MASTER_KEY_LEN]>>,
    network: StellarNetwork,
    horizon: Horizon,
    horizon_url: String,
    signing_policy: SigningPolicy,
    friendbot_url: Option<String>,
    /// Base URL of the hosted checkout frontend, used to build the `url` field on payment-link
    /// responses (e.g. `https://app.octo.dev/pay/<slug>`). No trailing slash.
    public_app_url: String,
    /// Hostname of the API's public base URL, used to reject direct self-referential webhooks.
    public_api_host: Option<String>,
    /// HMAC secret for signing dashboard auth JWTs.
    jwt_secret: Vec<u8>,
    /// HMAC key for the tamper-evident audit chain (`AUDIT_CHAIN_KEY`).
    audit_chain_key: AuditChainKey,
    /// Fires signed webhooks (e.g. `transaction.sponsored`) to registered endpoints.
    webhooks: WebhookSender,
    /// Sends OTP/welcome/withdrawal emails via Resend.
    email: EmailSender,
    /// Rate limiting for auth + public endpoints (in-memory or shared via Postgres).
    rate_limiter: crate::rate_limit::RateLimiter,
    /// Cloudinary credentials for signed image uploads; `None` when unconfigured, in which case
    /// the upload endpoint reports that the feature is off rather than failing obscurely.
    cloudinary: Option<CloudinaryConfig>,
    /// Serializes submissions that share a Stellar account sequence.
    sequence_locks: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

/// Cloudinary credentials, read from the environment at startup.
#[derive(Clone)]
pub struct CloudinaryConfig {
    pub cloud_name: String,
    pub api_key: String,
    pub api_secret: String,
}

/// Names of the Cloudinary variables that are unset (missing or empty), in a fixed order.
/// Pure so it can be unit-tested without touching the process environment.
fn missing_cloudinary_vars(
    cloud_name: Option<&str>,
    api_key: Option<&str>,
    api_secret: Option<&str>,
) -> Vec<&'static str> {
    [
        ("CLOUDINARY_CLOUD_NAME", cloud_name),
        ("CLOUDINARY_API_KEY", api_key),
        ("CLOUDINARY_API_SECRET", api_secret),
    ]
    .into_iter()
    .filter(|(_, value)| value.is_none_or(str::is_empty))
    .map(|(name, _)| name)
    .collect()
}

impl CloudinaryConfig {
    /// Read from `CLOUDINARY_CLOUD_NAME` / `CLOUDINARY_API_KEY` / `CLOUDINARY_API_SECRET`.
    /// All three must be present, or image uploads stay disabled. A partial configuration is
    /// almost certainly a deployment mistake, so warn once naming the missing variables (never
    /// their values) while keeping uploads disabled.
    fn from_env() -> Option<Self> {
        let cloud_name = std::env::var("CLOUDINARY_CLOUD_NAME").ok();
        let api_key = std::env::var("CLOUDINARY_API_KEY").ok();
        let api_secret = std::env::var("CLOUDINARY_API_SECRET").ok();
        let missing = missing_cloudinary_vars(
            cloud_name.as_deref(),
            api_key.as_deref(),
            api_secret.as_deref(),
        );
        if missing.len() == 3 {
            return None;
        }
        if !missing.is_empty() {
            tracing::warn!(
                missing = %missing.join(", "),
                "Cloudinary is partially configured; image uploads stay disabled"
            );
            return None;
        }
        Some(Self {
            cloud_name: cloud_name?,
            api_key: api_key?,
            api_secret: api_secret?,
        })
    }
}

impl AppState {
    /// Build state. The JWT secret defaults to a random per-process value (fine for tests/dev;
    /// tokens won't survive a restart). Use [`AppState::with_jwt_secret`] in production.
    pub fn new(
        store: Store,
        master_key: [u8; MASTER_KEY_LEN],
        network: StellarNetwork,
        horizon_url: String,
        friendbot_url: Option<String>,
        email: EmailSender,
    ) -> Self {
        let mut secret = vec![0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        Self::build(
            store,
            Zeroizing::new(master_key),
            None,
            network,
            horizon_url,
            friendbot_url,
            "http://localhost:3000".to_string(),
            email,
            secret,
            octo_resilience::RetryPolicy::default(),
            octo_resilience::CircuitBreaker::new(5, std::time::Duration::from_secs(30)),
        )
    }

    /// Build state with explicit resilience configuration (used by `bin/server`). Takes the
    /// master key already zeroizing, so no plain copy of it is left behind on the caller's stack.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_resilience(
        store: Store,
        master_key: Zeroizing<[u8; MASTER_KEY_LEN]>,
        network: StellarNetwork,
        horizon_url: String,
        friendbot_url: Option<String>,
        public_app_url: String,
        email: EmailSender,
        retry: octo_resilience::RetryPolicy,
        circuit: octo_resilience::CircuitBreaker,
    ) -> Self {
        let mut secret = vec![0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        Self::build(
            store,
            master_key,
            None,
            network,
            horizon_url,
            friendbot_url,
            public_app_url,
            email,
            secret,
            retry,
            circuit,
        )
    }

    /// Set the JWT signing secret (e.g. from the `JWT_SECRET` env var) so tokens survive restarts.
    pub fn with_jwt_secret(mut self, secret: Vec<u8>) -> Self {
        // Arc is unique here in practice (called right after `new`), so rebuild the inner.
        let inner = Arc::make_mut(&mut self.inner);
        inner.jwt_secret = secret;
        self
    }

    /// Configure parameters returned to clients that build and sign transactions locally.
    pub fn with_signing_policy(mut self, policy: SigningPolicy) -> Self {
        Arc::make_mut(&mut self.inner).signing_policy = policy;
        self
    }

    /// Swap the rate-limit backend (defaults to per-process memory; use Postgres with replicas).
    pub fn with_rate_limiter(mut self, limiter: crate::rate_limit::RateLimiter) -> Self {
        Arc::make_mut(&mut self.inner).rate_limiter = limiter;
        self
    }

    /// Set the audit chain HMAC key (from `AUDIT_CHAIN_KEY`). Without it a random per-process key
    /// is used, which is fine for tests but breaks verification of chains across restarts.
    pub fn with_audit_chain_key(mut self, key: AuditChainKey) -> Self {
        Arc::make_mut(&mut self.inner).audit_chain_key = key;
        self
    }

    /// Configure the public API URL used to block direct webhook callbacks to this API.
    pub fn with_public_api_url(mut self, url: Option<&str>) -> Result<Self, &'static str> {
        let host = url
            .map(|url| {
                let parsed = url::Url::parse(url)
                    .map_err(|_| "PUBLIC_API_URL must be an absolute URL")?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err("PUBLIC_API_URL must use http or https");
                }
                parsed
                    .host_str()
                    .map(str::to_ascii_lowercase)
                    .ok_or("PUBLIC_API_URL must include a hostname")
            })
            .transpose()?;
        Arc::make_mut(&mut self.inner).public_api_host = host;
        Ok(self)
    }

    /// Set the next master key for zero-downtime key rotation.
    /// When set, new records are sealed under it and existing records are opened by trying it
    /// first, then `master_key` (see [`AppState::opening_keys`]).
    pub fn with_master_key_next(mut self, key: Zeroizing<[u8; MASTER_KEY_LEN]>) -> Self {
        let inner = Arc::make_mut(&mut self.inner);
        inner.master_key_next = Some(key);
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        store: Store,
        master_key: Zeroizing<[u8; MASTER_KEY_LEN]>,
        master_key_next: Option<Zeroizing<[u8; MASTER_KEY_LEN]>>,
        network: StellarNetwork,
        horizon_url: String,
        friendbot_url: Option<String>,
        public_app_url: String,
        email: EmailSender,
        jwt_secret: Vec<u8>,
        retry: RetryPolicy,
        circuit: CircuitBreaker,
    ) -> Self {
        let horizon = Horizon::with_resilience(horizon_url.clone(), retry, circuit);
        let webhooks = WebhookSender::new(store.clone());
        let mut audit_key = Zeroizing::new([0u8; AUDIT_CHAIN_KEY_LEN]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut audit_key[..]);
        // Parse TRUSTED_PROXY_CIDRS now so invalid entries are logged at startup, not on first request.
        crate::rate_limit::trusted_proxies();
        Self {
            inner: Arc::new(Inner {
                rate_limiter: crate::rate_limit::RateLimiter::default(),
                cloudinary: CloudinaryConfig::from_env(),
                sequence_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
                store,
                master_key,
                master_key_next,
                network,
                horizon,
                horizon_url,
                signing_policy: SigningPolicy::default(),
                friendbot_url,
                public_app_url,
                public_api_host: None,
                jwt_secret,
                audit_chain_key: AuditChainKey::new(audit_key),
                webhooks,
                email,
            }),
        }
    }

    /// Decode a base64 32-byte key (from KMS/env). The decode buffer and the result are both
    /// zeroizing, so no intermediate copy of the key outlives this call.
    pub fn decode_master_key(b64: &str) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, ApiError> {
        // Sized above any valid input (44 chars → 32 bytes) so the decoder never reallocates.
        let mut raw = Zeroizing::new([0u8; 48]);
        let len = base64::engine::general_purpose::STANDARD
            .decode_slice(b64.trim(), &mut raw[..])
            .map_err(|_| ApiError::BadRequest("invalid MASTER_KEY (base64)".into()))?;
        if len != MASTER_KEY_LEN {
            let error = CryptoError::InvalidMasterKeyLength {
                expected: MASTER_KEY_LEN,
                actual: len,
            };
            return Err(ApiError::BadRequest(error.to_string()));
        }
        // Copy straight into the zeroizing result; a by-value array would leave a stack copy.
        let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        key.copy_from_slice(&raw[..len]);
        Ok(key)
    }

    /// Acquire the process-local lock for a source account before reading its sequence and
    /// submitting a transaction. This prevents concurrent requests from signing/submitting the
    /// same sequence; Horizon remains the final authority after process restarts.
    pub async fn sequence_lock(&self, source_account: impl Into<String>) -> tokio::sync::OwnedMutexGuard<()> {
        let key = source_account.into();
        let lock = {
            let mut locks = self.inner.sequence_locks.lock().await;
            locks.entry(key).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
        };
        lock.lock_owned().await
    }
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    pub fn rate_limiter(&self) -> &crate::rate_limit::RateLimiter {
        &self.inner.rate_limiter
    }

    /// Cloudinary credentials, or `None` when image uploads are not configured.
    pub fn cloudinary(&self) -> Option<CloudinaryConfig> {
        self.inner.cloudinary.clone()
    }

    pub fn master_key(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.inner.master_key
    }

    /// Return the next master key, if one is configured for a rotation window.
    pub fn master_key_next(&self) -> Option<&[u8; MASTER_KEY_LEN]> {
        self.inner.master_key_next.as_deref()
    }

    /// Key to seal *new* records under: the next key during a rotation window, so fresh rows
    /// never need migrating; otherwise the current key.
    pub fn sealing_key(&self) -> &[u8; MASTER_KEY_LEN] {
        self.inner
            .master_key_next
            .as_deref()
            .unwrap_or(&self.inner.master_key)
    }

    /// Keys to try when opening a sealed record, newest first.
    ///
    /// Every V1 record carries the same scheme tag whichever key sealed it, so the tag cannot
    /// pick the key. AES-GCM authentication does: a wrong key fails cleanly, and the caller
    /// moves on to the next one. Migrated rows open under the next key, un-migrated rows under
    /// the current one.
    pub fn opening_keys(&self) -> impl Iterator<Item = &[u8; MASTER_KEY_LEN]> {
        self.inner
            .master_key_next
            .as_deref()
            .into_iter()
            .chain(std::iter::once(&*self.inner.master_key))
    }

    pub fn audit_chain_key(&self) -> &AuditChainKey {
        &self.inner.audit_chain_key
    }

    pub fn jwt_secret(&self) -> &[u8] {
        &self.inner.jwt_secret
    }

    pub fn network(&self) -> StellarNetwork {
        self.inner.network
    }

    pub fn horizon(&self) -> &Horizon {
        &self.inner.horizon
    }

    pub fn signing_policy(&self) -> SigningPolicy {
        self.inner.signing_policy
    }

    pub fn webhooks(&self) -> &WebhookSender {
        &self.inner.webhooks
    }

    pub fn email(&self) -> &EmailSender {
        &self.inner.email
    }

    pub fn horizon_url(&self) -> &str {
        &self.inner.horizon_url
    }

    pub fn friendbot_url(&self) -> Option<&str> {
        self.inner.friendbot_url.as_deref()
    }

    /// Base URL of the hosted checkout frontend (no trailing slash).
    pub fn public_app_url(&self) -> &str {
        &self.inner.public_app_url
    }

    pub fn public_api_host(&self) -> Option<&str> {
        self.inner.public_api_host.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::missing_cloudinary_vars;

    #[test]
    fn no_cloudinary_vars_reports_all_missing() {
        assert_eq!(
            missing_cloudinary_vars(None, None, None),
            vec![
                "CLOUDINARY_CLOUD_NAME",
                "CLOUDINARY_API_KEY",
                "CLOUDINARY_API_SECRET"
            ]
        );
    }

    #[test]
    fn one_cloudinary_var_reports_the_other_two() {
        assert_eq!(
            missing_cloudinary_vars(Some("cloud"), None, None),
            vec!["CLOUDINARY_API_KEY", "CLOUDINARY_API_SECRET"]
        );
        assert_eq!(
            missing_cloudinary_vars(None, Some("key"), None),
            vec!["CLOUDINARY_CLOUD_NAME", "CLOUDINARY_API_SECRET"]
        );
        assert_eq!(
            missing_cloudinary_vars(None, None, Some("secret")),
            vec!["CLOUDINARY_CLOUD_NAME", "CLOUDINARY_API_KEY"]
        );
    }

    #[test]
    fn two_cloudinary_vars_report_the_last_one() {
        assert_eq!(
            missing_cloudinary_vars(Some("cloud"), Some("key"), None),
            vec!["CLOUDINARY_API_SECRET"]
        );
        assert_eq!(
            missing_cloudinary_vars(Some("cloud"), None, Some("secret")),
            vec!["CLOUDINARY_API_KEY"]
        );
        assert_eq!(
            missing_cloudinary_vars(None, Some("key"), Some("secret")),
            vec!["CLOUDINARY_CLOUD_NAME"]
        );
    }

    #[test]
    fn all_cloudinary_vars_set_reports_none_missing() {
        assert!(missing_cloudinary_vars(Some("cloud"), Some("key"), Some("secret")).is_empty());
    }

    #[test]
    fn empty_cloudinary_vars_count_as_unset() {
        assert_eq!(
            missing_cloudinary_vars(Some(""), Some("key"), Some("secret")),
            vec!["CLOUDINARY_CLOUD_NAME"]
        );
        assert_eq!(
            missing_cloudinary_vars(Some("cloud"), Some(""), Some("")),
            vec!["CLOUDINARY_API_KEY", "CLOUDINARY_API_SECRET"]
        );
    }

    #[test]
    fn missing_names_never_include_values() {
        let missing = missing_cloudinary_vars(Some("my-cloud"), Some("my-key"), None);
        assert_eq!(missing, vec!["CLOUDINARY_API_SECRET"]);
        assert!(missing.iter().all(|name| name.starts_with("CLOUDINARY_")));
        assert!(!missing.iter().any(|name| name.contains("my-")));
    }
}
