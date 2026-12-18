//! Pluggable anti-abuse verification adapters (`AntiAbuseGuard`):
//! - `none`: `NoopAntiAbuseGuard`
//! - `turnstile`: Cloudflare Turnstile `siteverify`
//! - `hcaptcha`: hCaptcha `siteverify`
//! - `pow`: Zero-dependency built-in SHA-256 Proof-of-Work backed by `CacheStore::get_del`

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::ports::{AntiAbuseGuard, AntiAbuseVerificationRequest, CacheStore};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{generate_opaque_token, verify_pow_solution};
use reqwest::Client;
use serde::{Deserialize, Serialize};

/// Default Cloudflare Turnstile `siteverify` endpoint.
pub const TURNSTILE_DEFAULT_VERIFY_URL: &str =
    "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/// Default hCaptcha `siteverify` endpoint.
pub const HCAPTCHA_DEFAULT_VERIFY_URL: &str = "https://api.hcaptcha.com/siteverify";
/// Default strict HTTP timeout for external CAPTCHA `siteverify` calls.
pub const ANTI_ABUSE_DEFAULT_TIMEOUT_SECS: u64 = 5;
/// Default SHA-256 Proof-of-Work difficulty in leading zero bits (~150-300ms in browser).
pub const POW_DEFAULT_DIFFICULTY_BITS: u8 = 18;
/// Default SHA-256 Proof-of-Work challenge TTL (5 minutes).
pub const POW_DEFAULT_CHALLENGE_TTL_SECS: u64 = 300;
const POW_CACHE_PREFIX: &str = "anti_abuse:pow:";
const MAX_CAPTCHA_TOKEN_LEN: usize = 4096;

#[derive(Deserialize)]
struct SiteVerifyResponse {
    success: bool,
}

fn build_verify_http_client(timeout_secs: u64) -> Result<Client, CoreError> {
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 30));
    Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("idwick-anti-abuse")
        .build()
        .map_err(|err| {
            CoreError::Internal(format!("failed to build anti-abuse HTTP client: {err}"))
        })
}

/// Cloudflare Turnstile `siteverify` adapter.
#[derive(Clone)]
pub struct TurnstileGuard {
    secret_key: SecretString,
    verify_url: String,
    http: Client,
}

impl std::fmt::Debug for TurnstileGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnstileGuard")
            .field("secret_key", &"[REDACTED]")
            .field("verify_url", &self.verify_url)
            .finish()
    }
}

impl TurnstileGuard {
    pub fn new(
        secret_key: SecretString,
        verify_url: Option<String>,
        timeout_secs: u64,
    ) -> Result<Self, CoreError> {
        let http = build_verify_http_client(timeout_secs)?;
        Ok(Self {
            secret_key,
            verify_url: verify_url.unwrap_or_else(|| TURNSTILE_DEFAULT_VERIFY_URL.to_owned()),
            http,
        })
    }
}

#[async_trait]
impl AntiAbuseGuard for TurnstileGuard {
    fn provider_id(&self) -> &'static str {
        "turnstile"
    }

    async fn verify(&self, req: &AntiAbuseVerificationRequest<'_>) -> Result<(), CoreError> {
        let token = req
            .token
            .map(str::trim)
            .filter(|t| !t.is_empty() && t.len() <= MAX_CAPTCHA_TOKEN_LEN)
            .ok_or_else(|| {
                CoreError::Unauthorized("missing or invalid anti-abuse verification token".into())
            })?;

        let mut form: Vec<(&str, String)> = vec![
            ("secret", self.secret_key.expose_secret().to_owned()),
            ("response", token.to_owned()),
        ];
        if let Some(ip) = req.client_ip {
            form.push(("remoteip", ip.to_string()));
        }

        let resp = self
            .http
            .post(&self.verify_url)
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(
                    provider = "turnstile",
                    action = req.action,
                    error = %err,
                    "anti-abuse siteverify request failed"
                );
                CoreError::Internal("anti-abuse verification service unavailable".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "turnstile",
                action = req.action,
                status = resp.status().as_u16(),
                "anti-abuse siteverify returned non-2xx"
            );
            return Err(CoreError::Internal(
                "anti-abuse verification service unavailable".into(),
            ));
        }

        let body: SiteVerifyResponse = resp.json().await.map_err(|_| {
            CoreError::Internal("anti-abuse verification returned malformed response".into())
        })?;

        if !body.success {
            return Err(CoreError::Unauthorized(
                "anti-abuse verification failed".into(),
            ));
        }

        Ok(())
    }
}

/// hCaptcha `siteverify` adapter.
#[derive(Clone)]
pub struct HCaptchaGuard {
    secret_key: SecretString,
    site_key: Option<String>,
    verify_url: String,
    http: Client,
}

impl std::fmt::Debug for HCaptchaGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HCaptchaGuard")
            .field("secret_key", &"[REDACTED]")
            .field("site_key", &self.site_key)
            .field("verify_url", &self.verify_url)
            .finish()
    }
}

impl HCaptchaGuard {
    pub fn new(
        secret_key: SecretString,
        site_key: Option<String>,
        verify_url: Option<String>,
        timeout_secs: u64,
    ) -> Result<Self, CoreError> {
        let http = build_verify_http_client(timeout_secs)?;
        Ok(Self {
            secret_key,
            site_key,
            verify_url: verify_url.unwrap_or_else(|| HCAPTCHA_DEFAULT_VERIFY_URL.to_owned()),
            http,
        })
    }
}

#[async_trait]
impl AntiAbuseGuard for HCaptchaGuard {
    fn provider_id(&self) -> &'static str {
        "hcaptcha"
    }

    async fn verify(&self, req: &AntiAbuseVerificationRequest<'_>) -> Result<(), CoreError> {
        let token = req
            .token
            .map(str::trim)
            .filter(|t| !t.is_empty() && t.len() <= MAX_CAPTCHA_TOKEN_LEN)
            .ok_or_else(|| {
                CoreError::Unauthorized("missing or invalid anti-abuse verification token".into())
            })?;

        let mut form: Vec<(&str, String)> = vec![
            ("secret", self.secret_key.expose_secret().to_owned()),
            ("response", token.to_owned()),
        ];
        if let Some(ip) = req.client_ip {
            form.push(("remoteip", ip.to_string()));
        }
        if let Some(ref site_key) = self.site_key {
            form.push(("sitekey", site_key.clone()));
        }

        let resp = self
            .http
            .post(&self.verify_url)
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(
                    provider = "hcaptcha",
                    action = req.action,
                    error = %err,
                    "anti-abuse siteverify request failed"
                );
                CoreError::Internal("anti-abuse verification service unavailable".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "hcaptcha",
                action = req.action,
                status = resp.status().as_u16(),
                "anti-abuse siteverify returned non-2xx"
            );
            return Err(CoreError::Internal(
                "anti-abuse verification service unavailable".into(),
            ));
        }

        let body: SiteVerifyResponse = resp.json().await.map_err(|_| {
            CoreError::Internal("anti-abuse verification returned malformed response".into())
        })?;

        if !body.success {
            return Err(CoreError::Unauthorized(
                "anti-abuse verification failed".into(),
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredPowChallenge {
    difficulty_bits: u8,
    expires_at_unix: i64,
}

/// Issued SHA-256 Proof-of-Work challenge returned to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedPowChallenge {
    pub challenge: String,
    pub difficulty_bits: u8,
    pub expires_in_secs: u64,
}

/// Issues a single-use SHA-256 Proof-of-Work challenge persisted in `CacheStore`.
pub async fn issue_pow_challenge(
    cache: &dyn CacheStore,
    clock: &dyn Clock,
    difficulty_bits: u8,
    ttl_secs: u64,
) -> Result<IssuedPowChallenge, CoreError> {
    let raw = generate_opaque_token(24)?;
    let challenge = raw.expose_secret().to_owned();
    let ttl = ttl_secs.clamp(30, 900);
    let expires_at_unix = clock.now().unix_timestamp() + i64::try_from(ttl).unwrap_or(300);

    let payload = serde_json::to_string(&StoredPowChallenge {
        difficulty_bits,
        expires_at_unix,
    })
    .map_err(|err| CoreError::Internal(format!("failed to serialize PoW challenge: {err}")))?;

    let cache_key = format!("{POW_CACHE_PREFIX}{challenge}");
    cache
        .set_ex(&cache_key, &payload, Duration::from_secs(ttl))
        .await?;

    Ok(IssuedPowChallenge {
        challenge,
        difficulty_bits,
        expires_in_secs: ttl,
    })
}

/// Built-in zero-dependency SHA-256 Proof-of-Work `AntiAbuseGuard` with atomic single-use
/// consumption via `CacheStore::get_del`.
#[derive(Clone)]
pub struct PowAntiAbuseGuard {
    cache: Arc<dyn CacheStore>,
    clock: Arc<dyn Clock>,
}

impl PowAntiAbuseGuard {
    #[must_use]
    pub fn new(cache: Arc<dyn CacheStore>, clock: Arc<dyn Clock>) -> Self {
        Self { cache, clock }
    }
}

#[async_trait]
impl AntiAbuseGuard for PowAntiAbuseGuard {
    fn provider_id(&self) -> &'static str {
        "pow"
    }

    async fn verify(&self, req: &AntiAbuseVerificationRequest<'_>) -> Result<(), CoreError> {
        let challenge = req
            .pow_challenge
            .map(str::trim)
            .filter(|c| !c.is_empty() && c.len() <= 128)
            .ok_or_else(|| CoreError::Unauthorized("missing proof-of-work challenge".into()))?;
        let nonce = req
            .pow_nonce
            .map(str::trim)
            .filter(|n| !n.is_empty() && n.len() <= 128)
            .ok_or_else(|| CoreError::Unauthorized("missing proof-of-work nonce".into()))?;

        let cache_key = format!("{POW_CACHE_PREFIX}{challenge}");
        let Some(raw_stored) = self.cache.get_del(&cache_key).await? else {
            return Err(CoreError::Unauthorized(
                "invalid, expired, or already used proof-of-work challenge".into(),
            ));
        };

        let stored: StoredPowChallenge = serde_json::from_str(&raw_stored).map_err(|_| {
            CoreError::Unauthorized("corrupted proof-of-work challenge state".into())
        })?;

        if self.clock.now().unix_timestamp() > stored.expires_at_unix {
            return Err(CoreError::Unauthorized(
                "proof-of-work challenge has expired".into(),
            ));
        }

        if !verify_pow_solution(challenge, nonce, stored.difficulty_bits) {
            return Err(CoreError::Unauthorized(
                "invalid proof-of-work solution".into(),
            ));
        }

        Ok(())
    }
}
