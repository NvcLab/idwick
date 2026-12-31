use std::time::Duration as StdDuration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use idwick_core::domain::{AuditLogEntry, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN};
use idwick_core::ids::{AuditLogId, ClientId, TokenFamilyId, UserId};
use idwick_core::ports::{AuthPolicyAction, AuthPolicyContext, AuthPolicyDecision};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{generate_opaque_token, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::service::{ClientAuth, ConsentDecision, OidcService, RequestContext, TokenResponse};
use crate::validation::{append_query_params, parse_and_validate_scopes};

const DEVICE_CODE_KEY_PREFIX: &str = "oidc:device:code:";
const DEVICE_USER_CODE_KEY_PREFIX: &str = "oidc:device:user:";

/// RFC 8628 §6.1 unambiguous 20-character consonant alphabet (excludes vowels and `0`/`1`/`O`/`I`/`L`).
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_RAW_LEN: usize = 8;
/// Largest multiple of 20 strictly less than 256 (12 * 20 = 240) for uniform rejection sampling.
const USER_CODE_REJECTION_BOUND: u8 = 240;

const MAX_USER_CODE_GENERATION_ATTEMPTS: usize = 5;
/// Initial attempt + 3 CAS retries on concurrent `last_polled_at` updates.
const MAX_CAS_ATTEMPTS: usize = 4;
/// RFC 8628 §3.5 mandates increasing the polling interval by 5 seconds on `slow_down`.
const SLOW_DOWN_INCREMENT_SECS: i64 = 5;

/// Parameters for `POST /oauth/device_authorization` (RFC 8628 §3.1).
#[derive(Debug, Clone, Default)]
pub struct DeviceAuthorizationRequest {
    pub scope: Option<String>,
}

/// Response payload for `POST /oauth/device_authorization` (RFC 8628 §3.2).
///
/// Custom `Debug` redacts `device_code`, `user_code`, and `verification_uri_complete`
/// so codes never leak into logs.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: i64,
}

impl std::fmt::Debug for DeviceAuthorizationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorizationResponse")
            .field("device_code", &"[REDACTED]")
            .field("user_code", &"[REDACTED]")
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// Public metadata for a pending device authorization looked up by `user_code`.
///
/// Custom `Debug` redacts `user_code`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceUserCodeInfo {
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub user_code: String,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for DeviceUserCodeInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceUserCodeInfo")
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("scopes", &self.scopes)
            .field("user_code", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Parameters for `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`
/// (RFC 8628 §3.4).
#[derive(Clone)]
pub struct DeviceCodeGrantRequest {
    pub device_code: SecretString,
}

impl std::fmt::Debug for DeviceCodeGrantRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCodeGrantRequest")
            .field("device_code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
enum DeviceAuthorizationStatus {
    Pending,
    Approved {
        user_id: UserId,
        #[serde(with = "time::serde::rfc3339")]
        auth_time: OffsetDateTime,
        amr: Vec<String>,
    },
    Denied,
}

/// Ephemeral device authorization state stored in `CacheStore` under `oidc:device:code:<sha256>`.
///
/// Raw `device_code` and `user_code` are never persisted in the cache payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceAuthorizationRecord {
    client_id: String,
    client_name: String,
    scopes: Vec<String>,
    user_code_hash: String,
    interval_secs: i64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_polled_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    status: DeviceAuthorizationStatus,
}

/// Generates an 8-character `XXXX-XXXX` user code uniformly sampled from `USER_CODE_ALPHABET`
/// using `aws_lc_rs::rand::SystemRandom` with rejection sampling (zero modulo bias).
pub(crate) fn generate_user_code() -> Result<String, OidcError> {
    let rng = SystemRandom::new();
    let mut chars = [0u8; USER_CODE_RAW_LEN];
    let mut filled = 0usize;
    let mut entropy = [0u8; 32];

    while filled < USER_CODE_RAW_LEN {
        rng.fill(&mut entropy)
            .map_err(|_| OidcError::ServerError("CSPRNG failure generating user_code".into()))?;
        for &byte in &entropy {
            if byte < USER_CODE_REJECTION_BOUND {
                let idx = usize::from(byte % 20);
                chars[filled] = USER_CODE_ALPHABET[idx];
                filled += 1;
                if filled == USER_CODE_RAW_LEN {
                    break;
                }
            }
        }
    }

    let mut out = String::with_capacity(USER_CODE_RAW_LEN + 1);
    for (i, &b) in chars.iter().enumerate() {
        if i == 4 {
            out.push('-');
        }
        out.push(char::from(b));
    }
    Ok(out)
}

/// Normalizes a user-entered device `user_code`: strips ASCII whitespace and hyphens,
/// uppercases ASCII letters, validates length and unambiguous alphabet membership,
/// and returns canonical `XXXX-XXXX` form.
pub(crate) fn normalize_user_code(raw: &str) -> Result<String, OidcError> {
    let mut cleaned = Vec::with_capacity(USER_CODE_RAW_LEN);
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if !ch.is_ascii_alphabetic() {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        }
        let upper = ch.to_ascii_uppercase() as u8;
        if !USER_CODE_ALPHABET.contains(&upper) {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        }
        if cleaned.len() >= USER_CODE_RAW_LEN {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        }
        cleaned.push(upper);
    }

    if cleaned.len() != USER_CODE_RAW_LEN {
        return Err(OidcError::InvalidRequest(
            "invalid or expired user code".into(),
        ));
    }

    let mut out = String::with_capacity(USER_CODE_RAW_LEN + 1);
    for (i, &b) in cleaned.iter().enumerate() {
        if i == 4 {
            out.push('-');
        }
        out.push(char::from(b));
    }
    Ok(out)
}

fn remaining_ttl(expires_at: OffsetDateTime, now: OffsetDateTime) -> StdDuration {
    let secs = (expires_at - now).whole_seconds().max(1);
    StdDuration::from_secs(u64::try_from(secs).unwrap_or(1))
}

impl OidcService {
    /// Handles `POST /oauth/device_authorization` per RFC 8628 §3.1-3.2.
    pub async fn request_device_authorization(
        &self,
        config: &OidcConfig,
        client_auth: &ClientAuth,
        req: DeviceAuthorizationRequest,
        ctx: &RequestContext,
    ) -> Result<DeviceAuthorizationResponse, OidcError> {
        let client = self.authenticate_client(client_auth).await?;
        if !client.allowed_grants.iter().any(|g| g == GRANT_DEVICE_CODE) {
            return Err(OidcError::UnauthorizedClient(
                "client is not authorized for the device_code grant".into(),
            ));
        }

        let scopes = if let Some(ref requested_scope) = req.scope {
            parse_and_validate_scopes(requested_scope, &client.allowed_scopes, false)?
        } else if client.allowed_scopes.is_empty() {
            return Err(OidcError::InvalidScope(
                "client has no allowed scopes".into(),
            ));
        } else {
            client.allowed_scopes.clone()
        };

        let verification_url = Url::parse(&config.device_verification_url).map_err(|_| {
            OidcError::ServerError("configured device_verification_url is invalid".into())
        })?;

        let now = self.clock.now();
        let expires_in = config.device_code_ttl.whole_seconds();
        let interval = config.device_poll_interval.whole_seconds();
        let expires_at = now + config.device_code_ttl;
        let ttl = remaining_ttl(expires_at, now);

        let raw_device_code = generate_opaque_token(32)?;
        let device_code_hash = sha256_hex(raw_device_code.expose_secret());
        let device_code_key = format!("{DEVICE_CODE_KEY_PREFIX}{device_code_hash}");

        // Reserve a collision-free user_code atomically via SET NX EX.
        let mut reserved: Option<(String, String, String)> = None;
        for _ in 0..MAX_USER_CODE_GENERATION_ATTEMPTS {
            let candidate = generate_user_code()?;
            let candidate_hash = sha256_hex(&candidate);
            let candidate_key = format!("{DEVICE_USER_CODE_KEY_PREFIX}{candidate_hash}");
            if self
                .cache
                .set_nx_ex(&candidate_key, &device_code_hash, ttl)
                .await?
            {
                reserved = Some((candidate, candidate_hash, candidate_key));
                break;
            }
        }
        let Some((user_code, user_code_hash, user_code_key)) = reserved else {
            return Err(OidcError::ServerError(
                "failed to allocate unique device user_code".into(),
            ));
        };

        let record = DeviceAuthorizationRecord {
            client_id: client.client_id.as_str().to_owned(),
            client_name: client.name.clone(),
            scopes,
            user_code_hash,
            interval_secs: interval,
            last_polled_at: None,
            created_at: now,
            expires_at,
            status: DeviceAuthorizationStatus::Pending,
        };
        let payload = serde_json::to_string(&record).map_err(|_| {
            OidcError::ServerError("failed to serialize device authorization payload".into())
        })?;

        match self.cache.set_nx_ex(&device_code_key, &payload, ttl).await {
            Ok(true) => {}
            Ok(false) => {
                let _ = self.cache.delete(&user_code_key).await;
                return Err(OidcError::ServerError(
                    "device_code collision while persisting authorization".into(),
                ));
            }
            Err(err) => {
                let _ = self.cache.delete(&user_code_key).await;
                return Err(err.into());
            }
        }

        let mut tx = self.storage.begin().await?;
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: None,
            event_type: "oidc.device_code_requested".into(),
            ip_address: ctx.ip_address.clone(),
            user_agent: ctx.user_agent.clone(),
            metadata: json!({
                "client_id": client.client_id.as_str(),
            }),
            created_at: now,
        })
        .await?;
        tx.commit().await?;

        let verification_uri_complete =
            append_query_params(&verification_url, &[("user_code", user_code.as_str())]);

        tracing::info!(
            client_id = %client.client_id,
            expires_in = expires_in,
            interval = interval,
            "issued device authorization request"
        );

        Ok(DeviceAuthorizationResponse {
            device_code: raw_device_code.expose_secret().to_owned(),
            user_code,
            verification_uri: config.device_verification_url.clone(),
            verification_uri_complete,
            expires_in,
            interval,
        })
    }

    /// Looks up a pending device authorization by `user_code` (case/hyphen/whitespace insensitive).
    pub async fn get_device_authorization_by_user_code(
        &self,
        user_code: &SecretString,
    ) -> Result<DeviceUserCodeInfo, OidcError> {
        let normalized = normalize_user_code(user_code.expose_secret())?;
        let user_code_key = format!("{DEVICE_USER_CODE_KEY_PREFIX}{}", sha256_hex(&normalized));

        let Some(device_code_hash) = self.cache.get(&user_code_key).await? else {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        };
        let device_code_key = format!("{DEVICE_CODE_KEY_PREFIX}{device_code_hash}");
        let Some(raw_record) = self.cache.get(&device_code_key).await? else {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        };
        let record: DeviceAuthorizationRecord = serde_json::from_str(&raw_record)
            .map_err(|_| OidcError::ServerError("corrupted device authorization payload".into()))?;

        let now = self.clock.now();
        if record.expires_at <= now || !matches!(record.status, DeviceAuthorizationStatus::Pending)
        {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        }

        Ok(DeviceUserCodeInfo {
            client_id: record.client_id,
            client_name: record.client_name,
            scopes: record.scopes,
            user_code: normalized,
            expires_at: record.expires_at,
        })
    }

    /// Resolves a pending device authorization (`Approve` or `Deny`) for an authenticated user.
    ///
    /// Uses compare-and-swap retries so concurrent device polling (`last_polled_at` updates)
    /// does not break user approval or denial.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_device_authorization(
        &self,
        user_code: &SecretString,
        user_id: UserId,
        auth_time: OffsetDateTime,
        amr: Vec<String>,
        session_acr: Option<&str>,
        step_up_at: Option<OffsetDateTime>,
        decision: ConsentDecision,
        ctx: &RequestContext,
    ) -> Result<(), OidcError> {
        let normalized = normalize_user_code(user_code.expose_secret())?;
        let user_code_hash = sha256_hex(&normalized);
        let user_code_key = format!("{DEVICE_USER_CODE_KEY_PREFIX}{user_code_hash}");

        let Some(device_code_hash) = self.cache.get(&user_code_key).await? else {
            return Err(OidcError::InvalidRequest(
                "invalid or expired user code".into(),
            ));
        };
        let device_code_key = format!("{DEVICE_CODE_KEY_PREFIX}{device_code_hash}");

        let mut policy_checked = false;
        let mut resolved_client_id: Option<String> = None;
        let mut resolved_at = self.clock.now();

        for _ in 0..MAX_CAS_ATTEMPTS {
            let Some(raw_record) = self.cache.get(&device_code_key).await? else {
                return Err(OidcError::InvalidRequest(
                    "invalid or expired user code".into(),
                ));
            };
            let record: DeviceAuthorizationRecord =
                serde_json::from_str(&raw_record).map_err(|_| {
                    OidcError::ServerError("corrupted device authorization payload".into())
                })?;

            let now = self.clock.now();
            if record.expires_at <= now {
                return Err(OidcError::InvalidRequest(
                    "invalid or expired user code".into(),
                ));
            }
            if !matches!(record.status, DeviceAuthorizationStatus::Pending) {
                return Err(OidcError::InvalidRequest(
                    "device authorization has already been resolved".into(),
                ));
            }

            if decision == ConsentDecision::Approve && !policy_checked {
                let client_id = ClientId::new(&record.client_id).map_err(|_| {
                    OidcError::ServerError("corrupted client_id in device authorization".into())
                })?;
                let client = {
                    let mut tx = self.storage.begin().await?;
                    let client = tx.find_oauth_client(&client_id).await?;
                    tx.commit().await?;
                    client.ok_or_else(|| {
                        OidcError::InvalidGrant(
                            "device authorization client no longer exists".into(),
                        )
                    })?
                };
                // Enforce client default_acr_values (e.g. AAL2 / MFA)
                if let Some(required_acr) =
                    idwick_core::domain::parse_requested_acr(None, &client.default_acr_values)
                {
                    let current_acr = session_acr
                        .and_then(|s| s.parse::<idwick_core::domain::AuthAssuranceLevel>().ok())
                        .unwrap_or_else(|| idwick_core::domain::acr_for_amr(&amr));
                    if !current_acr.satisfies(required_acr) {
                        return Err(OidcError::UnmetAuthenticationRequirements(format!(
                            "client requires assurance level {}",
                            required_acr.as_str()
                        )));
                    }
                }
                // Enforce client default_max_age_secs
                if let Some(max_age) = client.default_max_age_secs {
                    let effective_auth = step_up_at.map_or(auth_time, |s| s.max(auth_time));
                    let age_exceeded = if max_age == 0 {
                        !step_up_at.is_some_and(|t| {
                            let elapsed = (now - t).whole_seconds();
                            (0..=60).contains(&elapsed)
                        })
                    } else {
                        let elapsed = (now - effective_auth).whole_seconds();
                        elapsed < 0 || u64::try_from(elapsed).unwrap_or(u64::MAX) > max_age
                    };
                    if age_exceeded {
                        return Err(OidcError::LoginRequired(
                            "recent re-authentication is required for this client".into(),
                        ));
                    }
                }
                let policy_decision = self
                    .auth_policy
                    .evaluate(&AuthPolicyContext {
                        user_id,
                        client_id,
                        scopes: record.scopes.clone(),
                        ip_address: ctx.ip_address.clone(),
                        user_agent: ctx.user_agent.clone(),
                        action: AuthPolicyAction::Authorize,
                    })
                    .await?;
                if let AuthPolicyDecision::Deny { reason } = policy_decision {
                    return Err(OidcError::AccessDenied(reason));
                }
                policy_checked = true;
            }

            let mut updated = record.clone();
            updated.status = match decision {
                ConsentDecision::Approve => DeviceAuthorizationStatus::Approved {
                    user_id,
                    auth_time,
                    amr: amr.clone(),
                },
                ConsentDecision::Deny => DeviceAuthorizationStatus::Denied,
            };
            let new_raw = serde_json::to_string(&updated).map_err(|_| {
                OidcError::ServerError("failed to serialize device authorization payload".into())
            })?;
            let ttl = remaining_ttl(record.expires_at, now);

            if self
                .cache
                .compare_and_swap(&device_code_key, &raw_record, &new_raw, ttl)
                .await?
            {
                resolved_client_id = Some(record.client_id);
                resolved_at = now;
                break;
            }
        }

        let Some(client_id) = resolved_client_id else {
            return Err(OidcError::ServerError(
                "concurrent modification while resolving device authorization".into(),
            ));
        };

        // Best-effort cleanup so the user_code cannot be looked up or resolved again.
        let _ = self.cache.delete(&user_code_key).await;

        let event_type = match decision {
            ConsentDecision::Approve => "oidc.device_code_approved",
            ConsentDecision::Deny => "oidc.device_code_denied",
        };
        let mut tx = self.storage.begin().await?;
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(resolved_at),
            user_id: Some(user_id),
            event_type: event_type.into(),
            ip_address: ctx.ip_address.clone(),
            user_agent: ctx.user_agent.clone(),
            metadata: json!({
                "client_id": client_id,
            }),
            created_at: resolved_at,
        })
        .await?;
        tx.commit().await?;

        tracing::info!(
            client_id = %client_id,
            user_id = %user_id,
            decision = ?decision,
            "resolved device authorization"
        );
        Ok(())
    }

    /// Handles `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`
    /// per RFC 8628 §3.4-3.5.
    pub async fn exchange_device_code(
        &self,
        config: &OidcConfig,
        client_auth: &ClientAuth,
        req: DeviceCodeGrantRequest,
        ctx: &RequestContext,
    ) -> Result<TokenResponse, OidcError> {
        let client = self.authenticate_client(client_auth).await?;
        if !client.allowed_grants.iter().any(|g| g == GRANT_DEVICE_CODE) {
            return Err(OidcError::UnauthorizedClient(
                "client is not authorized for the device_code grant".into(),
            ));
        }

        let raw_code = req.device_code.expose_secret().trim();
        if raw_code.is_empty() {
            return Err(OidcError::InvalidRequest("device_code is required".into()));
        }

        let device_code_key = format!("{DEVICE_CODE_KEY_PREFIX}{}", sha256_hex(raw_code));

        for _ in 0..MAX_CAS_ATTEMPTS {
            let Some(raw_record) = self.cache.get(&device_code_key).await? else {
                return Err(OidcError::ExpiredToken(
                    "device_code is invalid, expired, or already used".into(),
                ));
            };
            let record: DeviceAuthorizationRecord =
                serde_json::from_str(&raw_record).map_err(|_| {
                    OidcError::ServerError("corrupted device authorization payload".into())
                })?;

            // Ownership check MUST happen before any mutation or deletion so another client
            // cannot invalidate or alter this client's device authorization.
            if record.client_id != client.client_id.as_str() {
                return Err(OidcError::InvalidGrant(
                    "device_code was not issued to this client".into(),
                ));
            }

            let now = self.clock.now();
            let user_code_key = format!("{DEVICE_USER_CODE_KEY_PREFIX}{}", record.user_code_hash);
            if record.expires_at <= now {
                let _ = self.cache.delete(&device_code_key).await;
                let _ = self.cache.delete(&user_code_key).await;
                return Err(OidcError::ExpiredToken("device_code has expired".into()));
            }

            match record.status {
                DeviceAuthorizationStatus::Pending => {
                    let is_slow_down = record
                        .last_polled_at
                        .is_some_and(|last| now - last < Duration::seconds(record.interval_secs));
                    let mut updated = record.clone();
                    updated.last_polled_at = Some(now);
                    if is_slow_down {
                        updated.interval_secs = record
                            .interval_secs
                            .saturating_add(SLOW_DOWN_INCREMENT_SECS);
                    }
                    let new_raw = serde_json::to_string(&updated).map_err(|_| {
                        OidcError::ServerError(
                            "failed to serialize device authorization payload".into(),
                        )
                    })?;
                    let ttl = remaining_ttl(record.expires_at, now);

                    if self
                        .cache
                        .compare_and_swap(&device_code_key, &raw_record, &new_raw, ttl)
                        .await?
                    {
                        if is_slow_down {
                            return Err(OidcError::SlowDown(
                                "polling too frequently; increase polling interval".into(),
                            ));
                        }
                        return Err(OidcError::AuthorizationPending(
                            "authorization is still pending".into(),
                        ));
                    }
                    // CAS mismatch (e.g. concurrent approval/denial): retry to observe latest state.
                }
                DeviceAuthorizationStatus::Denied => {
                    let _ = self.cache.get_del(&device_code_key).await?;
                    let _ = self.cache.delete(&user_code_key).await;
                    return Err(OidcError::AccessDenied(
                        "user denied device authorization".into(),
                    ));
                }
                DeviceAuthorizationStatus::Approved { .. } => {
                    // Single-use atomic consumption via GETDEL.
                    let Some(consumed_raw) = self.cache.get_del(&device_code_key).await? else {
                        return Err(OidcError::ExpiredToken(
                            "device_code has already been used".into(),
                        ));
                    };
                    let _ = self.cache.delete(&user_code_key).await;

                    let consumed: DeviceAuthorizationRecord = serde_json::from_str(&consumed_raw)
                        .map_err(|_| {
                        OidcError::ServerError("corrupted device authorization payload".into())
                    })?;
                    if consumed.client_id != client.client_id.as_str() {
                        return Err(OidcError::InvalidGrant(
                            "device_code was not issued to this client".into(),
                        ));
                    }
                    if consumed.expires_at <= now {
                        return Err(OidcError::ExpiredToken("device_code has expired".into()));
                    }
                    let DeviceAuthorizationStatus::Approved {
                        user_id,
                        auth_time,
                        amr,
                    } = consumed.status
                    else {
                        return Err(OidcError::ExpiredToken(
                            "device_code is no longer valid".into(),
                        ));
                    };

                    if !consumed
                        .scopes
                        .iter()
                        .all(|scope| client.allowed_scopes.iter().any(|allowed| allowed == scope))
                    {
                        return Err(OidcError::InvalidScope(
                            "device authorization scope is no longer permitted for client".into(),
                        ));
                    }

                    let policy_decision = self
                        .auth_policy
                        .evaluate(&AuthPolicyContext {
                            user_id,
                            client_id: client.client_id.clone(),
                            scopes: consumed.scopes.clone(),
                            ip_address: ctx.ip_address.clone(),
                            user_agent: ctx.user_agent.clone(),
                            action: AuthPolicyAction::TokenExchange,
                        })
                        .await?;
                    if let AuthPolicyDecision::Deny { reason } = policy_decision {
                        return Err(OidcError::AccessDenied(reason));
                    }

                    let user = {
                        let mut tx = self.storage.begin().await?;
                        let user = tx.find_user_by_id(user_id).await?.ok_or_else(|| {
                            OidcError::InvalidGrant("user no longer exists".into())
                        })?;
                        tx.commit().await?;
                        user
                    };
                    match user.effective_status(now) {
                        idwick_core::domain::UserAccountStatus::Active => {}
                        idwick_core::domain::UserAccountStatus::Suspended => {
                            return Err(OidcError::AccessDenied("account_suspended".into()));
                        }
                        idwick_core::domain::UserAccountStatus::Banned => {
                            return Err(OidcError::AccessDenied("account_banned".into()));
                        }
                        idwick_core::domain::UserAccountStatus::PendingDeletion => {
                            return Err(OidcError::AccessDenied("account_pending_deletion".into()));
                        }
                    }

                    let issue_refresh = client
                        .allowed_grants
                        .iter()
                        .any(|g| g == GRANT_REFRESH_TOKEN);
                    let family_id = TokenFamilyId::new_at(now);

                    let derived_acr = idwick_core::domain::acr_for_amr(&amr).as_str().to_owned();
                    let (response, refresh_record) = self
                        .mint_token_bundle(
                            config,
                            &user,
                            &client,
                            &consumed.scopes,
                            None,
                            now,
                            Some(auth_time),
                            Some(derived_acr),
                            Some(amr),
                            None,
                            None,
                            family_id,
                            issue_refresh,
                            None,
                            None,
                        )
                        .await?;

                    let mut tx = self.storage.begin().await?;
                    if let Some(ref refresh_record) = refresh_record {
                        tx.create_refresh_token(refresh_record).await?;
                    }
                    tx.insert_audit_log(&AuditLogEntry {
                        id: AuditLogId::new_at(now),
                        user_id: Some(user.id),
                        event_type: "oidc.token_issued".into(),
                        ip_address: ctx.ip_address.clone(),
                        user_agent: ctx.user_agent.clone(),
                        metadata: json!({
                            "client_id": client.client_id.as_str(),
                            "grant_type": GRANT_DEVICE_CODE,
                            "family_id": refresh_record.as_ref().map(|r| r.family_id.to_string()),
                        }),
                        created_at: now,
                    })
                    .await?;
                    tx.commit().await?;

                    tracing::info!(
                        client_id = %client.client_id,
                        user_id = %user.id,
                        "exchanged device code for OIDC token bundle"
                    );
                    return Ok(response);
                }
            }
        }

        Err(OidcError::ServerError(
            "concurrent modification while polling device authorization".into(),
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration as StdDuration;

    use async_trait::async_trait;
    use idwick_core::CoreError;
    use idwick_core::clock::{Clock, FakeClock};
    use idwick_core::domain::{
        GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN, OAuthClient, SigningAlgorithm, User, UserRole,
    };
    use idwick_core::events::NoopEventBus;
    use idwick_core::ids::{ClientId, UserId};
    use idwick_core::ports::{AuditLogFilter, CacheStore, RateLimitOutcome, Storage};
    use idwick_core::secrets::SecretString;
    use idwick_crypto::{
        AesGcmCipher, KekFormat, KeyManager, KeyRotationPolicy, generate_master_key,
        hash_client_secret,
    };
    use idwick_storage::{MemoryCache, MemoryStorage};
    use serde_json::json;
    use time::{Duration, OffsetDateTime};

    use super::*;

    const ISSUER: &str = "https://auth.example.com";
    const UNAMBIGUOUS_ALPHABET: &str = "BCDFGHJKLMNPQRSTVWXZ";

    struct DeviceTestHarness {
        storage: Arc<MemoryStorage>,
        clock: Arc<FakeClock>,
        service: OidcService,
        config: OidcConfig,
    }

    impl DeviceTestHarness {
        async fn with_cache(cache: Arc<dyn CacheStore>) -> Self {
            let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
            let clock = Arc::new(FakeClock::new(now));
            let storage = Arc::new(MemoryStorage::new());
            let kek = generate_master_key(KekFormat::Hex).unwrap();
            let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
            let key_manager = Arc::new(KeyManager::new(
                storage.clone(),
                cipher,
                clock.clone(),
                KeyRotationPolicy::default(),
            ));
            key_manager.bootstrap().await.unwrap();
            let service = OidcService::new(
                storage.clone(),
                cache,
                key_manager,
                clock.clone(),
                Arc::new(NoopEventBus),
            );
            let config = OidcConfig::with_defaults(ISSUER).unwrap();
            Self {
                storage,
                clock,
                service,
                config,
            }
        }

        async fn new() -> Self {
            Self::with_cache(Arc::new(MemoryCache::new())).await
        }

        async fn create_device_client(
            &self,
            client_id: &str,
            secret: Option<&str>,
            is_public: bool,
            allowed_grants: Vec<&str>,
        ) -> OAuthClient {
            let now = self.clock.now();
            let client = OAuthClient {
                client_id: ClientId::new(client_id).unwrap(),
                name: format!("Device CLI {client_id}"),
                client_secret_hash: secret.map(|s| hash_client_secret(&SecretString::from(s))),
                redirect_uris: vec![],
                post_logout_redirect_uris: vec![],
                allowed_scopes: vec![
                    "openid".to_owned(),
                    "profile".to_owned(),
                    "email".to_owned(),
                ],
                allowed_grants: allowed_grants.into_iter().map(str::to_owned).collect(),
                signing_algorithm: SigningAlgorithm::EdDsa,
                is_public,
                backchannel_logout_uri: None,
                backchannel_logout_session_required: false,
                custom_claims_config: None,
                default_max_age_secs: None,
                default_acr_values: Vec::new(),
                require_pushed_authorization_requests: false,
                allow_pat_introspection: false,
                allowed_resources: Vec::new(),
                dynamically_registered: false,
                dcr_expires_at: None,
                created_at: now,
                updated_at: now,
            };
            let mut tx = self.storage.begin().await.unwrap();
            tx.create_oauth_client(&client).await.unwrap();
            tx.commit().await.unwrap();
            client
        }

        async fn create_user(&self) -> User {
            let now = self.clock.now();
            let user = User {
                id: UserId::new_at(now),
                username: Some("alice".to_owned()),
                display_name: Some("Alice Example".to_owned()),
                avatar_url: None,
                email: Some("alice@example.com".to_owned()),
                email_verified_at: Some(now),
                role: UserRole::User,
                status: idwick_core::domain::UserAccountStatus::Active,
                suspended_until: None,
                suspended_reason: None,
                suspended_reason_public: false,
                suspended_by: None,
                suspended_at: None,
                deletion_requested_at: None,
                scheduled_deletion_at: None,
                locale: None,
                zoneinfo: None,
                preferences: json!({}),
                created_at: now,
                updated_at: now,
            };
            let mut tx = self.storage.begin().await.unwrap();
            tx.create_user(&user).await.unwrap();
            tx.commit().await.unwrap();
            user
        }

        async fn list_audit_logs(&self) -> Vec<idwick_core::domain::AuditLogEntry> {
            let mut tx = self.storage.begin().await.unwrap();
            let logs = tx
                .list_audit_logs(&AuditLogFilter {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap();
            tx.commit().await.unwrap();
            logs.items
        }
    }

    #[tokio::test]
    async fn device_flow_pending_slow_down_approve_and_single_use_replay() {
        let h = DeviceTestHarness::new().await;
        h.create_device_client(
            "cli-app",
            None,
            true,
            vec![GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN],
        )
        .await;
        let user = h.create_user().await;
        let client_auth = ClientAuth {
            client_id: "cli-app".to_owned(),
            client_secret: None,
        };
        let ctx = RequestContext {
            ip_address: Some("203.0.113.10".to_owned()),
            user_agent: Some("idwick-cli/1.0".to_owned()),
        };

        let resp = h
            .service
            .request_device_authorization(
                &h.config,
                &client_auth,
                DeviceAuthorizationRequest {
                    scope: Some("openid profile".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap();

        // 8-char XXXX-XXXX user_code from unambiguous alphabet
        assert_eq!(resp.user_code.len(), 9);
        assert_eq!(resp.user_code.as_bytes()[4], b'-');
        let raw_chars: String = resp.user_code.chars().filter(|&c| c != '-').collect();
        assert_eq!(raw_chars.len(), 8);
        assert!(raw_chars.chars().all(|c| UNAMBIGUOUS_ALPHABET.contains(c)));
        assert_eq!(resp.verification_uri, format!("{ISSUER}/device"));
        assert_eq!(
            resp.verification_uri_complete,
            format!("{ISSUER}/device?user_code={}", resp.user_code)
        );
        assert_eq!(resp.expires_in, h.config.device_code_ttl.whole_seconds());
        assert_eq!(resp.interval, h.config.device_poll_interval.whole_seconds());

        // Debug redaction check
        let debug_str = format!("{resp:?}");
        assert!(!debug_str.contains(&resp.device_code));
        assert!(!debug_str.contains(&resp.user_code));

        // First poll -> AuthorizationPending
        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::AuthorizationPending(_)),
            "expected AuthorizationPending, got {err:?}"
        );

        // Immediate second poll before interval elapses -> SlowDown (interval becomes interval + 5)
        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::SlowDown(_)),
            "expected SlowDown, got {err:?}"
        );

        // Polling after interval (5s) but before interval + 5 (10s) still returns SlowDown
        // (and per RFC 8628 §3.5 bumps interval by another +5s to 15s)
        h.clock.advance(Duration::seconds(resp.interval));
        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::SlowDown(_)),
            "expected SlowDown when polling after initial interval, got {err:?}"
        );

        // Polling after the updated interval (15s) returns AuthorizationPending
        h.clock.advance(Duration::seconds(resp.interval + 10));
        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::AuthorizationPending(_)),
            "expected AuthorizationPending after waiting updated interval, got {err:?}"
        );

        // Lookup and approve with lowercase, unhyphenated, whitespace-padded user_code
        let messy_code = SecretString::from(format!("  {}  ", raw_chars.to_ascii_lowercase()));
        let info = h
            .service
            .get_device_authorization_by_user_code(&messy_code)
            .await
            .unwrap();
        assert_eq!(info.client_id, "cli-app");
        assert_eq!(info.client_name, "Device CLI cli-app");
        assert_eq!(info.scopes, vec!["openid", "profile"]);
        assert_eq!(info.user_code, resp.user_code);

        let auth_time = h.clock.now();
        h.service
            .resolve_device_authorization(
                &messy_code,
                user.id,
                auth_time,
                vec!["pwd".to_owned()],
                None,
                None,
                ConsentDecision::Approve,
                &ctx,
            )
            .await
            .unwrap();

        // Audit log oidc.device_code_approved written without device_code or user_code
        let logs = h.list_audit_logs().await;
        let approved_log = logs
            .iter()
            .find(|l| l.event_type == "oidc.device_code_approved")
            .expect("missing oidc.device_code_approved audit log");
        assert_eq!(approved_log.user_id, Some(user.id));
        let meta_str = approved_log.metadata.to_string();
        assert!(!meta_str.contains(&resp.device_code));
        assert!(!meta_str.contains(&resp.user_code));
        assert!(!meta_str.contains(&raw_chars));

        // Next poll returns TokenResponse
        let tokens = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(tokens.token_type, "Bearer");
        assert!(tokens.id_token.is_some());
        assert!(tokens.refresh_token.is_some());
        assert_eq!(tokens.scope, "openid profile");

        // Immediate replay of device_code returns ExpiredToken
        let replay_err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(replay_err, OidcError::ExpiredToken(_)),
            "expected ExpiredToken on replay, got {replay_err:?}"
        );
    }

    #[tokio::test]
    async fn device_flow_denied_and_expired() {
        let h = DeviceTestHarness::new().await;
        h.create_device_client("cli-app", None, true, vec![GRANT_DEVICE_CODE])
            .await;
        let user = h.create_user().await;
        let client_auth = ClientAuth {
            client_id: "cli-app".to_owned(),
            client_secret: None,
        };
        let ctx = RequestContext::default();

        // Case 1: Denial
        let denied_resp = h
            .service
            .request_device_authorization(
                &h.config,
                &client_auth,
                DeviceAuthorizationRequest {
                    scope: Some("openid".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap();

        let now = h.clock.now();
        h.service
            .resolve_device_authorization(
                &SecretString::from(denied_resp.user_code.clone()),
                user.id,
                now,
                vec!["pwd".to_owned()],
                None,
                None,
                ConsentDecision::Deny,
                &ctx,
            )
            .await
            .unwrap();

        let logs = h.list_audit_logs().await;
        let denied_log = logs
            .iter()
            .find(|l| l.event_type == "oidc.device_code_denied")
            .expect("missing oidc.device_code_denied audit log");
        let meta_str = denied_log.metadata.to_string();
        assert!(!meta_str.contains(&denied_resp.device_code));
        assert!(!meta_str.contains(&denied_resp.user_code));

        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(denied_resp.device_code),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::AccessDenied(_)),
            "expected AccessDenied, got {err:?}"
        );

        // Case 2: Expiration via FakeClock
        let exp_resp = h
            .service
            .request_device_authorization(
                &h.config,
                &client_auth,
                DeviceAuthorizationRequest {
                    scope: Some("openid".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap();

        h.clock
            .advance(h.config.device_code_ttl + Duration::seconds(1));

        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(exp_resp.device_code),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::ExpiredToken(_)),
            "expected ExpiredToken after TTL, got {err:?}"
        );
    }

    #[tokio::test]
    async fn device_flow_wrong_client_rejected_without_deleting_record() {
        let h = DeviceTestHarness::new().await;
        h.create_device_client("client-a", None, true, vec![GRANT_DEVICE_CODE])
            .await;
        h.create_device_client("client-b", None, true, vec![GRANT_DEVICE_CODE])
            .await;
        let user = h.create_user().await;
        let auth_a = ClientAuth {
            client_id: "client-a".to_owned(),
            client_secret: None,
        };
        let auth_b = ClientAuth {
            client_id: "client-b".to_owned(),
            client_secret: None,
        };
        let ctx = RequestContext::default();

        let resp = h
            .service
            .request_device_authorization(
                &h.config,
                &auth_a,
                DeviceAuthorizationRequest {
                    scope: Some("openid".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap();

        // Client B polls Client A's device_code -> InvalidGrant without deleting record
        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &auth_b,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::InvalidGrant(_)),
            "expected InvalidGrant for wrong client, got {err:?}"
        );

        // User approves Client A's device authorization
        h.service
            .resolve_device_authorization(
                &SecretString::from(resp.user_code),
                user.id,
                h.clock.now(),
                vec!["pwd".to_owned()],
                None,
                None,
                ConsentDecision::Approve,
                &ctx,
            )
            .await
            .unwrap();

        // Client B polls again after approval -> still InvalidGrant without consuming record
        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &auth_b,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code.clone()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::InvalidGrant(_)),
            "expected InvalidGrant for wrong client after approval, got {err:?}"
        );

        // Client A can still exchange its device_code successfully
        let tokens = h
            .service
            .exchange_device_code(
                &h.config,
                &auth_a,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code),
                },
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(tokens.token_type, "Bearer");
    }

    /// Cache wrapper that injects a simulated concurrent `last_polled_at` update right before the
    /// first `compare_and_swap` call, deterministically exercising the CAS retry path.
    struct ConcurrentPollInjectingCache {
        inner: MemoryCache,
        injected: AtomicBool,
    }

    impl ConcurrentPollInjectingCache {
        fn new() -> Self {
            Self {
                inner: MemoryCache::new(),
                injected: AtomicBool::new(false),
            }
        }
    }

    #[async_trait]
    impl CacheStore for ConcurrentPollInjectingCache {
        async fn get(&self, key: &str) -> Result<Option<String>, CoreError> {
            self.inner.get(key).await
        }

        async fn set_ex(&self, key: &str, value: &str, ttl: StdDuration) -> Result<(), CoreError> {
            self.inner.set_ex(key, value, ttl).await
        }

        async fn set_nx_ex(
            &self,
            key: &str,
            value: &str,
            ttl: StdDuration,
        ) -> Result<bool, CoreError> {
            self.inner.set_nx_ex(key, value, ttl).await
        }

        async fn compare_and_swap(
            &self,
            key: &str,
            expected: &str,
            new_value: &str,
            ttl: StdDuration,
        ) -> Result<bool, CoreError> {
            if !self.injected.swap(true, Ordering::SeqCst) {
                // Simulate a concurrent poll modifying `last_polled_at` in the cached JSON.
                if let Some(current) = self.inner.get(key).await?
                    && let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(&current)
                {
                    json_val["last_polled_at"] = json!("2025-10-09T08:53:21Z");
                    let mutated = serde_json::to_string(&json_val).unwrap();
                    self.inner.set_ex(key, &mutated, ttl).await?;
                }
            }
            self.inner
                .compare_and_swap(key, expected, new_value, ttl)
                .await
        }

        async fn get_del(&self, key: &str) -> Result<Option<String>, CoreError> {
            self.inner.get_del(key).await
        }

        async fn delete(&self, key: &str) -> Result<(), CoreError> {
            self.inner.delete(key).await
        }

        async fn check_rate_limit(
            &self,
            key: &str,
            limit: u64,
            window: StdDuration,
            now: OffsetDateTime,
        ) -> Result<RateLimitOutcome, CoreError> {
            self.inner.check_rate_limit(key, limit, window, now).await
        }

        async fn health_check(&self) -> Result<(), CoreError> {
            self.inner.health_check().await
        }
    }

    #[tokio::test]
    async fn device_flow_concurrent_poll_does_not_break_approval() {
        let cache = Arc::new(ConcurrentPollInjectingCache::new());
        let h = DeviceTestHarness::with_cache(cache.clone()).await;
        h.create_device_client("cli-app", None, true, vec![GRANT_DEVICE_CODE])
            .await;
        let user = h.create_user().await;
        let client_auth = ClientAuth {
            client_id: "cli-app".to_owned(),
            client_secret: None,
        };
        let ctx = RequestContext::default();

        let resp = h
            .service
            .request_device_authorization(
                &h.config,
                &client_auth,
                DeviceAuthorizationRequest {
                    scope: Some("openid".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap();

        // First CAS inside resolve_device_authorization will collide with simulated concurrent poll;
        // CAS retry loop must re-read and succeed on the next attempt.
        h.service
            .resolve_device_authorization(
                &SecretString::from(resp.user_code),
                user.id,
                h.clock.now(),
                vec!["pwd".to_owned()],
                None,
                None,
                ConsentDecision::Approve,
                &ctx,
            )
            .await
            .unwrap();
        assert!(
            cache.injected.load(Ordering::SeqCst),
            "expected CAS conflict to have been injected"
        );

        let tokens = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from(resp.device_code),
                },
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(tokens.token_type, "Bearer");
    }

    #[test]
    fn user_code_generation_and_normalization_rules() {
        for _ in 0..64 {
            let code = generate_user_code().unwrap();
            assert_eq!(code.len(), 9);
            assert_eq!(code.as_bytes()[4], b'-');
            let normalized = normalize_user_code(&code.to_ascii_lowercase().replace('-', "  "))
                .expect("generated code must normalize cleanly");
            assert_eq!(normalized, code);
        }

        assert_eq!(normalize_user_code("  wdjb-mjht ").unwrap(), "WDJB-MJHT");
        assert_eq!(normalize_user_code("wdjbmjht").unwrap(), "WDJB-MJHT");

        // Vowels, ambiguous digits, wrong length, and non-ASCII must be rejected.
        for invalid in [
            "",
            "WDJB-MJH",
            "WDJB-MJHTX",
            "ADJB-MJHT", // vowel A
            "0DJB-MJHT", // digit 0
            "1DJB-MJHT", // digit 1
            "ODJB-MJHT", // vowel O
            "IDJB-MJHT", // vowel I
            "WDJB-MJ!T", // symbol
        ] {
            assert!(
                normalize_user_code(invalid).is_err(),
                "expected invalid user_code to be rejected: {invalid}"
            );
        }
    }

    #[tokio::test]
    async fn device_flow_rejects_client_without_device_grant() {
        let h = DeviceTestHarness::new().await;
        h.create_device_client(
            "no-device-client",
            None,
            true,
            vec![idwick_core::domain::GRANT_AUTHORIZATION_CODE],
        )
        .await;
        let client_auth = ClientAuth {
            client_id: "no-device-client".to_owned(),
            client_secret: None,
        };
        let ctx = RequestContext::default();

        let err = h
            .service
            .request_device_authorization(
                &h.config,
                &client_auth,
                DeviceAuthorizationRequest {
                    scope: Some("openid".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::UnauthorizedClient(_)));

        let err = h
            .service
            .exchange_device_code(
                &h.config,
                &client_auth,
                DeviceCodeGrantRequest {
                    device_code: SecretString::from("any-code"),
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::UnauthorizedClient(_)));
    }

    #[tokio::test]
    async fn device_authorization_enforces_client_default_acr_values() {
        let h = DeviceTestHarness::new().await;
        let user = h.create_user().await;
        h.create_device_client(
            "aal2-device-cli",
            None,
            true,
            vec![idwick_core::domain::GRANT_DEVICE_CODE],
        )
        .await;
        // Require AAL2 on this client.
        {
            let mut tx = h.storage.begin().await.unwrap();
            let cid = ClientId::new("aal2-device-cli").unwrap();
            let mut client = tx.find_oauth_client(&cid).await.unwrap().unwrap();
            client.default_acr_values = vec![idwick_core::domain::ACR_AAL2.to_owned()];
            tx.update_oauth_client(&client).await.unwrap();
            tx.commit().await.unwrap();
        }
        let client_auth = ClientAuth {
            client_id: "aal2-device-cli".to_owned(),
            client_secret: None,
        };
        let ctx = RequestContext::default();
        let resp = h
            .service
            .request_device_authorization(
                &h.config,
                &client_auth,
                DeviceAuthorizationRequest {
                    scope: Some("openid".to_owned()),
                },
                &ctx,
            )
            .await
            .unwrap();

        // AAL1 session must be rejected with UnmetAuthenticationRequirements.
        let err = h
            .service
            .resolve_device_authorization(
                &SecretString::from(resp.user_code.clone()),
                user.id,
                h.clock.now(),
                vec!["pwd".to_owned()],
                Some(idwick_core::domain::ACR_AAL1),
                None,
                ConsentDecision::Approve,
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OidcError::UnmetAuthenticationRequirements(_)),
            "expected UnmetAuthenticationRequirements, got {err:?}"
        );

        // AAL2 session succeeds.
        h.service
            .resolve_device_authorization(
                &SecretString::from(resp.user_code),
                user.id,
                h.clock.now(),
                vec!["pwd".to_owned(), "otp".to_owned(), "mfa".to_owned()],
                Some(idwick_core::domain::ACR_AAL2),
                Some(h.clock.now()),
                ConsentDecision::Approve,
                &ctx,
            )
            .await
            .unwrap();
    }
}
