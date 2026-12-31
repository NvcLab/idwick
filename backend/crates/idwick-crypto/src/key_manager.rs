//! Asymmetric signing key lifecycle manager, zero-downtime rotation, and in-process JWKS cache.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::domain::{AuditLogEntry, SigningKey, SigningKeyStatus};
use idwick_core::ids::{AuditLogId, KeyId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::ExposeSecret;
use jsonwebtoken::{EncodingKey, TokenData, Validation};
use serde::Serialize;
use serde::de::DeserializeOwned;
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use uuid::{NoContext, Timestamp, Uuid};

use crate::jwk::{JwkSet, PublicJwk, SigningAlgorithm, compute_jwks_etag, generate_keypair};
use crate::jwt::{
    PreparedDecodingKey, build_encoding_key, decode_jwt_header, prepare_decoding_key,
    sign_jwt_with_encoding_key, verify_jwt_with_prepared_key,
};

/// Minimum cooldown between forced JWKS DB reloads triggered by unknown `kid`s,
/// preventing unauthenticated PostgreSQL pool exhaustion DoS.
const UNKNOWN_KID_RELOAD_COOLDOWN: Duration = Duration::seconds(5);

/// Policy controlling signing algorithm, `verify_only` grace window, and in-process JWKS caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRotationPolicy {
    pub algorithm: SigningAlgorithm,
    /// Duration a rotated key stays in `verify_only` (`max_token_ttl + buffer`) before becoming `retired`.
    pub verify_only_grace_period: Duration,
    /// Maximum age of the in-process JWKS and active-key caches before refreshing from storage.
    pub jwks_cache_ttl: Duration,
}

impl KeyRotationPolicy {
    /// Builds a policy from `max_token_ttl_secs`, `buffer_secs`, and `jwks_cache_ttl_secs`.
    pub fn from_secs(
        algorithm: SigningAlgorithm,
        max_token_ttl_secs: u64,
        buffer_secs: u64,
        jwks_cache_ttl_secs: u64,
    ) -> Result<Self, CoreError> {
        let grace_secs = max_token_ttl_secs
            .checked_add(buffer_secs)
            .ok_or_else(|| CoreError::InvalidInput("key rotation grace period overflow".into()))?;
        let grace_i64 = i64::try_from(grace_secs).map_err(|_| {
            CoreError::InvalidInput("key rotation grace period out of range".into())
        })?;
        let cache_i64 = i64::try_from(jwks_cache_ttl_secs)
            .map_err(|_| CoreError::InvalidInput("jwks_cache_ttl_secs out of range".into()))?;

        if grace_i64 <= 0 {
            return Err(CoreError::InvalidInput(
                "verify_only grace period must be greater than zero".into(),
            ));
        }
        if cache_i64 <= 0 {
            return Err(CoreError::InvalidInput(
                "jwks_cache_ttl_secs must be greater than zero".into(),
            ));
        }

        Ok(Self {
            algorithm,
            verify_only_grace_period: Duration::seconds(grace_i64),
            jwks_cache_ttl: Duration::seconds(cache_i64),
        })
    }
}

impl Default for KeyRotationPolicy {
    fn default() -> Self {
        Self {
            algorithm: SigningAlgorithm::EdDsa,
            verify_only_grace_period: Duration::seconds(7200),
            jwks_cache_ttl: Duration::seconds(60),
        }
    }
}

/// Snapshot of public JWKS cached in memory to avoid hitting PostgreSQL on every request.
#[derive(Debug, Clone)]
pub struct CachedJwks {
    pub jwk_set: JwkSet,
    pub serialized_json: Bytes,
    pub etag: String,
    pub cached_at: OffsetDateTime,
    /// Upper bound for cache validity (`min(cached_at + jwks_cache_ttl, earliest verify_only expiry)`).
    pub valid_until: OffsetDateTime,
    decoding_keys: HashMap<String, PreparedDecodingKey>,
}

struct ActiveSigningMaterial {
    kid: KeyId,
    algorithm: SigningAlgorithm,
    encoding_key: Arc<EncodingKey>,
}

struct CachedActiveKey {
    material: ActiveSigningMaterial,
    cached_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReloadMode {
    IfExpired,
    RateLimited,
    Unconditional,
}

/// Summary of a zero-downtime key rotation operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationResult {
    pub new_active_kid: KeyId,
    pub previous_active_kid: Option<KeyId>,
    pub retired_kids: Vec<KeyId>,
}

/// Lock-free snapshot of in-process JWKS cache telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JwksCacheStats {
    pub hits: u64,
    pub reloads: u64,
}

/// Orchestrates signing key bootstrap, zero-downtime rotation, JWT signing/verification,
/// and in-process JWKS caching with singleflight reload coalescing.
pub struct KeyManager {
    storage: Arc<dyn Storage>,
    cipher: Arc<dyn KeyCipher>,
    clock: Arc<dyn Clock>,
    policy: KeyRotationPolicy,
    jwks_cache: Arc<ArcSwapOption<CachedJwks>>,
    active_key_cache: Arc<RwLock<HashMap<SigningAlgorithm, CachedActiveKey>>>,
    reload_lock: Arc<Mutex<()>>,
    cache_invalidation_gen: AtomicU64,
    jwks_cache_hits: AtomicU64,
    jwks_reloads: AtomicU64,
}

impl KeyManager {
    /// Returns the underlying `KeyCipher` used for envelope encryption at rest.
    #[must_use]
    pub fn cipher(&self) -> &dyn KeyCipher {
        self.cipher.as_ref()
    }

    /// Returns a cloned `Arc<dyn KeyCipher>` handle for services that own a cipher reference.
    #[must_use]
    pub fn cipher_arc(&self) -> Arc<dyn KeyCipher> {
        Arc::clone(&self.cipher)
    }

    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        cipher: Arc<dyn KeyCipher>,
        clock: Arc<dyn Clock>,
        policy: KeyRotationPolicy,
    ) -> Self {
        Self {
            storage,
            cipher,
            clock,
            policy,
            jwks_cache: Arc::new(ArcSwapOption::empty()),
            active_key_cache: Arc::new(RwLock::new(HashMap::new())),
            reload_lock: Arc::new(Mutex::new(())),
            cache_invalidation_gen: AtomicU64::new(0),
            jwks_cache_hits: AtomicU64::new(0),
            jwks_reloads: AtomicU64::new(0),
        }
    }

    /// Returns cumulative counts of in-process JWKS cache hits and storage reloads.
    #[must_use]
    pub fn jwks_cache_stats(&self) -> JwksCacheStats {
        JwksCacheStats {
            hits: self.jwks_cache_hits.load(Ordering::Relaxed),
            reloads: self.jwks_reloads.load(Ordering::Relaxed),
        }
    }

    /// Returns the configured rotation policy.
    #[must_use]
    pub const fn policy(&self) -> KeyRotationPolicy {
        self.policy
    }

    /// Ensures an `active` signing key exists for every supported signing algorithm
    /// (`EdDSA`, `ES256`, `RS256`).
    ///
    /// Guarded by `lock_signing_keys()` (`pg_advisory_xact_lock` in PostgreSQL) so concurrent
    /// rolling deploys never race or fail with duplicate-active-key errors.
    pub async fn bootstrap(&self) -> Result<Vec<SigningKey>, CoreError> {
        let mut tx = self.storage.begin().await?;
        tx.lock_signing_keys().await?;

        let now = self.clock.now();
        let mut active_keys = Vec::with_capacity(SigningAlgorithm::ALL.len());
        let mut created_keys = Vec::new();

        for algorithm in SigningAlgorithm::ALL {
            if let Some(existing) = tx.find_active_signing_key(algorithm.as_str()).await? {
                active_keys.push(existing);
                continue;
            }

            let new_key = self.generate_encrypted_signing_key(algorithm, now)?;
            let created = tx.create_signing_key(&new_key).await?;
            created_keys.push((
                created.kid.clone(),
                created.algorithm.clone(),
                created.kek_version,
            ));
            active_keys.push(created);
        }

        tx.commit().await?;

        if !created_keys.is_empty() {
            self.invalidate_caches();
            for (kid, algorithm, kek_version) in created_keys {
                tracing::info!(
                    kid = %kid,
                    algorithm = %algorithm,
                    kek_version = kek_version,
                    "bootstrapped initial active OIDC signing key"
                );
            }
        }
        Ok(active_keys)
    }

    /// Performs a zero-downtime key rotation for the default policy algorithm.
    pub async fn rotate(&self) -> Result<KeyRotationResult, CoreError> {
        self.rotate_for(self.policy.algorithm).await
    }

    /// Performs a zero-downtime key rotation for `algorithm`:
    /// 1. Transitions the current `active` key for `algorithm` (if any) to `verify_only` (`rotated_at = now`).
    /// 2. Transitions any `verify_only` keys past `verify_only_grace_period` to `retired`.
    /// 3. Generates and activates a fresh signing key for `algorithm`.
    /// 4. Records a `keys.signing_key_rotated` audit log entry in the same transaction.
    /// 5. Invalidates the in-process JWKS and active-key caches.
    pub async fn rotate_for(
        &self,
        algorithm: SigningAlgorithm,
    ) -> Result<KeyRotationResult, CoreError> {
        let mut tx = self.storage.begin().await?;
        tx.lock_signing_keys().await?;
        let now = self.clock.now();

        let previous_active = tx.find_active_signing_key(algorithm.as_str()).await?;

        let previous_active_kid = if let Some(active) = previous_active {
            tx.update_signing_key_status(&active.kid, SigningKeyStatus::VerifyOnly, Some(now))
                .await?;
            Some(active.kid)
        } else {
            None
        };

        let retired_kids = self.retire_expired_in_tx(&mut *tx, now).await?;

        let new_key = self.generate_encrypted_signing_key(algorithm, now)?;
        let created = tx.create_signing_key(&new_key).await?;

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: None,
            event_type: "keys.signing_key_rotated".to_owned(),
            ip_address: None,
            user_agent: None,
            metadata: serde_json::json!({
                "algorithm": algorithm.as_str(),
                "new_active_kid": created.kid.as_str(),
                "previous_active_kid": previous_active_kid.as_ref().map(KeyId::as_str),
                "retired_kids": retired_kids.iter().map(KeyId::as_str).collect::<Vec<_>>(),
            }),
            created_at: now,
        })
        .await?;

        tx.commit().await?;

        self.invalidate_caches();
        tracing::info!(
            new_active_kid = %created.kid,
            previous_active_kid = ?previous_active_kid,
            retired_count = retired_kids.len(),
            algorithm = %created.algorithm,
            kek_version = created.kek_version,
            "rotated OIDC signing key"
        );

        Ok(KeyRotationResult {
            new_active_kid: created.kid,
            previous_active_kid,
            retired_kids,
        })
    }

    /// Transitions any `verify_only` keys whose grace period (`max_token_ttl + buffer`)
    /// has elapsed into `retired` and invalidates caches if any changed.
    pub async fn retire_expired_keys(&self) -> Result<Vec<KeyId>, CoreError> {
        let mut tx = self.storage.begin().await?;
        tx.lock_signing_keys().await?;
        let now = self.clock.now();

        let retired_kids = self.retire_expired_in_tx(&mut *tx, now).await?;
        tx.commit().await?;

        if !retired_kids.is_empty() {
            self.invalidate_caches();
            tracing::info!(
                retired_count = retired_kids.len(),
                "retired expired verify_only OIDC signing keys"
            );
        }

        Ok(retired_kids)
    }

    /// Returns the public JWKS (containing `active` and non-expired `verify_only` keys)
    /// served from the lock-free `ArcSwapOption` cache with singleflight reload coalescing.
    pub async fn jwks(&self) -> Result<Arc<CachedJwks>, CoreError> {
        let now = self.clock.now();
        if let Some(cached) = self.read_fresh_jwks_cache(now) {
            self.jwks_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(cached);
        }
        self.reload_jwks_coalesced(ReloadMode::IfExpired).await
    }

    /// Explicitly invalidates the in-process JWKS and active-key caches.
    pub fn invalidate_jwks_cache(&self) {
        self.invalidate_caches();
    }

    fn invalidate_caches(&self) {
        self.cache_invalidation_gen.fetch_add(1, Ordering::SeqCst);
        self.jwks_cache.store(None);
        {
            let mut guard = self
                .active_key_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clear();
        }
    }

    /// Signs `claims` with the currently `active` signing key for the default policy algorithm.
    ///
    /// Guarantees that `active.kid` is present in the local JWKS cache before returning,
    /// so a replica never emits a token whose `kid` it is not yet serving on `/.well-known/jwks.json`.
    pub async fn sign_jwt<T: Serialize>(&self, claims: &T) -> Result<String, CoreError> {
        self.sign_jwt_for(self.policy.algorithm, claims).await
    }

    /// Signs `claims` with the currently `active` signing key for `algorithm`.
    ///
    /// Guarantees that `active.kid` is present in the local JWKS cache before returning,
    /// so a replica never emits a token whose `kid` it is not yet serving on `/.well-known/jwks.json`.
    pub async fn sign_jwt_for<T: Serialize>(
        &self,
        algorithm: SigningAlgorithm,
        claims: &T,
    ) -> Result<String, CoreError> {
        self.sign_jwt_for_with_typ(algorithm, claims, None).await
    }

    /// Signs `claims` with the currently `active` signing key for `algorithm` and an optional
    /// explicit JOSE `typ` header (e.g. `Some("logout+jwt")`).
    pub async fn sign_jwt_for_with_typ<T: Serialize>(
        &self,
        algorithm: SigningAlgorithm,
        claims: &T,
        typ: Option<&str>,
    ) -> Result<String, CoreError> {
        let active = self.get_active_signing_key(algorithm).await?;

        // Ensure the local JWKS cache already publishes `kid` before issuing the token.
        let now = self.clock.now();
        let jwks_has_kid = self
            .read_fresh_jwks_cache(now)
            .is_some_and(|c| c.decoding_keys.contains_key(active.kid.as_str()));
        if !jwks_has_kid {
            let _ = self
                .reload_jwks_coalesced(ReloadMode::Unconditional)
                .await?;
        }

        sign_jwt_with_encoding_key(
            &active.kid,
            active.algorithm,
            &active.encoding_key,
            claims,
            typ,
        )
    }

    /// Verifies a JWT against `active` or `verify_only` keys in the JWKS cache.
    ///
    /// On an unknown `kid` cache miss, performs a rate-limited, singleflight reload of the
    /// JWKS cache (picking up cross-process rotations while preventing unknown-`kid` DB DoS).
    /// Tokens signed by `retired` or unknown keys are rejected with `CoreError::Unauthorized`.
    pub async fn verify_jwt<T: DeserializeOwned>(
        &self,
        token: &str,
        validation: &Validation,
    ) -> Result<TokenData<T>, CoreError> {
        let (header, kid) = decode_jwt_header(token)?;

        let cached = self.jwks().await?;
        if let Some(prepared) = cached.decoding_keys.get(kid.as_str()) {
            return verify_jwt_with_prepared_key(token, &header, prepared, validation);
        }

        // Rate-limited reload for cross-process rotations (e.g. `idwick keys rotate`).
        let cooldown = self.unknown_kid_reload_cooldown();
        let now = self.clock.now();
        if now - cached.cached_at >= cooldown {
            let refreshed = self.reload_jwks_coalesced(ReloadMode::RateLimited).await?;
            if let Some(prepared) = refreshed.decoding_keys.get(kid.as_str()) {
                return verify_jwt_with_prepared_key(token, &header, prepared, validation);
            }
        }

        Err(CoreError::Unauthorized(
            "signing key is unknown or retired".into(),
        ))
    }

    fn unknown_kid_reload_cooldown(&self) -> Duration {
        self.policy.jwks_cache_ttl.min(UNKNOWN_KID_RELOAD_COOLDOWN)
    }

    async fn get_active_signing_key(
        &self,
        algorithm: SigningAlgorithm,
    ) -> Result<ActiveSigningMaterial, CoreError> {
        let now = self.clock.now();
        if let Some(cached) = self.read_fresh_active_key(algorithm, now) {
            return Ok(cached);
        }

        let _lock = self.reload_lock.lock().await;
        let now = self.clock.now();
        if let Some(cached) = self.read_fresh_active_key(algorithm, now) {
            return Ok(cached);
        }
        let gen_before = self.cache_invalidation_gen.load(Ordering::SeqCst);

        let mut tx = self.storage.begin().await?;
        let active = tx
            .find_active_signing_key(algorithm.as_str())
            .await?
            .ok_or_else(|| {
                CoreError::Crypto(format!(
                    "no active signing key found for algorithm {algorithm}"
                ))
            })?;
        tx.commit().await?;

        let parsed_algorithm: SigningAlgorithm = active.algorithm.parse()?;
        if parsed_algorithm != algorithm {
            return Err(CoreError::Crypto(format!(
                "active signing key algorithm mismatch: expected {algorithm}, got {parsed_algorithm}"
            )));
        }
        let private_pkcs8 = self
            .cipher
            .decrypt(active.kek_version, &active.private_key_encrypted)?;
        let encoding_key = Arc::new(build_encoding_key(parsed_algorithm, &private_pkcs8)?);

        let material = ActiveSigningMaterial {
            kid: active.kid,
            algorithm: parsed_algorithm,
            encoding_key,
        };

        let mut guard = self
            .active_key_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.cache_invalidation_gen.load(Ordering::SeqCst) == gen_before {
            guard.insert(
                algorithm,
                CachedActiveKey {
                    material: ActiveSigningMaterial {
                        kid: material.kid.clone(),
                        algorithm: material.algorithm,
                        encoding_key: Arc::clone(&material.encoding_key),
                    },
                    cached_at: now,
                },
            );
        }

        Ok(material)
    }

    fn read_fresh_active_key(
        &self,
        algorithm: SigningAlgorithm,
        now: OffsetDateTime,
    ) -> Option<ActiveSigningMaterial> {
        let guard = self
            .active_key_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cached = guard.get(&algorithm)?;
        let age = now - cached.cached_at;
        if age >= Duration::ZERO && age < self.policy.jwks_cache_ttl {
            Some(ActiveSigningMaterial {
                kid: cached.material.kid.clone(),
                algorithm: cached.material.algorithm,
                encoding_key: Arc::clone(&cached.material.encoding_key),
            })
        } else {
            None
        }
    }

    fn read_fresh_jwks_cache(&self, now: OffsetDateTime) -> Option<Arc<CachedJwks>> {
        let cached = self.jwks_cache.load_full()?;
        if now >= cached.cached_at && now < cached.valid_until {
            Some(cached)
        } else {
            None
        }
    }

    async fn reload_jwks_coalesced(&self, mode: ReloadMode) -> Result<Arc<CachedJwks>, CoreError> {
        let _lock = self.reload_lock.lock().await;
        let now = self.clock.now();

        match mode {
            ReloadMode::IfExpired => {
                if let Some(cached) = self.read_fresh_jwks_cache(now) {
                    self.jwks_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(cached);
                }
            }
            ReloadMode::RateLimited => {
                if let Some(cached) = self.read_fresh_jwks_cache(now)
                    && now - cached.cached_at < self.unknown_kid_reload_cooldown()
                {
                    self.jwks_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(cached);
                }
            }
            ReloadMode::Unconditional => {}
        }

        let gen_before = self.cache_invalidation_gen.load(Ordering::SeqCst);
        let mut tx = self.storage.begin().await?;
        let all_keys = tx.list_signing_keys().await?;
        tx.commit().await?;
        self.jwks_reloads.fetch_add(1, Ordering::Relaxed);

        let mut public_keys = Vec::new();
        let mut decoding_keys = HashMap::new();
        let mut valid_until = now + self.policy.jwks_cache_ttl;

        for key in all_keys {
            if !self.is_key_published(&key, now) {
                continue;
            }
            if key.status == SigningKeyStatus::VerifyOnly {
                let reference = key.rotated_at.unwrap_or(key.created_at);
                let key_expiry = reference + self.policy.verify_only_grace_period;
                if key_expiry < valid_until {
                    valid_until = key_expiry;
                }
            }
            let jwk: PublicJwk = serde_json::from_value(key.public_jwk).map_err(|err| {
                CoreError::Crypto(format!("corrupt public_jwk for kid '{}': {err}", key.kid))
            })?;
            let prepared = prepare_decoding_key(&jwk)?;
            decoding_keys.insert(jwk.kid.clone(), prepared);
            public_keys.push(jwk);
        }

        let jwk_set = JwkSet { keys: public_keys };
        let serialized_vec = serde_json::to_vec(&jwk_set)
            .map_err(|err| CoreError::Crypto(format!("failed to serialize JWKS: {err}")))?;
        let etag = compute_jwks_etag(&serialized_vec);
        let cached = Arc::new(CachedJwks {
            jwk_set,
            serialized_json: Bytes::from(serialized_vec),
            etag,
            cached_at: now,
            valid_until,
            decoding_keys,
        });

        if self.cache_invalidation_gen.load(Ordering::SeqCst) == gen_before {
            self.jwks_cache.store(Some(Arc::clone(&cached)));
        }

        Ok(cached)
    }

    fn is_key_published(&self, key: &SigningKey, now: OffsetDateTime) -> bool {
        match key.status {
            SigningKeyStatus::Active => true,
            SigningKeyStatus::VerifyOnly => !self.is_verify_only_expired(key, now),
            SigningKeyStatus::Retired => false,
        }
    }

    fn is_verify_only_expired(&self, key: &SigningKey, now: OffsetDateTime) -> bool {
        if key.status != SigningKeyStatus::VerifyOnly {
            return false;
        }
        let reference = key.rotated_at.unwrap_or(key.created_at);
        now - reference >= self.policy.verify_only_grace_period
    }

    async fn retire_expired_in_tx(
        &self,
        tx: &mut dyn idwick_core::ports::UnitOfWork,
        now: OffsetDateTime,
    ) -> Result<Vec<KeyId>, CoreError> {
        let all_keys = tx.list_signing_keys().await?;
        let mut retired = Vec::new();
        for key in all_keys {
            if self.is_verify_only_expired(&key, now) {
                tx.update_signing_key_status(&key.kid, SigningKeyStatus::Retired, None)
                    .await?;
                retired.push(key.kid);
            }
        }
        Ok(retired)
    }

    fn generate_encrypted_signing_key(
        &self,
        algorithm: SigningAlgorithm,
        now: OffsetDateTime,
    ) -> Result<SigningKey, CoreError> {
        let secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
        let nanos = now.nanosecond();
        let ts = Timestamp::from_unix(NoContext, secs, nanos);
        let kid = KeyId::new(format!("idw_{}", Uuid::new_v7(ts)))?;

        let (public_jwk, private_pkcs8) = generate_keypair(algorithm, &kid)?;

        let (kek_version, private_key_encrypted) =
            self.cipher.encrypt(private_pkcs8.expose_secret())?;

        let public_jwk_value = serde_json::to_value(&public_jwk)
            .map_err(|err| CoreError::Crypto(format!("failed to serialize PublicJwk: {err}")))?;

        Ok(SigningKey {
            kid,
            algorithm: algorithm.as_str().to_owned(),
            kek_version,
            public_jwk: public_jwk_value,
            private_key_encrypted,
            status: SigningKeyStatus::Active,
            created_at: now,
            rotated_at: None,
        })
    }
}
