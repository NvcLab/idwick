#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use idwick_core::CoreError;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{OAuthClient, RetentionCleanupReport, SigningKeyStatus};
use idwick_core::ids::KeyId;
use idwick_core::ports::{AuditLogFilter, KeyCipher, Storage, UnitOfWork};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_at_hash,
    compute_at_hash_sha512, extract_jwt_kid, generate_keypair, parse_master_key, sign_jwt,
    verify_jwt_with_jwk,
};
use idwick_storage::MemoryStorage;
use jsonwebtoken::{Algorithm, Validation};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use tracing_subscriber::fmt::MakeWriter;

const TEST_HEX_KEY_V1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_HEX_KEY_V2: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestClaims {
    sub: String,
    iss: String,
    exp: usize,
}

fn test_validation() -> Validation {
    let mut validation = Validation::new(Algorithm::EdDSA);
    // Tests control time via FakeClock rather than wall-clock SystemTime.
    validation.validate_exp = false;
    validation
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap() // 2026-01-01T00:00:00Z
}

struct CountingStorage {
    inner: Arc<MemoryStorage>,
    begin_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Storage for CountingStorage {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        self.begin_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.begin().await
    }

    async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError> {
        self.inner.sync_oauth_clients(clients).await
    }

    async fn sync_telegram_bots(
        &self,
        bots: &[idwick_core::domain::TelegramBot],
    ) -> Result<usize, CoreError> {
        self.inner.sync_telegram_bots(bots).await
    }

    async fn cleanup_expired(
        &self,
        now: OffsetDateTime,
        audit_retention: Duration,
    ) -> Result<RetentionCleanupReport, CoreError> {
        self.inner.cleanup_expired(now, audit_retention).await
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        self.inner.health_check().await
    }
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().unwrap();
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

#[test]
fn parse_master_key_accepts_hex_and_base64_and_rejects_invalid() {
    let hex_key = SecretString::from(TEST_HEX_KEY_V1);
    let parsed_hex = parse_master_key(&hex_key).unwrap();
    assert_eq!(parsed_hex.expose_secret().len(), 32);

    let b64_std = SecretString::from(STANDARD.encode(parsed_hex.expose_secret()));
    let parsed_b64 = parse_master_key(&b64_std).unwrap();
    assert_eq!(parsed_b64.expose_secret(), parsed_hex.expose_secret());

    let b64_url = SecretString::from(URL_SAFE_NO_PAD.encode(parsed_hex.expose_secret()));
    let parsed_url = parse_master_key(&b64_url).unwrap();
    assert_eq!(parsed_url.expose_secret(), parsed_hex.expose_secret());

    // Invalid inputs must fail cleanly.
    assert!(parse_master_key(&SecretString::from("")).is_err());
    assert!(parse_master_key(&SecretString::from("   ")).is_err());
    assert!(parse_master_key(&SecretString::from("short")).is_err());
    assert!(parse_master_key(&SecretString::from("z".repeat(64))).is_err());
    assert!(parse_master_key(&SecretString::from("!".repeat(44))).is_err());
    // 44-char unpadded base64 decodes to 33 bytes -> must be rejected.
    let b64_33 = STANDARD.encode([0xABu8; 33]);
    assert_eq!(b64_33.len(), 44);
    assert!(parse_master_key(&SecretString::from(b64_33)).is_err());
    // 44-char ==-padded base64 decodes to 31 bytes -> must be rejected.
    let b64_31 = STANDARD.encode([0xCDu8; 31]);
    assert_eq!(b64_31.len(), 44);
    assert!(parse_master_key(&SecretString::from(b64_31)).is_err());
}

#[test]
fn aes_gcm_cipher_roundtrip_random_nonce_and_tamper_rejection() {
    let key_v1 = SecretString::from(TEST_HEX_KEY_V1);
    let cipher_v1 = AesGcmCipher::from_single_key(1, &key_v1).unwrap();
    let plaintext = b"pkcs8-private-signing-key-material";

    let (ver_a, ct_a) = cipher_v1.encrypt(plaintext).unwrap();
    let (ver_b, ct_b) = cipher_v1.encrypt(plaintext).unwrap();
    assert_eq!(ver_a, 1);
    assert_eq!(ver_b, 1);
    // Distinct random nonces must yield distinct ciphertexts.
    assert_ne!(ct_a, ct_b);

    let decrypted = cipher_v1.decrypt(ver_a, &ct_a).unwrap();
    assert_eq!(decrypted.expose_secret(), plaintext);

    // Tampering with ciphertext body must fail.
    let mut tampered_body = ct_a.clone();
    let last_idx = tampered_body.len() - 1;
    tampered_body[last_idx] ^= 0x01;
    assert!(cipher_v1.decrypt(1, &tampered_body).is_err());

    // Tampering with nonce must fail.
    let mut tampered_nonce = ct_a.clone();
    tampered_nonce[0] ^= 0x80;
    assert!(cipher_v1.decrypt(1, &tampered_nonce).is_err());

    // Truncated ciphertext must fail.
    assert!(cipher_v1.decrypt(1, &ct_a[..10]).is_err());

    // Wrong KEK must fail.
    let cipher_wrong =
        AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V2)).unwrap();
    assert!(cipher_wrong.decrypt(1, &ct_a).is_err());

    // Same key material with mismatched kek_version (AAD mismatch) must fail.
    let cipher_wrong_ver = AesGcmCipher::from_single_key(2, &key_v1).unwrap();
    assert!(cipher_wrong_ver.decrypt(2, &ct_a).is_err());
}

#[test]
fn aes_gcm_cipher_supports_versioned_kek_rotation() {
    let mut keys = BTreeMap::new();
    keys.insert(1, SecretString::from(TEST_HEX_KEY_V1));
    keys.insert(2, SecretString::from(TEST_HEX_KEY_V2));

    let cipher_v1 = AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap();
    let (ver_1, ct_1) = cipher_v1.encrypt(b"old-key-bytes").unwrap();
    assert_eq!(ver_1, 1);

    let cipher_v2 = AesGcmCipher::from_versioned_keys(2, &keys).unwrap();
    assert_eq!(cipher_v2.active_version(), 2);

    // Old v1 ciphertext still decrypts under v2 cipher.
    let dec_old = cipher_v2.decrypt(1, &ct_1).unwrap();
    assert_eq!(dec_old.expose_secret(), b"old-key-bytes");

    // New encryptions use v2.
    let (ver_2, ct_2) = cipher_v2.encrypt(b"new-key-bytes").unwrap();
    assert_eq!(ver_2, 2);
    assert_eq!(
        cipher_v2.decrypt(2, &ct_2).unwrap().expose_secret(),
        b"new-key-bytes"
    );
}

#[tokio::test]
async fn concurrent_bootstrap_creates_single_active_key() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(fixed_time()));
    let manager = Arc::new(KeyManager::new(
        Arc::clone(&storage),
        cipher,
        clock,
        KeyRotationPolicy::default(),
    ));

    let mut handles = Vec::new();
    for _ in 0..16 {
        let mgr = Arc::clone(&manager);
        handles.push(tokio::spawn(async move { mgr.bootstrap().await.unwrap() }));
    }

    let mut kid_sets = Vec::new();
    for handle in handles {
        let keys = handle.await.unwrap();
        assert_eq!(keys.len(), 3);
        let kids: Vec<_> = keys.into_iter().map(|k| k.kid).collect();
        kid_sets.push(kids);
    }

    let first = &kid_sets[0];
    assert!(kid_sets.iter().all(|k| k == first));

    let mut tx = storage.begin().await.unwrap();
    let all_keys = tx.list_signing_keys().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(all_keys.len(), 3);
    assert!(
        all_keys
            .iter()
            .all(|k| k.status == SigningKeyStatus::Active)
    );
}

#[tokio::test]
async fn zero_downtime_rotation_lifecycle_with_fake_clock() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let fake_clock = Arc::new(FakeClock::new(fixed_time()));
    let clock: Arc<dyn Clock> = fake_clock.clone();

    // Grace period = 3600s + 600s = 4200s; JWKS cache TTL = 60s.
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 600, 60).unwrap();
    let manager = KeyManager::new(Arc::clone(&storage), cipher, clock, policy);

    let bootstrapped = manager.bootstrap().await.unwrap();
    let key1 = bootstrapped
        .into_iter()
        .find(|k| k.algorithm == "EdDSA")
        .unwrap();
    let claims1 = TestClaims {
        sub: "user-1".into(),
        iss: "https://id.example.com".into(),
        exp: 2_000_000_000,
    };
    let token1 = manager.sign_jwt(&claims1).await.unwrap();

    // Rotate after 100s -> key1 becomes verify_only, key2 becomes active.
    fake_clock.advance(Duration::seconds(100));
    let rot1 = manager.rotate().await.unwrap();
    assert_eq!(rot1.previous_active_kid.as_ref(), Some(&key1.kid));
    assert_ne!(rot1.new_active_kid, key1.kid);
    assert!(rot1.retired_kids.is_empty());

    // All 3 active keys + 1 verify_only EdDSA key are published in JWKS.
    let jwks_during_grace = manager.jwks().await.unwrap();
    assert_eq!(jwks_during_grace.jwk_set.keys.len(), 4);

    // Token signed by verify_only key1 still validates.
    let decoded1 = manager
        .verify_jwt::<TestClaims>(&token1, &test_validation())
        .await
        .unwrap();
    assert_eq!(decoded1.claims, claims1);

    // New token signed by active key2 also validates.
    let claims2 = TestClaims {
        sub: "user-2".into(),
        iss: "https://id.example.com".into(),
        exp: 2_000_000_000,
    };
    let token2 = manager.sign_jwt(&claims2).await.unwrap();
    let decoded2 = manager
        .verify_jwt::<TestClaims>(&token2, &test_validation())
        .await
        .unwrap();
    assert_eq!(decoded2.claims, claims2);

    // Advance FakeClock just before grace period ends (4199s) -> key1 still valid.
    fake_clock.advance(Duration::seconds(4199));
    assert!(manager.retire_expired_keys().await.unwrap().is_empty());
    assert!(
        manager
            .verify_jwt::<TestClaims>(&token1, &test_validation())
            .await
            .is_ok()
    );

    // Advance FakeClock past grace period (+1s = 4200s) -> key1 retires and is rejected.
    fake_clock.advance(Duration::seconds(1));
    let retired = manager.retire_expired_keys().await.unwrap();
    assert_eq!(retired, vec![key1.kid.clone()]);

    let jwks_after_retire = manager.jwks().await.unwrap();
    assert_eq!(jwks_after_retire.jwk_set.keys.len(), 3);
    assert!(
        jwks_after_retire
            .jwk_set
            .keys
            .iter()
            .any(|k| k.kid == rot1.new_active_kid.as_str())
    );
    assert!(
        !jwks_after_retire
            .jwk_set
            .keys
            .iter()
            .any(|k| k.kid == key1.kid.as_str())
    );

    // Retired key token MUST be rejected.
    let err = manager
        .verify_jwt::<TestClaims>(&token1, &test_validation())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Unauthorized(_)));

    // Active key2 token still validates.
    assert!(
        manager
            .verify_jwt::<TestClaims>(&token2, &test_validation())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn jwks_in_process_cache_avoids_repeated_storage_hits_and_invalidates_on_rotation() {
    let mem = Arc::new(MemoryStorage::new());
    let begin_calls = Arc::new(AtomicUsize::new(0));
    let storage: Arc<dyn Storage> = Arc::new(CountingStorage {
        inner: mem,
        begin_calls: Arc::clone(&begin_calls),
    });
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let fake_clock = Arc::new(FakeClock::new(fixed_time()));
    let clock: Arc<dyn Clock> = fake_clock.clone();

    let manager = KeyManager::new(storage, cipher, clock, KeyRotationPolicy::default());
    manager.bootstrap().await.unwrap();

    // Reset counter after bootstrap.
    begin_calls.store(0, Ordering::SeqCst);

    // 5 consecutive jwks() calls within cache TTL should hit storage only once.
    let first = manager.jwks().await.unwrap();
    for _ in 0..4 {
        let next = manager.jwks().await.unwrap();
        assert_eq!(next.etag, first.etag);
    }
    assert_eq!(begin_calls.load(Ordering::SeqCst), 1);

    // Rotation invalidates cache immediately even without advancing clock.
    manager.rotate().await.unwrap();
    let after_rotate = manager.jwks().await.unwrap();
    assert_ne!(after_rotate.etag, first.etag);
    assert_eq!(after_rotate.jwk_set.keys.len(), 4);
}

#[tokio::test]
async fn secrets_never_appear_in_debug_or_tracing_logs() {
    let raw_key = SecretString::from(TEST_HEX_KEY_V1);
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &raw_key).unwrap());

    // Debug output on cipher must redact key material.
    let cipher_debug = format!("{cipher:?}");
    assert!(!cipher_debug.contains(TEST_HEX_KEY_V1));
    assert!(cipher_debug.contains("REDACTED"));

    let log_buf = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();

    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(fixed_time()));
    let manager = KeyManager::new(
        Arc::clone(&storage),
        cipher.clone(),
        clock,
        KeyRotationPolicy::default(),
    );

    let keys = {
        let _guard = tracing::subscriber::set_default(subscriber);
        let keys = manager.bootstrap().await.unwrap();
        let _rot = manager.rotate().await.unwrap();
        let claims = TestClaims {
            sub: "u1".into(),
            iss: "https://id.example.com".into(),
            exp: 2_000_000_000,
        };
        let token = manager.sign_jwt(&claims).await.unwrap();
        let _verified = manager
            .verify_jwt::<TestClaims>(&token, &test_validation())
            .await
            .unwrap();
        keys
    };

    let logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(!logs.contains(TEST_HEX_KEY_V1));

    for key in &keys {
        // Debug output on SigningKey must redact private_key_encrypted.
        let key_debug = format!("{key:?}");
        assert!(key_debug.contains("REDACTED"));

        // Decrypt each private key to verify its hex/base64 never leaked into tracing logs.
        let decrypted = cipher
            .decrypt(key.kek_version, &key.private_key_encrypted)
            .unwrap();
        let priv_hex = base16ct::lower::encode_string(decrypted.expose_secret());
        let priv_b64 = STANDARD.encode(decrypted.expose_secret());
        assert!(!logs.contains(&priv_hex));
        assert!(!logs.contains(&priv_b64));
    }
}

#[tokio::test]
async fn verify_jwt_rejects_algorithm_confusion_and_throttles_unknown_kid_reloads() {
    let mem = Arc::new(MemoryStorage::new());
    let begin_calls = Arc::new(AtomicUsize::new(0));
    let storage: Arc<dyn Storage> = Arc::new(CountingStorage {
        inner: mem,
        begin_calls: Arc::clone(&begin_calls),
    });
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let fake_clock = Arc::new(FakeClock::new(fixed_time()));
    let clock: Arc<dyn Clock> = fake_clock.clone();

    let manager = KeyManager::new(storage, cipher, clock, KeyRotationPolicy::default());
    let bootstrapped = manager.bootstrap().await.unwrap();
    let active = bootstrapped
        .into_iter()
        .find(|k| k.algorithm == "EdDSA")
        .unwrap();
    let jwks = manager.jwks().await.unwrap();
    let pub_x = jwks
        .jwk_set
        .keys
        .iter()
        .find(|k| k.kid == active.kid.as_str())
        .unwrap()
        .x
        .as_deref()
        .unwrap();

    // 1. Algorithm confusion: `alg: none` must be rejected.
    let none_header = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"alg":"none","typ":"JWT","kid":"{}"}}"#,
        active.kid
    ));
    let payload = URL_SAFE_NO_PAD.encode(r#"{"sub":"attacker","iss":"x","exp":2000000000}"#);
    let none_token = format!("{none_header}.{payload}.");
    assert!(
        manager
            .verify_jwt::<TestClaims>(&none_token, &test_validation())
            .await
            .is_err()
    );

    // 2. Algorithm confusion: HS256 signed with Ed25519 public key `x` must be rejected.
    let mut hs_header = jsonwebtoken::Header::new(Algorithm::HS256);
    hs_header.kid = Some(active.kid.as_str().to_owned());
    let hs_token = jsonwebtoken::encode(
        &hs_header,
        &TestClaims {
            sub: "attacker".into(),
            iss: "x".into(),
            exp: 2_000_000_000,
        },
        &jsonwebtoken::EncodingKey::from_secret(pub_x.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(
        manager
            .verify_jwt::<TestClaims>(&hs_token, &test_validation())
            .await
            .is_err()
    );

    // 3. Unknown-kid DoS throttling: 20 forged tokens with random kids within cooldown
    // must NOT trigger 20 DB reloads (0 DB calls since cache was just populated).
    begin_calls.store(0, Ordering::SeqCst);
    for i in 0..20 {
        let forged_header = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"EdDSA","typ":"JWT","kid":"forged-kid-{i}"}}"#
        ));
        let forged_token = format!("{forged_header}.{payload}.AAAA");
        let err = manager
            .verify_jwt::<TestClaims>(&forged_token, &test_validation())
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Unauthorized(_)));
        // Attacker-controlled kid must not be echoed into error message.
        assert!(!err.to_string().contains("forged-kid-"));
    }
    assert_eq!(begin_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn verify_only_key_expires_from_jwks_cache_without_overshoot() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let fake_clock = Arc::new(FakeClock::new(fixed_time()));
    let clock: Arc<dyn Clock> = fake_clock.clone();

    // Grace period = 20s, JWKS cache TTL = 60s (larger than grace period!).
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 10, 10, 60).unwrap();
    let manager = KeyManager::new(storage, cipher, clock, policy);
    manager.bootstrap().await.unwrap();
    let token1 = manager
        .sign_jwt(&TestClaims {
            sub: "u1".into(),
            iss: "x".into(),
            exp: 2_000_000_000,
        })
        .await
        .unwrap();

    // Rotate -> key1 enters verify_only for 20s; populate JWKS cache immediately.
    manager.rotate().await.unwrap();
    assert_eq!(manager.jwks().await.unwrap().jwk_set.keys.len(), 4);

    // Advance 20s (still well inside 60s JWKS cache TTL, but grace period has elapsed!).
    // Even without calling retire_expired_keys(), valid_until clamps the cache so key1 is dropped.
    fake_clock.advance(Duration::seconds(20));
    assert_eq!(manager.jwks().await.unwrap().jwk_set.keys.len(), 3);
    assert!(
        manager
            .verify_jwt::<TestClaims>(&token1, &test_validation())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cross_process_rotation_keeps_sign_jwt_and_jwks_consistent() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let fake_clock = Arc::new(FakeClock::new(fixed_time()));
    let clock: Arc<dyn Clock> = fake_clock.clone();

    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap();
    let server_replica = KeyManager::new(
        Arc::clone(&storage),
        Arc::clone(&cipher),
        Arc::clone(&clock),
        policy,
    );
    let cli_process = KeyManager::new(storage, cipher, clock, policy);

    server_replica.bootstrap().await.unwrap();
    // Warm server_replica's JWKS cache with the 3 initial keys.
    assert_eq!(server_replica.jwks().await.unwrap().jwk_set.keys.len(), 3);

    // External CLI process rotates K1 -> K2.
    fake_clock.advance(Duration::seconds(10));
    let rot = cli_process.rotate().await.unwrap();

    // Server replica can verify tokens signed by K2 after unknown-kid cooldown (10s >= 5s).
    let token_from_cli = cli_process
        .sign_jwt(&TestClaims {
            sub: "u-cli".into(),
            iss: "x".into(),
            exp: 2_000_000_000,
        })
        .await
        .unwrap();
    assert!(
        server_replica
            .verify_jwt::<TestClaims>(&token_from_cli, &test_validation())
            .await
            .is_ok()
    );
    // And server_replica's JWKS cache now publishes K2.
    let jwks = server_replica.jwks().await.unwrap();
    assert!(
        jwks.jwk_set
            .keys
            .iter()
            .any(|k| k.kid == rot.new_active_kid.as_str())
    );
}

#[test]
fn multi_algorithm_keygen_sign_verify_roundtrip() {
    let claims = TestClaims {
        sub: "user-multi-alg".into(),
        iss: "https://id.example.com".into(),
        exp: 2_000_000_000,
    };

    for alg in SigningAlgorithm::ALL {
        let kid = KeyId::new(format!("test-{}-k1", alg.as_str().to_lowercase())).unwrap();
        let (jwk, private_pkcs8) = generate_keypair(alg, &kid).unwrap();

        assert_eq!(jwk.key_use, "sig");
        assert_eq!(jwk.alg, alg.as_str());
        assert_eq!(jwk.kid, kid.as_str());

        let jwk_json = serde_json::to_value(&jwk).unwrap();
        for forbidden in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(
                jwk_json.get(forbidden).is_none(),
                "private field {forbidden} leaked into PublicJwk for {alg}"
            );
        }

        match alg {
            SigningAlgorithm::EdDsa => {
                assert_eq!(jwk.kty, "OKP");
                assert_eq!(jwk.crv.as_deref(), Some("Ed25519"));
                assert!(jwk.x.as_deref().is_some_and(|v| !v.is_empty()));
                assert!(jwk.y.is_none());
                assert!(jwk.n.is_none());
                assert!(jwk.e.is_none());
                assert!(jwk_json.get("y").is_none());
                assert!(jwk_json.get("n").is_none());
                assert!(jwk_json.get("e").is_none());
            }
            SigningAlgorithm::Es256 => {
                assert_eq!(jwk.kty, "EC");
                assert_eq!(jwk.crv.as_deref(), Some("P-256"));
                assert!(jwk.x.as_deref().is_some_and(|v| !v.is_empty()));
                assert!(jwk.y.as_deref().is_some_and(|v| !v.is_empty()));
                assert!(jwk.n.is_none());
                assert!(jwk.e.is_none());
                assert!(jwk_json.get("n").is_none());
                assert!(jwk_json.get("e").is_none());
            }
            SigningAlgorithm::Rs256 => {
                assert_eq!(jwk.kty, "RSA");
                assert!(jwk.crv.is_none());
                assert!(jwk.x.is_none());
                assert!(jwk.y.is_none());
                assert!(jwk.n.as_deref().is_some_and(|v| !v.is_empty()));
                assert!(jwk.e.as_deref().is_some_and(|v| !v.is_empty()));
                assert!(jwk_json.get("crv").is_none());
                assert!(jwk_json.get("x").is_none());
                assert!(jwk_json.get("y").is_none());
            }
        }

        let token = sign_jwt(&kid, alg, &private_pkcs8, &claims).unwrap();
        let verified = verify_jwt_with_jwk::<TestClaims>(&token, &jwk, &test_validation()).unwrap();
        assert_eq!(verified.claims, claims);
    }
}

#[test]
fn algorithm_confusion_rejected_across_algorithms() {
    let claims = TestClaims {
        sub: "attacker".into(),
        iss: "https://id.example.com".into(),
        exp: 2_000_000_000,
    };

    // Use the same kid across all three keys so only algorithm/key checks can reject.
    let shared_kid = KeyId::new("shared-confusion-kid").unwrap();
    let (ed_jwk, ed_priv) = generate_keypair(SigningAlgorithm::EdDsa, &shared_kid).unwrap();
    let (es_jwk, es_priv) = generate_keypair(SigningAlgorithm::Es256, &shared_kid).unwrap();
    let (rs_jwk, rs_priv) = generate_keypair(SigningAlgorithm::Rs256, &shared_kid).unwrap();

    let ed_token = sign_jwt(&shared_kid, SigningAlgorithm::EdDsa, &ed_priv, &claims).unwrap();
    let es_token = sign_jwt(&shared_kid, SigningAlgorithm::Es256, &es_priv, &claims).unwrap();
    let rs_token = sign_jwt(&shared_kid, SigningAlgorithm::Rs256, &rs_priv, &claims).unwrap();

    // Cross-algorithm verification must be rejected in every direction.
    for (token, wrong_jwk) in [
        (&es_token, &ed_jwk),
        (&rs_token, &ed_jwk),
        (&ed_token, &es_jwk),
        (&rs_token, &es_jwk),
        (&ed_token, &rs_jwk),
        (&es_token, &rs_jwk),
    ] {
        let err =
            verify_jwt_with_jwk::<TestClaims>(token, wrong_jwk, &test_validation()).unwrap_err();
        assert!(matches!(err, CoreError::Unauthorized(_)));
    }

    // Mismatched header.alg vs jwk.alg (even with matching key material) must be rejected.
    let mut forged_alg_jwk = ed_jwk.clone();
    forged_alg_jwk.alg = "RS256".to_owned();
    assert!(
        verify_jwt_with_jwk::<TestClaims>(&ed_token, &forged_alg_jwk, &test_validation()).is_err()
    );

    let mut mismatched_kty_jwk = rs_jwk.clone();
    mismatched_kty_jwk.kty = "OKP".to_owned();
    assert!(
        verify_jwt_with_jwk::<TestClaims>(&rs_token, &mismatched_kty_jwk, &test_validation())
            .is_err()
    );
}

#[tokio::test]
async fn key_manager_bootstraps_all_algorithms_and_rotates_independently() {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_HEX_KEY_V1)).unwrap());
    let fake_clock = Arc::new(FakeClock::new(fixed_time()));
    let clock: Arc<dyn Clock> = fake_clock.clone();

    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 600, 60).unwrap();
    let manager = KeyManager::new(Arc::clone(&storage), cipher, clock, policy);

    let bootstrapped = manager.bootstrap().await.unwrap();
    assert_eq!(bootstrapped.len(), 3);

    let jwks = manager.jwks().await.unwrap();
    assert_eq!(jwks.jwk_set.keys.len(), 3);
    for alg in SigningAlgorithm::ALL {
        assert!(
            jwks.jwk_set.keys.iter().any(|k| k.alg == alg.as_str()),
            "JWKS missing active key for {alg}"
        );
    }

    let claims = TestClaims {
        sub: "user-rot".into(),
        iss: "https://id.example.com".into(),
        exp: 2_000_000_000,
    };

    let ed_token = manager
        .sign_jwt_for(SigningAlgorithm::EdDsa, &claims)
        .await
        .unwrap();
    let es_token = manager
        .sign_jwt_for(SigningAlgorithm::Es256, &claims)
        .await
        .unwrap();
    let rs_token_old = manager
        .sign_jwt_for(SigningAlgorithm::Rs256, &claims)
        .await
        .unwrap();

    let ed_kid_before = extract_jwt_kid(&ed_token).unwrap();
    let es_kid_before = extract_jwt_kid(&es_token).unwrap();
    let rs_kid_before = extract_jwt_kid(&rs_token_old).unwrap();

    // All 3 tokens verify cleanly.
    for tok in [&ed_token, &es_token, &rs_token_old] {
        let verified = manager
            .verify_jwt::<TestClaims>(tok, &test_validation())
            .await
            .unwrap();
        assert_eq!(verified.claims, claims);
    }

    // Rotate only RS256.
    fake_clock.advance(Duration::seconds(30));
    let rot = manager.rotate_for(SigningAlgorithm::Rs256).await.unwrap();
    assert_eq!(rot.previous_active_kid.as_ref(), Some(&rs_kid_before));
    assert_ne!(rot.new_active_kid, rs_kid_before);

    // Old RS256 token still verifies via verify_only.
    assert!(
        manager
            .verify_jwt::<TestClaims>(&rs_token_old, &test_validation())
            .await
            .is_ok()
    );

    // New RS256 token uses new kid and verifies.
    let rs_token_new = manager
        .sign_jwt_for(SigningAlgorithm::Rs256, &claims)
        .await
        .unwrap();
    let rs_kid_after = extract_jwt_kid(&rs_token_new).unwrap();
    assert_eq!(rs_kid_after, rot.new_active_kid);
    assert!(
        manager
            .verify_jwt::<TestClaims>(&rs_token_new, &test_validation())
            .await
            .is_ok()
    );

    // EdDSA and ES256 active keys are untouched.
    let ed_token_after = manager
        .sign_jwt_for(SigningAlgorithm::EdDsa, &claims)
        .await
        .unwrap();
    let es_token_after = manager
        .sign_jwt_for(SigningAlgorithm::Es256, &claims)
        .await
        .unwrap();
    assert_eq!(extract_jwt_kid(&ed_token_after).unwrap(), ed_kid_before);
    assert_eq!(extract_jwt_kid(&es_token_after).unwrap(), es_kid_before);

    // Audit log records keys.signing_key_rotated without private key material.
    let mut tx = storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let rot_log = logs
        .items
        .iter()
        .find(|entry| entry.event_type == "keys.signing_key_rotated")
        .expect("keys.signing_key_rotated audit log must be recorded");
    assert_eq!(rot_log.metadata["algorithm"], "RS256");
    assert_eq!(
        rot_log.metadata["new_active_kid"],
        rot.new_active_kid.as_str()
    );
    assert_eq!(
        rot_log.metadata["previous_active_kid"],
        rs_kid_before.as_str()
    );
    let meta_str = rot_log.metadata.to_string();
    assert!(!meta_str.contains("private"));
    assert!(!meta_str.contains("pkcs8"));
    assert!(!meta_str.contains(TEST_HEX_KEY_V1));
}

#[test]
fn compute_at_hash_uses_algorithm_specific_digest() {
    let token = "sample-access-token-for-at-hash";

    let ed_hash = compute_at_hash(token, SigningAlgorithm::EdDsa);
    let es_hash = compute_at_hash(token, SigningAlgorithm::Es256);
    let rs_hash = compute_at_hash(token, SigningAlgorithm::Rs256);

    // EdDSA uses SHA-512 left-half (32 bytes -> 43 base64url chars) and matches compute_at_hash_sha512.
    assert_eq!(ed_hash.len(), 43);
    assert_eq!(ed_hash, compute_at_hash_sha512(token));

    // ES256 and RS256 use SHA-256 left-half (16 bytes -> 22 base64url chars).
    assert_eq!(es_hash.len(), 22);
    assert_eq!(rs_hash.len(), 22);
    assert_eq!(es_hash, rs_hash);
    assert_ne!(ed_hash, es_hash);
}
