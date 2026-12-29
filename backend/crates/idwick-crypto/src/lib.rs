//! Cryptographic adapters for idwick.
//!
//! Provides AES-256-GCM versioned KEK encryption (`AesGcmCipher`), multi-algorithm
//! (`EdDSA`, `ES256`, `RS256`) JWT signing/verification, RFC 7517/8037 JWKS serialization,
//! and zero-downtime key lifecycle management (`KeyManager`).

pub mod cipher;
pub mod jwk;
pub mod jwt;
pub mod key_manager;
pub mod mfa;
pub mod oidc;
pub mod password;

pub use cipher::{AesGcmCipher, KEK_LEN_BYTES, KekFormat, generate_master_key, parse_master_key};
pub use idwick_core::ports::KeyCipher;
pub use jsonwebtoken::{TokenData as JwtTokenData, Validation as JwtValidation};
pub use jwk::{
    JwkSet, PublicJwk, SigningAlgorithm, compute_jwks_etag, generate_ed25519_keypair,
    generate_es256_keypair, generate_keypair, generate_rs256_keypair, jwt_algorithm,
};
pub use jwt::{
    UpstreamJwk, UpstreamJwkSet, extract_jwt_kid, sign_es256_jwt, sign_jwt, verify_jwt_with_jwk,
    verify_upstream_jwt,
};
pub use key_manager::{
    CachedJwks, JwksCacheStats, KeyManager, KeyRotationPolicy, KeyRotationResult,
};
pub use mfa::{
    BACKUP_CODE_COUNT, TOTP_DIGITS, TOTP_PERIOD_SECS, TOTP_SKEW_STEPS, build_totp_otpauth_uri,
    decrypt_totp_secret, encrypt_totp_secret, generate_backup_codes, generate_totp_code_at,
    generate_totp_secret, hash_backup_code, normalize_backup_code, totp_secret_kek_version,
    verify_totp_code_at,
};
pub use oidc::{
    PKCE_VERIFIER_MAX_LEN, PKCE_VERIFIER_MIN_LEN, compute_at_hash, compute_at_hash_sha512,
    compute_pkce_s256_challenge, constant_time_eq, generate_numeric_otp, generate_opaque_token,
    hash_client_secret, hmac_sha256, is_valid_pkce_s256_challenge, is_valid_pkce_verifier,
    sha256_bytes, sha256_hex, verify_client_secret_hash, verify_pkce_s256,
};
pub use password::{
    Argon2Params, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM,
    generate_dummy_password_hash, hash_password, hash_password_sync, sha1_hex_upper,
    verify_password, verify_password_sync, verify_pow_solution,
};
