//! Error types returned by `idwick-sdk`.

use thiserror::Error;

/// Unified error type for all `idwick-sdk` operations.
#[derive(Debug, Error)]
pub enum IdwickError {
    /// Invalid SDK configuration (empty issuer, disallowed algorithm, invalid URL, etc.).
    #[error("configuration error: {0}")]
    Config(String),

    /// Cryptographic random number generation failed.
    #[error("cryptographic RNG failure")]
    CryptoRng,

    /// Network or transport failure while communicating with idwick.
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Upstream idwick server returned a non-2xx HTTP status code.
    #[error("idwick API returned HTTP {status}: {message}")]
    Api {
        /// HTTP status code returned by idwick.
        status: u16,
        /// Optional machine-readable error code (`error` or `code` field).
        code: Option<String>,
        /// Human-readable error description (never includes request secrets).
        message: String,
    },

    /// Failed to fetch or parse OIDC Discovery or JWKS metadata.
    #[error("JWKS/discovery fetch failed: {0}")]
    JwksFetch(String),

    /// JWT header or payload is syntactically malformed.
    #[error("malformed JWT: {0}")]
    MalformedToken(String),

    /// JWT signing algorithm is disallowed (`none`, `HS*`, or not in allowlist).
    #[error("disallowed JWT algorithm: {0}")]
    InvalidAlgorithm(String),

    /// No matching signing key was found in JWKS (even after rate-limited refresh).
    #[error("unknown signing key (kid): {0}")]
    UnknownKey(String),

    /// JWT signature verification failed.
    #[error("invalid JWT signature")]
    InvalidSignature,

    /// JWT has expired (`exp` in the past).
    #[error("JWT has expired")]
    TokenExpired,

    /// JWT is not yet valid (`nbf` in the future).
    #[error("JWT is not yet valid")]
    TokenNotYetValid,

    /// JWT `iss` claim did not match expected issuer.
    #[error("invalid JWT issuer")]
    InvalidIssuer,

    /// JWT `aud` claim did not match any expected audience.
    #[error("invalid JWT audience")]
    InvalidAudience,

    /// JWT `aud` claim did not match the expected audience or RFC 8707 resource (diagnostic variant).
    #[error("JWT audience mismatch: expected one of {expected:?}, got {actual:?}")]
    AudienceMismatch {
        /// Expected audience / RFC 8707 resource values.
        expected: Vec<String>,
        /// Actual `aud` claim values present in the token, if extractable.
        actual: Option<Vec<String>>,
    },

    /// Verified JWT or Personal Access Token is missing one or more required OAuth2 scopes.
    #[error(
        "insufficient token scopes: missing {missing:?} (required: {required:?}, granted: {granted:?})"
    )]
    InsufficientScope {
        /// Required scopes.
        required: Vec<String>,
        /// Scopes granted by the token.
        granted: Vec<String>,
        /// Required scopes absent from the token.
        missing: Vec<String>,
    },

    /// JWT `token_use` claim did not match expected token type (prevents access/ID token confusion).
    #[error("invalid JWT token_use: {0}")]
    InvalidTokenUse(String),

    /// ID token `nonce` claim did not match expected nonce.
    #[error("invalid ID token nonce")]
    InvalidNonce,

    /// ID token `auth_time` is missing or exceeds the requested `max_age` freshness window.
    #[error("ID token authentication age exceeded max_age")]
    MaxAgeExceeded,

    /// ID token `acr` claim is missing or does not satisfy any required ACR value.
    #[error("ID token acr claim does not satisfy required assurance level")]
    InvalidAcr,

    /// Missing required credential (e.g. `client_secret` or `internal_api_key`).
    #[error("missing required credential: {0}")]
    MissingCredential(&'static str),

    /// Upstream HTTP response body exceeded the SDK safety cap.
    #[error("HTTP response exceeded maximum allowed size of {max_bytes} bytes")]
    ResponseTooLarge {
        /// Maximum permitted response body size in bytes.
        max_bytes: usize,
    },
}
