//! Thin async Rust SDK for the [idwick](https://github.com/NvcLab/idwick) OIDC Identity Provider.
//!
//! # Features
//! - OIDC Discovery (`/.well-known/openid-configuration`) and in-memory JWKS caching with
//!   `ETag` / `Cache-Control` support and rate-limited unknown-`kid` refresh.
//! - Strict asymmetric JWT verification (`EdDSA`, `ES256`, `RS256` only; rejects `alg: none` and
//!   `HS*`; prevents access/ID token type confusion).
//! - RFC 7636 PKCE (`S256`) helper (`generate_pkce`).
//! - Typed async HTTP client for `/oauth/token`, `/oauth/userinfo`, `/oauth/introspect`,
//!   `/internal/users/batch`, and `/internal/auth/telegram-miniapp`.
//! - Optional `axum` feature providing a `FromRequestParts` extractor for [`IdwickClaims`] and
//!   a [`axum::require_auth`] middleware.

#[cfg(feature = "axum")]
pub mod axum;
pub mod client;
pub mod error;
pub mod jwks;
pub mod jwt;
pub mod models;
pub mod pkce;

pub use client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, IdwickClient, IdwickClientConfig,
};
pub use error::IdwickError;
pub use jsonwebtoken::Algorithm;
pub use jwks::{
    DEFAULT_DISCOVERY_TTL, DEFAULT_JWKS_TTL, DEFAULT_KID_REFRESH_COOLDOWN, JwksCache,
    MAX_RESPONSE_BYTES,
};
pub use jwt::DEFAULT_ALLOWED_ALGORITHMS;
pub use models::{
    ActiveImpersonationBanner, ActorClaim, AntiAbuseUiConfig, Audience, AuthorizeUrlOptions,
    DeviceAuthorizationResponse, DiscoveryDocument, IdTokenVerifyOptions, IdwickClaims,
    InternalPublicUser, InternalTelegramMiniAppResponse, InternalUsersBatchResponse,
    IntrospectResponse, LanguageOption, LinkedIdentity, ProviderInfo, ProvidersListResponse,
    TelegramUiConfig, TokenExchangeRequest, TokenResponse, UiConfigResponse, UserInfoResponse,
    UserProfile,
};
pub use pkce::{
    PKCE_METHOD_S256, PkceChallenge, compute_pkce_s256_challenge, generate_pkce, verify_pkce_s256,
};
pub use secrecy::SecretString;
