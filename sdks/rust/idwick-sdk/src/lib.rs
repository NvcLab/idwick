//! Thin async Rust SDK for the [idwick](https://github.com/NvcLab/idwick) OIDC Identity Provider.
//!
//! # Features
//! - OIDC / OAuth 2.0 Discovery (`/.well-known/oauth-authorization-server` with fallback to
//!   `/.well-known/openid-configuration`) and in-memory JWKS caching with `ETag` / `Cache-Control`
//!   support and rate-limited unknown-`kid` refresh.
//! - Strict asymmetric JWT verification (`EdDSA`, `ES256`, `RS256` only; rejects `alg: none` and
//!   `HS*`; prevents access/ID token type confusion; enforces RFC 8707 `expected_resource`).
//! - RFC 7636 PKCE (`S256`) helper (`generate_pkce`), RFC 9126 PAR (`push_authorization_request`),
//!   and high-level [`AuthFlow`].
//! - RFC 9728 Protected Resource Metadata + `WWW-Authenticate` builders and typed PAT introspection
//!   / scope enforcement helpers.
//! - Optional `axum` feature providing a `FromRequestParts` extractor for [`IdwickClaims`] and
//!   a [`axum::require_auth`] middleware.

pub mod auth_flow;
#[cfg(feature = "axum")]
pub mod axum;
pub mod client;
pub mod error;
pub mod jwks;
pub mod jwt;
pub mod mcp;
pub mod models;
pub mod pkce;

pub use auth_flow::{
    AuthFlow, AuthFlowResult, CallbackRequest, StartLoginOptions, StartLoginResult,
};
pub use client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, IdwickClient, IdwickClientConfig,
    build_authorize_url_with_request_uri,
};
pub use error::IdwickError;
pub use jsonwebtoken::Algorithm;
pub use jwks::{
    DEFAULT_DISCOVERY_TTL, DEFAULT_JWKS_TTL, DEFAULT_KID_REFRESH_COOLDOWN, JwksCache,
    MAX_RESPONSE_BYTES,
};
pub use jwt::DEFAULT_ALLOWED_ALGORITHMS;
pub use mcp::{
    PAT_TOKEN_PREFIX, ProtectedResourceMetadataParams, WwwAuthenticateParams,
    build_protected_resource_metadata, build_www_authenticate_header,
    is_personal_access_token_introspection, parse_personal_access_token_introspection,
    parse_scope_string, require_claims_scopes, require_pat_scopes, require_scopes,
};
pub use models::{
    ActiveImpersonationBanner, ActorClaim, AntiAbuseUiConfig, Audience, AuthorizeUrlOptions,
    DeviceAuthorizationResponse, DiscoveryDocument, IdTokenVerifyOptions, IdwickClaims,
    InternalPublicUser, InternalTelegramMiniAppResponse, InternalUsersBatchResponse,
    IntrospectResponse, LanguageOption, LinkedIdentity, ParClientAuthMethod, ParRequest,
    ParResponse, PersonalAccessTokenInfo, ProtectedResourceMetadata, ProviderInfo,
    ProvidersListResponse, TelegramUiConfig, TokenExchangeRequest, TokenResponse, UiConfigResponse,
    UserInfoResponse, UserProfile,
};
pub use pkce::{
    PKCE_METHOD_S256, PkceChallenge, compute_pkce_s256_challenge, generate_pkce, verify_pkce_s256,
};
pub use secrecy::SecretString;
