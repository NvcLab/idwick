//! Pure OIDC Provider domain service for idwick.
//!
//! Intentionally depends only on `idwick-core` and `idwick-crypto` (no `sqlx`, no `axum`, no `chrono`).

pub mod claims;
pub mod config;
pub mod device;
pub mod error;
pub mod policy;
pub mod service;
pub mod tokens;
pub mod validation;

pub use claims::RbacClaimsEnricher;
pub use policy::AccountStatusAuthPolicy;

pub use config::{
    DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_AUTH_CODE_TTL_SECS, DEFAULT_DEVICE_CODE_TTL_SECS,
    DEFAULT_DEVICE_POLL_INTERVAL_SECS, DEFAULT_ID_TOKEN_TTL_SECS, DEFAULT_PAR_TTL_SECS,
    DEFAULT_REFRESH_TOKEN_TTL_SECS, MAX_PAR_TTL_SECS, MIN_PAR_TTL_SECS, OidcConfig,
    normalize_issuer,
};
pub use device::{
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceCodeGrantRequest,
    DeviceUserCodeInfo,
};
pub use error::OidcError;
pub use idwick_crypto::KeyCipher;
pub use service::{
    AuthorizationCodeGrantRequest, AuthorizeOutcome, AuthorizeRequest, ClientAuth,
    ClientCredentialsGrantRequest, ConsentChallengeInfo, ConsentDecision, DiscoveryDocument,
    IntrospectCaller, IntrospectRequest, IntrospectResponse, LogoutOutcome, LogoutRequest,
    OidcService, PAR_REQUEST_URI_PREFIX, ParRequest, ParResponse, RefreshTokenGrantRequest,
    RequestContext, RevokeRequest, TokenResponse, UserInfoResponse,
    enqueue_backchannel_logout_outbox_events,
};
pub use tokens::{
    AccessTokenClaims, ActorClaim, BACKCHANNEL_LOGOUT_EVENT_KEY, IdTokenClaims,
    LOGOUT_TOKEN_TTL_SECS, LogoutTokenClaims, build_logout_token_claims, filter_safe_extra_claims,
    sign_logout_token,
};
pub use validation::{
    append_query_params, match_exact_oauth_redirect_uri, match_exact_redirect_uri,
    parse_and_validate_scopes, validate_and_authorize_resource, validate_dcr_redirect_uri,
    validate_oauth_redirect_uri_syntax, validate_redirect_uri_syntax,
};
