//! Typed OIDC, JWT, and internal idwick API models.

use std::fmt;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

/// RFC 8414 / OpenID Connect Discovery 1.0 metadata document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    #[serde(default)]
    pub introspection_endpoint: Option<String>,
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default)]
    pub pushed_authorization_request_endpoint: Option<String>,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    #[serde(default)]
    pub subject_types_supported: Vec<String>,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    pub acr_values_supported: Vec<String>,
    #[serde(default)]
    pub claims_supported: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    #[serde(default)]
    pub backchannel_logout_session_supported: bool,
}

/// JWT `aud` claim supporting both single string and array of strings per RFC 7519 §4.1.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    /// Returns `true` if `expected` is present in the audience claim.
    #[must_use]
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }

    /// Returns all audience values as a `Vec<String>`.
    #[must_use]
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s.clone()],
            Self::Multiple(list) => list.clone(),
        }
    }
}

/// RFC 8693 §4.1 actor claim identifying the acting administrator during impersonation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorClaim {
    pub sub: String,
}

/// Verified JWT claims extracted from an idwick access token or ID token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdwickClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: u64,
    pub iat: u64,
    #[serde(default)]
    pub nbf: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub azp: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub amr: Option<Vec<String>>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub token_use: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub act: Option<ActorClaim>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub zoneinfo: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub auth_time: Option<u64>,
    #[serde(default)]
    pub at_hash: Option<String>,
    /// Any additional custom claims configured via idwick Custom Claims or ClaimsEnricher.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl IdwickClaims {
    /// Iterates over space-delimited OAuth2 scopes from the `scope` claim.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope
            .as_deref()
            .unwrap_or("")
            .split(' ')
            .filter(|s| !s.is_empty())
    }

    /// Returns `true` if the token carries the given OAuth2 scope.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes().any(|s| s == scope)
    }

    /// Returns `true` if `role` is present in `roles` or matches the top-level `role` claim.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.role.as_deref() == Some(role) || self.roles.iter().any(|r| r == role)
    }

    /// Returns `true` if the token carries the `"admin"` role.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.has_role("admin")
    }

    /// Returns `true` if this token was issued under an active admin impersonation session.
    #[must_use]
    pub fn is_impersonated(&self) -> bool {
        self.act.is_some()
    }
}

/// Standardized OAuth2 / OIDC `/oauth/token` response payload.
#[derive(Clone, Deserialize)]
pub struct TokenResponse {
    pub access_token: SecretString,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(default)]
    pub refresh_token: Option<SecretString>,
    #[serde(default)]
    pub id_token: Option<SecretString>,
    #[serde(default)]
    pub scope: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("scope", &self.scope)
            .finish()
    }
}

/// Parameters for exchanging an authorization code at `POST /oauth/token`.
#[derive(Clone)]
pub struct TokenExchangeRequest {
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: Option<SecretString>,
    /// Optional RFC 8707 Resource Indicator URI bound to the issued access token.
    pub resource: Option<String>,
}

impl fmt::Debug for TokenExchangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeRequest")
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field("resource", &self.resource)
            .finish()
    }
}

/// Standard OpenID Connect `GET /oauth/userinfo` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub zoneinfo: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub act: Option<ActorClaim>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// RFC 7662 §2.2 `POST /oauth/introspect` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub nbf: Option<u64>,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub aud: Option<Audience>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub act: Option<ActorClaim>,
}

/// Client authentication method used for RFC 9126 Pushed Authorization Requests (`POST /oauth/par`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ParClientAuthMethod {
    /// Authenticate confidential client via RFC 6749 §2.3.1 HTTP Basic Authorization header.
    #[default]
    ClientSecretBasic,
    /// Authenticate confidential client via `client_secret` form body parameter.
    ClientSecretPost,
}

/// Parameters for RFC 9126 Pushed Authorization Request (`POST /oauth/par`).
#[derive(Debug, Clone)]
pub struct ParRequest {
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub code_challenge: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub acr_values: Option<Vec<String>>,
    pub max_age: Option<u64>,
    /// Optional RFC 8707 Resource Indicator URI (e.g. an MCP server URL).
    pub resource: Option<String>,
    /// Client authentication method when `client_secret` is configured (defaults to HTTP Basic).
    pub auth_method: ParClientAuthMethod,
}

/// Response returned by RFC 9126 `POST /oauth/par`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParResponse {
    pub request_uri: String,
    pub expires_in: u64,
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<String>,
}

/// Typed introspection result for an active idwick Personal Access Token (`personal_access_token`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalAccessTokenInfo {
    pub active: bool,
    pub token_type: String,
    pub sub: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub nbf: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
}

/// Optional parameters for building an OIDC `/oauth/authorize` URL (prompt, step-up ACR, max_age, resource).
#[derive(Debug, Clone, Default)]
pub struct AuthorizeUrlOptions {
    /// Optional OIDC `prompt` parameter (e.g. `"login"`, `"consent"`, `"none"`).
    pub prompt: Option<String>,
    /// Optional OIDC Core 1.0 `acr_values` (e.g. `vec!["urn:idwick:aal:2".into()]`).
    pub acr_values: Option<Vec<String>>,
    /// Optional OIDC Core 1.0 `max_age` in seconds (e.g. `Some(0)` or `Some(300)`).
    pub max_age: Option<u64>,
    /// Optional RFC 8707 Resource Indicator URI (e.g. an MCP server URL).
    pub resource: Option<String>,
}

/// Verification options for [`crate::IdwickClient::verify_id_token_with_options`].
#[derive(Debug, Clone, Default)]
pub struct IdTokenVerifyOptions<'a> {
    /// Expected `nonce` claim.
    pub expected_nonce: Option<&'a str>,
    /// Optional explicit `azp` (authorized party) override.
    pub authorized_party: Option<&'a str>,
    /// Maximum permitted elapsed seconds since `auth_time` (`OIDC Core §3.1.2.1`).
    pub max_age_secs: Option<u64>,
    /// Acceptable OIDC `acr` values (e.g. `&["urn:idwick:aal:2"]`).
    pub required_acr_values: Option<&'a [&'a str]>,
}

/// Minimal public profile returned by `POST /internal/users/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalPublicUser {
    pub id: Uuid,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
}

/// Response body for `POST /internal/users/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalUsersBatchResponse {
    pub users: Vec<InternalPublicUser>,
}

/// Linked external identity summary included inside `UserProfile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedIdentity {
    pub id: Uuid,
    pub provider: String,
    pub provider_user_id: String,
    pub linked_at: String,
}

/// Banner metadata embedded in `UserProfile` when the session is an admin impersonation session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveImpersonationBanner {
    pub session_id: Uuid,
    pub actor_user_id: Uuid,
    #[serde(default)]
    pub actor_display_name: Option<String>,
    #[serde(default)]
    pub actor_email: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    pub expires_at: String,
}

/// User profile DTO returned inside `InternalTelegramMiniAppResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    pub id: Uuid,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub has_password: bool,
    pub role: String,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub zoneinfo: Option<String>,
    #[serde(default)]
    pub preferences: Value,
    #[serde(default)]
    pub identities: Vec<LinkedIdentity>,
    #[serde(default)]
    pub impersonation: Option<ActiveImpersonationBanner>,
    pub created_at: String,
    pub updated_at: String,
}

/// RFC 8628 §3.2 OAuth2 Device Authorization response from `POST /oauth/device_authorization`.
#[derive(Clone, Deserialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: SecretString,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

impl fmt::Debug for DeviceAuthorizationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorizationResponse")
            .field("device_code", &"[REDACTED]")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// Public discovery metadata for an enabled authentication provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub id: String,
    pub display_name: String,
    pub kind: String,
    pub login_url: String,
}

/// Response body for `GET /api/v1/auth/providers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvidersListResponse {
    #[serde(default)]
    pub providers: Vec<ProviderInfo>,
    #[serde(default)]
    pub passkeys_enabled: bool,
}

/// Supported UI language option returned by `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageOption {
    pub code: String,
    pub label: String,
}

/// Public anti-abuse configuration advertised via `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiAbuseUiConfig {
    pub provider: String,
    #[serde(default)]
    pub site_key: Option<String>,
}

/// Public Telegram authentication capabilities advertised via `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramUiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub oidc_enabled: bool,
    #[serde(default)]
    pub widget_bot_id: Option<String>,
    #[serde(default)]
    pub widget_bot_username: Option<String>,
    #[serde(default)]
    pub otp_enabled: bool,
}

/// Public branding and runtime metadata returned by `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfigResponse {
    pub brand_name: String,
    #[serde(default)]
    pub logo_url: Option<String>,
    pub primary_color: String,
    pub default_theme: String,
    #[serde(default)]
    pub languages: Vec<LanguageOption>,
    pub issuer: String,
    pub oidc_discovery_url: String,
    pub csrf_cookie_name: String,
    #[serde(default)]
    pub passkeys_enabled: bool,
    #[serde(default)]
    pub email_magic_link_enabled: bool,
    #[serde(default)]
    pub email_otp_enabled: bool,
    #[serde(default)]
    pub email_verification_enabled: bool,
    #[serde(default)]
    pub password_enabled: bool,
    #[serde(default)]
    pub password_registration_enabled: bool,
    #[serde(default)]
    pub impersonation_mode: Option<String>,
    #[serde(default)]
    pub anti_abuse: Option<AntiAbuseUiConfig>,
    #[serde(default)]
    pub telegram: Option<TelegramUiConfig>,
}

/// Response body for `POST /internal/auth/telegram-miniapp`.
#[derive(Clone, Deserialize)]
pub struct InternalTelegramMiniAppResponse {
    pub user: UserProfile,
    pub session_id: Uuid,
    pub session_token: SecretString,
    pub session_expires_at: String,
    pub created: bool,
}

impl fmt::Debug for InternalTelegramMiniAppResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalTelegramMiniAppResponse")
            .field("user", &self.user)
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("session_expires_at", &self.session_expires_at)
            .field("created", &self.created)
            .finish()
    }
}
