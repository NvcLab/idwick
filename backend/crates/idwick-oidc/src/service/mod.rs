mod authorize;
mod introspect;
mod logout;
mod par;
mod token;

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use idwick_core::clock::Clock;
use idwick_core::domain::{SUPPORTED_OAUTH_GRANTS, SigningAlgorithm};
use idwick_core::events::EventBus;
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{
    AuthPolicy, CacheStore, ClaimsContext, ClaimsEnricher, NoopAuthPolicy, NoopClaimsEnricher,
    Storage,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::KeyManager;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::tokens::{ActorClaim, filter_safe_extra_claims, verify_access_token};

pub use logout::enqueue_backchannel_logout_outbox_events;

const AUTH_CODE_KEY_PREFIX: &str = "oidc:auth_code:";
const CONSENT_CHALLENGE_KEY_PREFIX: &str = "oidc:consent:";
const CONSENT_CHALLENGE_TTL_SECS: u64 = 300;
const PAR_KEY_PREFIX: &str = "par:";
/// RFC 9126 §2.2 prefix for Pushed Authorization Request `request_uri` values.
pub const PAR_REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// Per-request metadata (client IP and user-agent) used for `AuthPolicy` and synchronous `audit_logs`.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

/// Client authentication credentials extracted from `Authorization: Basic` or form body.
#[derive(Clone)]
pub struct ClientAuth {
    pub client_id: String,
    pub client_secret: Option<SecretString>,
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAuth")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// RFC 8414 / OpenID Connect Discovery 1.0 metadata document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub device_authorization_endpoint: String,
    pub pushed_authorization_request_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    pub end_session_endpoint: String,
    pub require_pushed_authorization_requests: bool,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub acr_values_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
}

/// Parsed parameters for `GET /oauth/authorize`.
#[derive(Debug, Clone)]
pub struct AuthorizeRequest {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    /// Optional OIDC Core 1.0 `max_age` (maximum elapsed seconds since last active authentication).
    pub max_age: Option<u64>,
    /// Set by HTTP layer when the raw `max_age` query parameter was negative or non-numeric so
    /// `authorize` can return `error=invalid_request` after exact `redirect_uri` validation.
    pub max_age_malformed: bool,
    /// Optional OIDC Core 1.0 space-separated `acr_values` parameter.
    pub acr_values: Option<String>,
    /// Optional RFC 8707 Resource Indicator target URI.
    pub resource: Option<String>,
    /// Optional RFC 9126 Pushed Authorization Request URI (`urn:ietf:params:oauth:request_uri:...`).
    pub request_uri: Option<String>,
    /// Set by the HTTP layer when any extra/overriding authorization query parameter (e.g.
    /// `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`,
    /// `response_type`, `acr_values`, `max_age`, `prompt`, `resource`) was present alongside
    /// `request_uri`, even if empty.
    pub has_extra_par_params: bool,
    /// When `true`, pauses after authentication and policy evaluation to require explicit user consent.
    pub require_consent: bool,
}

/// Parameters for `POST /oauth/par` (RFC 9126 Pushed Authorization Requests).
#[derive(Debug, Clone, Default)]
pub struct ParRequest {
    pub response_type: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<u64>,
    pub max_age_malformed: bool,
    pub acr_values: Option<String>,
    pub resource: Option<String>,
    pub request_uri: Option<String>,
}

/// Response payload for `POST /oauth/par` (RFC 9126 §2.2, HTTP `201 Created`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParResponse {
    pub request_uri: String,
    pub expires_in: i64,
}

/// Public metadata for a pending OIDC consent challenge displayed on `/consent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentChallengeInfo {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
}

/// User decision on a pending OIDC consent challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentDecision {
    Approve,
    Deny,
}

/// Outcome of `OidcService::authorize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeOutcome {
    /// Redirect the user-agent to the validated `redirect_uri` (with `code` or OAuth2 `error`).
    Redirect(String),
    /// No valid authenticated session exists and `prompt != "none"`.
    LoginRequired,
    /// Session exists but is stale (`max_age`) or has insufficient assurance (`acr_values`), and `prompt != "none"`.
    StepUpRequired {
        required_acr: Option<String>,
        max_age: Option<u64>,
    },
    /// User must explicitly approve or deny the authorization request using the opaque challenge token.
    ConsentRequired { challenge_token: String },
}

/// Parameters for `POST /oauth/token` with `grant_type=authorization_code`.
pub struct AuthorizationCodeGrantRequest {
    pub code: SecretString,
    pub redirect_uri: String,
    pub code_verifier: SecretString,
    pub resource: Option<String>,
}

/// Parameters for `POST /oauth/token` with `grant_type=refresh_token`.
pub struct RefreshTokenGrantRequest {
    pub refresh_token: SecretString,
    pub scope: Option<String>,
    pub resource: Option<String>,
}

/// Parameters for `POST /oauth/token` with `grant_type=client_credentials` (RFC 6749 §4.4).
#[derive(Debug, Clone, Default)]
pub struct ClientCredentialsGrantRequest {
    pub scope: Option<String>,
    pub resource: Option<String>,
}

/// Standardized OAuth2 / OIDC token response payload.
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .finish()
    }
}

/// Standardized OIDC UserInfo response (`GET /oauth/userinfo`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zoneinfo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Parameters for `POST /oauth/revoke` (RFC 7009).
pub struct RevokeRequest {
    pub token: SecretString,
    pub token_type_hint: Option<String>,
}

/// Authenticated caller identity for `POST /oauth/introspect` (RFC 7662).
#[derive(Debug)]
pub enum IntrospectCaller<'a> {
    /// Confidential OAuth client authenticated via `client_secret_basic` or `client_secret_post`.
    Client(&'a ClientAuth),
    /// Internal service authenticated via `Authorization: Bearer <INTERNAL_API_KEY>`.
    InternalService,
}

/// Parameters for `POST /oauth/introspect` (RFC 7662 §2.1).
pub struct IntrospectRequest {
    pub token: SecretString,
    pub token_type_hint: Option<String>,
}

impl std::fmt::Debug for IntrospectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntrospectRequest")
            .field("token", &"[REDACTED]")
            .field("token_type_hint", &self.token_type_hint)
            .finish()
    }
}

/// Standardized RFC 7662 §2.2 Token Introspection response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
}

impl IntrospectResponse {
    /// Returns the minimal RFC 7662 inactive response (`{"active": false}`).
    #[must_use]
    pub const fn inactive() -> Self {
        Self {
            active: false,
            scope: None,
            client_id: None,
            token_type: None,
            exp: None,
            iat: None,
            nbf: None,
            sub: None,
            username: None,
            email: None,
            aud: None,
            iss: None,
            jti: None,
            acr: None,
            act: None,
        }
    }
}

/// Parameters for `GET` / `POST /oauth/logout` (OIDC RP-Initiated Logout 1.0).
#[derive(Clone, Default)]
pub struct LogoutRequest {
    pub id_token_hint: Option<SecretString>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

impl std::fmt::Debug for LogoutRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutRequest")
            .field(
                "id_token_hint",
                &self.id_token_hint.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_id", &self.client_id)
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("state", &self.state)
            .finish()
    }
}

/// Outcome of `OidcService::logout`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutOutcome {
    pub redirect_url: Option<String>,
    pub clear_session_cookie: bool,
    pub revoked_session_id: Option<SessionId>,
    pub enqueued_outbox_events: usize,
}

/// Ephemeral payload persisted in `CacheStore` under `par:<sha256(opaque)>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ParRecord {
    client_id: String,
    response_type: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    prompt: Option<String>,
    max_age: Option<u64>,
    acr_values: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// Ephemeral payload persisted in `CacheStore` under `oidc:auth_code:<sha256(code)>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthCodeRecord {
    user_id: UserId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<SessionId>,
    client_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    code_challenge: String,
    nonce: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    auth_time: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    impersonated_by: Option<UserId>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    impersonation_expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// Ephemeral payload persisted in `CacheStore` under `oidc:consent:<sha256(challenge)>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsentChallengeRecord {
    user_id: UserId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<SessionId>,
    client_id: String,
    client_name: String,
    redirect_uri: String,
    scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    code_challenge: String,
    nonce: Option<String>,
    state: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    auth_time: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    impersonated_by: Option<UserId>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    impersonation_expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
struct CachedDiscovery {
    issuer: String,
    dcr_enabled: bool,
    require_par: bool,
    payload: Arc<(String, String)>,
}

/// Core OIDC Provider domain service (zero `sqlx` / `axum` / `chrono` dependencies).
pub struct OidcService {
    pub(crate) storage: Arc<dyn Storage>,
    pub(crate) cache: Arc<dyn CacheStore>,
    key_manager: Arc<KeyManager>,
    pub(crate) clock: Arc<dyn Clock>,
    events: Arc<dyn EventBus>,
    claims_enricher: Arc<dyn ClaimsEnricher>,
    pub(crate) auth_policy: Arc<dyn AuthPolicy>,
    discovery_cache: RwLock<Option<CachedDiscovery>>,
}

impl OidcService {
    /// Constructs an `OidcService` with default `NoopClaimsEnricher` and `NoopAuthPolicy`.
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        cache: Arc<dyn CacheStore>,
        key_manager: Arc<KeyManager>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventBus>,
    ) -> Self {
        Self::with_hooks(
            storage,
            cache,
            key_manager,
            clock,
            events,
            Arc::new(NoopClaimsEnricher),
            Arc::new(NoopAuthPolicy),
        )
    }

    /// Constructs an `OidcService` with explicit `ClaimsEnricher` and `AuthPolicy` hooks.
    #[must_use]
    pub fn with_hooks(
        storage: Arc<dyn Storage>,
        cache: Arc<dyn CacheStore>,
        key_manager: Arc<KeyManager>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventBus>,
        claims_enricher: Arc<dyn ClaimsEnricher>,
        auth_policy: Arc<dyn AuthPolicy>,
    ) -> Self {
        Self {
            storage,
            cache,
            key_manager,
            clock,
            events,
            claims_enricher,
            auth_policy,
            discovery_cache: RwLock::new(None),
        }
    }

    /// Returns cached serialized Discovery JSON and strong quoted ETag (`"<sha256>"`)
    /// keyed by `(issuer, dcr_enabled, require_pushed_authorization_requests)`.
    pub fn discovery_json_and_etag(
        &self,
        cfg: &OidcConfig,
        dcr_enabled: bool,
    ) -> Result<Arc<(String, String)>, serde_json::Error> {
        if let Ok(guard) = self.discovery_cache.read()
            && let Some(cached) = guard.as_ref()
            && cached.dcr_enabled == dcr_enabled
            && cached.require_par == cfg.require_pushed_authorization_requests
            && cached.issuer == cfg.issuer
        {
            return Ok(Arc::clone(&cached.payload));
        }

        let doc = self.discovery_with_dcr(cfg, dcr_enabled);
        let serialized = serde_json::to_string(&doc)?;
        let etag = format!("\"{}\"", idwick_crypto::sha256_hex(&serialized));
        let payload = Arc::new((serialized, etag));

        if let Ok(mut guard) = self.discovery_cache.write() {
            *guard = Some(CachedDiscovery {
                issuer: cfg.issuer.clone(),
                dcr_enabled,
                require_par: cfg.require_pushed_authorization_requests,
                payload: Arc::clone(&payload),
            });
        }
        Ok(payload)
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn events(&self) -> &Arc<dyn EventBus> {
        &self.events
    }

    /// Builds the RFC 8414 / OIDC Discovery 1.0 metadata document for `cfg` (with DCR omitted).
    #[must_use]
    pub fn discovery(&self, cfg: &OidcConfig) -> DiscoveryDocument {
        self.discovery_with_dcr(cfg, false)
    }

    /// Builds the RFC 8414 / OIDC Discovery 1.0 metadata document for `cfg`, advertising
    /// `registration_endpoint` only when `dcr_enabled` is `true`.
    #[must_use]
    pub fn discovery_with_dcr(&self, cfg: &OidcConfig, dcr_enabled: bool) -> DiscoveryDocument {
        DiscoveryDocument {
            issuer: cfg.issuer.clone(),
            authorization_endpoint: cfg.endpoint("/oauth/authorize"),
            token_endpoint: cfg.endpoint("/oauth/token"),
            userinfo_endpoint: cfg.endpoint("/oauth/userinfo"),
            jwks_uri: cfg.endpoint("/.well-known/jwks.json"),
            revocation_endpoint: cfg.endpoint("/oauth/revoke"),
            introspection_endpoint: cfg.endpoint("/oauth/introspect"),
            device_authorization_endpoint: cfg.endpoint("/oauth/device_authorization"),
            pushed_authorization_request_endpoint: cfg.endpoint("/oauth/par"),
            registration_endpoint: dcr_enabled.then(|| cfg.endpoint("/oauth/register")),
            end_session_endpoint: cfg.endpoint("/oauth/logout"),
            require_pushed_authorization_requests: cfg.require_pushed_authorization_requests,
            response_types_supported: vec!["code".to_owned()],
            subject_types_supported: vec!["public".to_owned()],
            id_token_signing_alg_values_supported: SigningAlgorithm::ALL
                .iter()
                .map(|alg| alg.as_str().to_owned())
                .collect(),
            scopes_supported: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "roles".to_owned(),
                "offline_access".to_owned(),
            ],
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_owned(),
                "client_secret_post".to_owned(),
                "none".to_owned(),
            ],
            revocation_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_owned(),
                "client_secret_post".to_owned(),
                "none".to_owned(),
            ],
            introspection_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_owned(),
                "client_secret_post".to_owned(),
            ],
            grant_types_supported: SUPPORTED_OAUTH_GRANTS
                .iter()
                .map(|grant| (*grant).to_owned())
                .collect(),
            code_challenge_methods_supported: vec!["S256".to_owned()],
            acr_values_supported: idwick_core::domain::SUPPORTED_ACR_VALUES
                .iter()
                .map(|acr| (*acr).to_owned())
                .collect(),
            claims_supported: vec![
                "sub".to_owned(),
                "iss".to_owned(),
                "aud".to_owned(),
                "exp".to_owned(),
                "iat".to_owned(),
                "nonce".to_owned(),
                "auth_time".to_owned(),
                "acr".to_owned(),
                "amr".to_owned(),
                "at_hash".to_owned(),
                "preferred_username".to_owned(),
                "name".to_owned(),
                "picture".to_owned(),
                "email".to_owned(),
                "email_verified".to_owned(),
                "locale".to_owned(),
                "zoneinfo".to_owned(),
                "role".to_owned(),
                "roles".to_owned(),
                "act".to_owned(),
                "sid".to_owned(),
            ],
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
        }
    }

    /// Handles `GET /oauth/userinfo` by verifying the Bearer JWT against `KeyManager` + `Clock`.
    pub async fn userinfo(
        &self,
        cfg: &OidcConfig,
        access_token: &SecretString,
    ) -> Result<UserInfoResponse, OidcError> {
        let claims = verify_access_token(
            &self.key_manager,
            self.clock.as_ref(),
            access_token.expose_secret(),
            &cfg.issuer,
        )
        .await?;

        // Reject machine-to-machine (client_credentials) access tokens on /oauth/userinfo.
        if claims.client_id.as_deref() == Some(claims.sub.as_str()) {
            return Err(OidcError::InvalidToken(
                "client_credentials access tokens are not valid for userinfo".into(),
            ));
        }

        let user_uuid = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| OidcError::InvalidToken("invalid subject claim".into()))?;
        let user_id = UserId::from_uuid(user_uuid);

        let mut tx = self.storage.begin().await?;
        if let Some(ref sid_str) = claims.sid {
            let sid = uuid::Uuid::parse_str(sid_str)
                .map(idwick_core::ids::ClientSessionId::from_uuid)
                .map_err(|_| OidcError::InvalidToken("invalid session claim".into()))?;
            let Some(cs) = tx.find_client_session_by_sid(sid).await? else {
                return Err(OidcError::InvalidToken(
                    "client session is no longer active".into(),
                ));
            };
            if cs.revoked_at.is_some() {
                return Err(OidcError::InvalidToken(
                    "client session has been revoked".into(),
                ));
            }
        }
        let user = tx
            .find_user_by_id(user_id)
            .await?
            .ok_or_else(|| OidcError::InvalidToken("subject user not found".into()))?;
        tx.commit().await?;

        if !user.is_active(self.clock.now()) {
            return Err(OidcError::InvalidToken(
                "subject account is not active".into(),
            ));
        }

        let scopes: Vec<&str> = claims.scope.split_whitespace().collect();
        if !scopes.contains(&"openid") {
            return Err(OidcError::InvalidToken(
                "access token is missing required 'openid' scope".into(),
            ));
        }
        let has_profile = scopes.contains(&"profile");
        let has_email = scopes.contains(&"email");

        let client_id_str = claims.client_id.as_deref().unwrap_or(&claims.aud);
        let enriched_userinfo = if let Ok(client_id) = ClientId::new(client_id_str) {
            self.claims_enricher
                .enrich(&ClaimsContext {
                    user: user.clone(),
                    client_id,
                    client: None,
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                })
                .await?
                .userinfo
        } else {
            BTreeMap::new()
        };

        let mut extra = filter_safe_extra_claims(enriched_userinfo);
        let enriched_role = extra
            .remove("role")
            .and_then(|v| v.as_str().map(str::to_owned));
        let role = if has_profile {
            Some(user.role.as_str().to_owned())
        } else {
            enriched_role
        };
        for standard_key in [
            "preferred_username",
            "name",
            "picture",
            "locale",
            "zoneinfo",
            "email",
            "email_verified",
        ] {
            extra.remove(standard_key);
        }

        Ok(UserInfoResponse {
            sub: user.id.to_string(),
            preferred_username: if has_profile { user.username } else { None },
            name: if has_profile { user.display_name } else { None },
            picture: if has_profile { user.avatar_url } else { None },
            email: if has_email { user.email } else { None },
            email_verified: if has_email {
                Some(user.email_verified_at.is_some())
            } else {
                None
            },
            locale: if has_profile { user.locale } else { None },
            zoneinfo: if has_profile { user.zoneinfo } else { None },
            role,
            act: claims.act,
            extra,
        })
    }
}
