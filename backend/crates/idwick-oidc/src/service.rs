use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use idwick_core::clock::Clock;
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS,
    GRANT_REFRESH_TOKEN, OAuthClient, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT, OUTBOX_TOPIC_WEBHOOK,
    OidcClientSession, OutboxEvent, OutboxStatus, RefreshToken, SUPPORTED_OAUTH_GRANTS,
    SigningAlgorithm, User,
};
use idwick_core::events::{DomainEvent, EventBus};
use idwick_core::ids::{
    AuditLogId, ClientId, ClientSessionId, OutboxEventId, RefreshTokenId, SessionId, TokenFamilyId,
    UserId,
};
use idwick_core::ports::{
    AuthPolicy, AuthPolicyAction, AuthPolicyContext, AuthPolicyDecision, CacheStore, ClaimsContext,
    ClaimsEnricher, NoopAuthPolicy, NoopClaimsEnricher, Storage, UnitOfWork,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    KeyManager, generate_opaque_token, is_valid_pkce_s256_challenge, sha256_hex,
    verify_client_secret_hash, verify_pkce_s256,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::tokens::{
    ActorClaim, build_access_token_claims, build_client_credentials_access_token_claims,
    build_id_token_claims, filter_safe_extra_claims, verify_access_token, verify_id_token_hint,
};
use crate::validation::{append_query_params, match_exact_redirect_uri, parse_and_validate_scopes};

const AUTH_CODE_KEY_PREFIX: &str = "oidc:auth_code:";
const CONSENT_CHALLENGE_KEY_PREFIX: &str = "oidc:consent:";
const CONSENT_CHALLENGE_TTL_SECS: u64 = 300;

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
    pub end_session_endpoint: String,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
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
    /// When `true`, pauses after authentication and policy evaluation to require explicit user consent.
    pub require_consent: bool,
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
    /// User must explicitly approve or deny the authorization request using the opaque challenge token.
    ConsentRequired { challenge_token: String },
}

/// Parameters for `POST /oauth/token` with `grant_type=authorization_code`.
pub struct AuthorizationCodeGrantRequest {
    pub code: SecretString,
    pub redirect_uri: String,
    pub code_verifier: SecretString,
}

/// Parameters for `POST /oauth/token` with `grant_type=refresh_token`.
pub struct RefreshTokenGrantRequest {
    pub refresh_token: SecretString,
    pub scope: Option<String>,
}

/// Parameters for `POST /oauth/token` with `grant_type=client_credentials` (RFC 6749 §4.4).
#[derive(Debug, Clone, Default)]
pub struct ClientCredentialsGrantRequest {
    pub scope: Option<String>,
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
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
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
            aud: None,
            iss: None,
            jti: None,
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
    code_challenge: String,
    nonce: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    auth_time: OffsetDateTime,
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
    code_challenge: String,
    nonce: Option<String>,
    state: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    auth_time: OffsetDateTime,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    impersonated_by: Option<UserId>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    impersonation_expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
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
        }
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn events(&self) -> &Arc<dyn EventBus> {
        &self.events
    }

    /// Builds the RFC 8414 / OIDC Discovery 1.0 metadata document for `cfg`.
    #[must_use]
    pub fn discovery(&self, cfg: &OidcConfig) -> DiscoveryDocument {
        DiscoveryDocument {
            issuer: cfg.issuer.clone(),
            authorization_endpoint: cfg.endpoint("/oauth/authorize"),
            token_endpoint: cfg.endpoint("/oauth/token"),
            userinfo_endpoint: cfg.endpoint("/oauth/userinfo"),
            jwks_uri: cfg.endpoint("/.well-known/jwks.json"),
            revocation_endpoint: cfg.endpoint("/oauth/revoke"),
            introspection_endpoint: cfg.endpoint("/oauth/introspect"),
            device_authorization_endpoint: cfg.endpoint("/oauth/device_authorization"),
            end_session_endpoint: cfg.endpoint("/oauth/logout"),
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
            claims_supported: vec![
                "sub".to_owned(),
                "iss".to_owned(),
                "aud".to_owned(),
                "exp".to_owned(),
                "iat".to_owned(),
                "nonce".to_owned(),
                "auth_time".to_owned(),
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

    /// Handles `GET /oauth/authorize`.
    ///
    /// Security invariant: `client_id` and exact `redirect_uri` are validated FIRST.
    /// Any error before both pass returns `Err(...)` (direct HTTP 400 — never redirects).
    pub async fn authorize(
        &self,
        cfg: &OidcConfig,
        req: AuthorizeRequest,
        session_token: Option<&SecretString>,
        ctx: &RequestContext,
    ) -> Result<AuthorizeOutcome, OidcError> {
        let client_id = ClientId::new(&req.client_id)
            .map_err(|_| OidcError::InvalidRequest("invalid client_id".into()))?;

        let now = self.clock.now();
        let (client, authenticated_user) = {
            let mut tx = self.storage.begin().await?;
            let client = tx
                .find_oauth_client(&client_id)
                .await?
                .ok_or_else(|| OidcError::InvalidRequest("unknown client_id".into()))?;

            let user = if let Some(raw_session) = session_token {
                let hash = sha256_hex(raw_session.expose_secret());
                if let Some(session) = tx.find_session_by_hash(&hash).await? {
                    if session.revoked_at.is_none() && session.expires_at > now {
                        tx.find_user_by_id(session.user_id).await?.map(|u| {
                            (
                                u,
                                session.id,
                                session.created_at,
                                session.amr,
                                session.impersonated_by,
                                session.expires_at,
                            )
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            tx.commit().await?;
            (client, user)
        };

        // Exact redirect_uri match BEFORE any redirectable error response.
        let redirect_url =
            match_exact_redirect_uri(&req.redirect_uri, &client.redirect_uris, "redirect_uri")?;

        let error_redirect = |err: &OidcError| -> AuthorizeOutcome {
            let mut params: Vec<(&str, &str)> = vec![
                ("error", err.error_code()),
                ("error_description", err.error_description()),
            ];
            if let Some(ref st) = req.state {
                params.push(("state", st.as_str()));
            }
            AuthorizeOutcome::Redirect(append_query_params(&redirect_url, &params))
        };

        if req.response_type != "code" {
            return Ok(error_redirect(&OidcError::UnsupportedResponseType(
                "only response_type=code is supported".into(),
            )));
        }

        let Some(code_challenge) = req.code_challenge.as_deref() else {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "PKCE code_challenge is required".into(),
            )));
        };
        if req.code_challenge_method.as_deref() != Some("S256") {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "PKCE code_challenge_method must be S256".into(),
            )));
        }
        if !is_valid_pkce_s256_challenge(code_challenge) {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "PKCE code_challenge is malformed".into(),
            )));
        }

        let scopes = match parse_and_validate_scopes(&req.scope, &client.allowed_scopes, true) {
            Ok(s) => s,
            Err(err) => return Ok(error_redirect(&err)),
        };

        let prompt_tokens: Vec<&str> = req
            .prompt
            .as_deref()
            .map(|p| p.split_whitespace().collect())
            .unwrap_or_default();
        let prompt_none = prompt_tokens.contains(&"none");
        let prompt_login = prompt_tokens.contains(&"login");
        let prompt_consent = prompt_tokens.contains(&"consent");
        if prompt_none && prompt_tokens.len() > 1 {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "prompt=none cannot be combined with other prompt values".into(),
            )));
        }
        if prompt_login {
            return Ok(AuthorizeOutcome::LoginRequired);
        }

        let Some((user, sso_session_id, auth_time, amr, impersonated_by, session_expires_at)) =
            authenticated_user
        else {
            if prompt_none {
                return Ok(error_redirect(&OidcError::LoginRequired(
                    "authentication required".into(),
                )));
            }
            return Ok(AuthorizeOutcome::LoginRequired);
        };

        let mut scopes = scopes;
        let impersonation_expires_at = if impersonated_by.is_some() {
            // Impersonated sessions must never mint long-lived refresh tokens.
            scopes.retain(|s| s != "offline_access");
            Some(session_expires_at)
        } else {
            None
        };

        let policy_decision = self
            .auth_policy
            .evaluate(&AuthPolicyContext {
                user_id: user.id,
                client_id: client.client_id.clone(),
                scopes: scopes.clone(),
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
                action: AuthPolicyAction::Authorize,
            })
            .await?;

        if let AuthPolicyDecision::Deny { reason } = policy_decision {
            return Ok(error_redirect(&OidcError::AccessDenied(reason)));
        }

        if req.require_consent || prompt_consent {
            if prompt_none {
                return Ok(error_redirect(&OidcError::ConsentRequired(
                    "user consent is required".into(),
                )));
            }
            let raw_challenge = generate_opaque_token(32)?;
            let challenge_key = format!(
                "{CONSENT_CHALLENGE_KEY_PREFIX}{}",
                sha256_hex(raw_challenge.expose_secret())
            );
            let consent_ttl =
                time::Duration::seconds(i64::try_from(CONSENT_CHALLENGE_TTL_SECS).unwrap_or(300));
            let record = ConsentChallengeRecord {
                user_id: user.id,
                session_id: Some(sso_session_id),
                client_id: client.client_id.as_str().to_owned(),
                client_name: if client.name.trim().is_empty() {
                    client.client_id.as_str().to_owned()
                } else {
                    client.name.clone()
                },
                redirect_uri: req.redirect_uri,
                scopes,
                code_challenge: code_challenge.to_owned(),
                nonce: req.nonce,
                state: req.state,
                auth_time,
                amr,
                impersonated_by,
                impersonation_expires_at,
                expires_at: now + consent_ttl,
            };
            let payload = serde_json::to_string(&record).map_err(|_| {
                OidcError::ServerError("failed to serialize consent challenge payload".into())
            })?;
            self.cache
                .set_ex(
                    &challenge_key,
                    &payload,
                    StdDuration::from_secs(CONSENT_CHALLENGE_TTL_SECS),
                )
                .await?;
            return Ok(AuthorizeOutcome::ConsentRequired {
                challenge_token: raw_challenge.expose_secret().to_owned(),
            });
        }

        let target = self
            .issue_authorization_code(
                cfg,
                user.id,
                Some(sso_session_id),
                client.client_id.as_str(),
                &req.redirect_uri,
                &redirect_url,
                scopes,
                code_challenge,
                req.nonce,
                req.state.as_deref(),
                auth_time,
                amr,
                impersonated_by,
                impersonation_expires_at,
                now,
            )
            .await?;
        Ok(AuthorizeOutcome::Redirect(target))
    }

    /// Reads metadata for an active consent challenge bound to `user_id` without consuming it.
    pub async fn get_consent_challenge(
        &self,
        challenge_token: &SecretString,
        user_id: UserId,
    ) -> Result<ConsentChallengeInfo, OidcError> {
        let token = challenge_token.expose_secret().trim();
        if token.is_empty() {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }
        let challenge_key = format!("{CONSENT_CHALLENGE_KEY_PREFIX}{}", sha256_hex(token));
        let Some(raw) = self.cache.get(&challenge_key).await? else {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        };
        let record: ConsentChallengeRecord = serde_json::from_str(&raw)
            .map_err(|_| OidcError::ServerError("corrupted consent challenge payload".into()))?;
        if record.user_id != user_id || record.expires_at <= self.clock.now() {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }
        Ok(ConsentChallengeInfo {
            client_id: record.client_id,
            client_name: record.client_name,
            redirect_uri: record.redirect_uri,
            scopes: record.scopes,
        })
    }

    /// Atomically resolves (`GETDEL`) a pending consent challenge for `user_id`, returning the
    /// validated `redirect_uri` with either an authorization `code` or `error=access_denied`.
    pub async fn resolve_consent_challenge(
        &self,
        cfg: &OidcConfig,
        challenge_token: &SecretString,
        user_id: UserId,
        decision: ConsentDecision,
    ) -> Result<String, OidcError> {
        let token = challenge_token.expose_secret().trim();
        if token.is_empty() {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }
        let challenge_key = format!("{CONSENT_CHALLENGE_KEY_PREFIX}{}", sha256_hex(token));

        // Verify ownership before atomic GETDEL so another user cannot invalidate the challenge.
        let Some(peek_raw) = self.cache.get(&challenge_key).await? else {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        };
        let peek: ConsentChallengeRecord = serde_json::from_str(&peek_raw)
            .map_err(|_| OidcError::ServerError("corrupted consent challenge payload".into()))?;
        let now = self.clock.now();
        if peek.user_id != user_id || peek.expires_at <= now {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }

        // Single-use atomic consume via GETDEL.
        let Some(consumed_raw) = self.cache.get_del(&challenge_key).await? else {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        };
        let record: ConsentChallengeRecord = serde_json::from_str(&consumed_raw)
            .map_err(|_| OidcError::ServerError("corrupted consent challenge payload".into()))?;
        if record.user_id != user_id || record.expires_at <= now {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }

        let redirect_url = url::Url::parse(&record.redirect_uri)
            .map_err(|_| OidcError::ServerError("stored consent redirect_uri is invalid".into()))?;

        match decision {
            ConsentDecision::Deny => {
                let mut params: Vec<(&str, &str)> = vec![
                    ("error", "access_denied"),
                    ("error_description", "user denied authorization"),
                ];
                if let Some(ref st) = record.state {
                    params.push(("state", st.as_str()));
                }
                Ok(append_query_params(&redirect_url, &params))
            }
            ConsentDecision::Approve => {
                self.issue_authorization_code(
                    cfg,
                    record.user_id,
                    record.session_id,
                    &record.client_id,
                    &record.redirect_uri,
                    &redirect_url,
                    record.scopes,
                    &record.code_challenge,
                    record.nonce,
                    record.state.as_deref(),
                    record.auth_time,
                    record.amr,
                    record.impersonated_by,
                    record.impersonation_expires_at,
                    now,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_authorization_code(
        &self,
        cfg: &OidcConfig,
        user_id: UserId,
        session_id: Option<SessionId>,
        client_id: &str,
        redirect_uri: &str,
        redirect_url: &url::Url,
        scopes: Vec<String>,
        code_challenge: &str,
        nonce: Option<String>,
        state: Option<&str>,
        auth_time: OffsetDateTime,
        amr: Vec<String>,
        impersonated_by: Option<UserId>,
        impersonation_expires_at: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<String, OidcError> {
        let raw_code = generate_opaque_token(32)?;
        let code_key = format!(
            "{AUTH_CODE_KEY_PREFIX}{}",
            sha256_hex(raw_code.expose_secret())
        );
        let record = AuthCodeRecord {
            user_id,
            session_id,
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            scopes,
            code_challenge: code_challenge.to_owned(),
            nonce,
            auth_time,
            amr,
            impersonated_by,
            impersonation_expires_at,
            expires_at: now + cfg.auth_code_ttl,
        };
        let payload = serde_json::to_string(&record)
            .map_err(|_| OidcError::ServerError("failed to serialize auth code payload".into()))?;
        let ttl_secs = u64::try_from(cfg.auth_code_ttl.whole_seconds().max(1)).unwrap_or(60);

        self.cache
            .set_ex(&code_key, &payload, StdDuration::from_secs(ttl_secs))
            .await?;

        let mut params: Vec<(&str, &str)> = vec![("code", raw_code.expose_secret())];
        if let Some(st) = state {
            params.push(("state", st));
        }

        tracing::info!(
            client_id = %client_id,
            user_id = %user_id,
            "issued single-use OIDC authorization code"
        );
        Ok(append_query_params(redirect_url, &params))
    }

    /// Handles `POST /oauth/token` with `grant_type=authorization_code`.
    pub async fn exchange_authorization_code(
        &self,
        cfg: &OidcConfig,
        req: AuthorizationCodeGrantRequest,
        client_auth: &ClientAuth,
        ctx: &RequestContext,
    ) -> Result<TokenResponse, OidcError> {
        let client = self.authenticate_client(client_auth).await?;
        if !client
            .allowed_grants
            .iter()
            .any(|g| g == GRANT_AUTHORIZATION_CODE)
        {
            return Err(OidcError::UnauthorizedClient(
                "client is not authorized for the authorization_code grant".into(),
            ));
        }

        // Single-use atomic GETDEL consumption.
        let code_key = format!(
            "{AUTH_CODE_KEY_PREFIX}{}",
            sha256_hex(req.code.expose_secret())
        );
        let raw_record = self.cache.get_del(&code_key).await?.ok_or_else(|| {
            OidcError::InvalidGrant(
                "authorization code is invalid, expired, or already used".into(),
            )
        })?;

        let record: AuthCodeRecord = serde_json::from_str(&raw_record)
            .map_err(|_| OidcError::ServerError("corrupted auth code payload".into()))?;

        let now = self.clock.now();
        if record.expires_at <= now {
            return Err(OidcError::InvalidGrant(
                "authorization code has expired".into(),
            ));
        }
        if record.client_id != client.client_id.as_str() {
            return Err(OidcError::InvalidGrant(
                "authorization code was not issued to this client".into(),
            ));
        }
        if record.redirect_uri != req.redirect_uri {
            return Err(OidcError::InvalidGrant(
                "redirect_uri does not match authorization request".into(),
            ));
        }
        if !verify_pkce_s256(req.code_verifier.expose_secret(), &record.code_challenge) {
            return Err(OidcError::InvalidGrant(
                "PKCE code_verifier verification failed".into(),
            ));
        }

        let policy_decision = self
            .auth_policy
            .evaluate(&AuthPolicyContext {
                user_id: record.user_id,
                client_id: client.client_id.clone(),
                scopes: record.scopes.clone(),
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
            let user = tx
                .find_user_by_id(record.user_id)
                .await?
                .ok_or_else(|| OidcError::InvalidGrant("user no longer exists".into()))?;
            tx.commit().await?;
            user
        };

        let (act, max_ttl_override) = if let Some(actor_id) = record.impersonated_by {
            let cap = match record.impersonation_expires_at {
                Some(exp) if exp > now => Some(exp - now),
                Some(_) => {
                    return Err(OidcError::InvalidGrant(
                        "impersonation session has expired".into(),
                    ));
                }
                None => None,
            };
            (Some(ActorClaim::from_user_id(actor_id)), cap)
        } else {
            (None, None)
        };

        // Impersonation sessions must never receive long-lived refresh tokens.
        let issue_refresh = act.is_none()
            && client
                .allowed_grants
                .iter()
                .any(|g| g == GRANT_REFRESH_TOKEN);
        let family_id = TokenFamilyId::new_at(now);
        let client_session = record.session_id.map(|sso_session_id| OidcClientSession {
            sid: ClientSessionId::new_at(now),
            session_id: sso_session_id,
            user_id: user.id,
            client_id: client.client_id.clone(),
            created_at: now,
            revoked_at: None,
        });
        let sid_claim = client_session.as_ref().map(|cs| cs.sid.to_string());

        // Mint JWTs (ClaimsEnricher + KeyManager) outside any open DB transaction.
        let (response, refresh_record) = self
            .mint_token_bundle(
                cfg,
                &user,
                &client,
                &record.scopes,
                now,
                Some(record.auth_time),
                Some(record.amr),
                sid_claim,
                record.nonce,
                family_id,
                issue_refresh,
                act,
                max_ttl_override,
            )
            .await?;

        let mut tx = self.storage.begin().await?;
        if let Some(ref cs) = client_session {
            // Only persist client session if the parent SSO session still exists.
            if tx.find_session_by_id(cs.session_id).await?.is_some() {
                tx.create_client_session(cs).await?;
            }
        }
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
                "grant_type": GRANT_AUTHORIZATION_CODE,
                "family_id": refresh_record.as_ref().map(|r| r.family_id.to_string()),
            }),
            created_at: now,
        })
        .await?;
        tx.commit().await?;

        tracing::info!(
            client_id = %client.client_id,
            user_id = %user.id,
            "exchanged authorization code for OIDC token bundle"
        );
        Ok(response)
    }

    /// Handles `POST /oauth/token` with `grant_type=refresh_token`.
    ///
    /// Performs atomic rotation (`consume_refresh_token`) and family-wide reuse detection:
    /// replaying a spent refresh token revokes the entire `family_id`, writes synchronous
    /// `audit_logs` in the same `UnitOfWork`, and emits `DomainEvent::RefreshTokenReused`.
    pub async fn refresh_access_token(
        &self,
        cfg: &OidcConfig,
        req: RefreshTokenGrantRequest,
        client_auth: &ClientAuth,
        ctx: &RequestContext,
    ) -> Result<TokenResponse, OidcError> {
        let client = self.authenticate_client(client_auth).await?;
        if !client
            .allowed_grants
            .iter()
            .any(|g| g == GRANT_REFRESH_TOKEN)
        {
            return Err(OidcError::UnauthorizedClient(
                "client is not authorized for the refresh_token grant".into(),
            ));
        }
        let now = self.clock.now();
        let token_hash = sha256_hex(req.refresh_token.expose_secret());

        // 1. Short read transaction to look up token + user without holding a tx across JWT signing.
        let (stored, user) = {
            let mut tx = self.storage.begin().await?;
            let Some(stored) = tx.find_refresh_token_by_hash(&token_hash).await? else {
                tx.rollback().await?;
                return Err(OidcError::InvalidGrant("refresh token is invalid".into()));
            };
            if stored.client_id != client.client_id {
                tx.rollback().await?;
                return Err(OidcError::InvalidGrant(
                    "refresh token does not belong to this client".into(),
                ));
            }
            let user = tx.find_user_by_id(stored.user_id).await?;
            tx.commit().await?;
            (stored, user)
        };

        // Fast-path reuse detection if already consumed.
        if stored.used_at.is_some() {
            return self
                .handle_refresh_token_reuse(&client, &stored, now, ctx)
                .await;
        }
        if stored.revoked_at.is_some() || stored.expires_at <= now {
            return Err(OidcError::InvalidGrant(
                "refresh token is expired or revoked".into(),
            ));
        }

        if stored.scopes.is_empty() {
            return Err(OidcError::InvalidGrant(
                "refresh token has no granted scopes".into(),
            ));
        }

        let stored_has_openid = stored.scopes.iter().any(|s| s == "openid");
        let effective_scopes = if let Some(ref requested_scope) = req.scope {
            parse_and_validate_scopes(requested_scope, &stored.scopes, stored_has_openid)?
        } else {
            stored.scopes.clone()
        };

        // Re-check against current client.allowed_scopes so revoking a client scope takes effect immediately.
        for scope in &effective_scopes {
            if !client.allowed_scopes.iter().any(|allowed| allowed == scope) {
                return Err(OidcError::InvalidScope(format!(
                    "scope '{scope}' is no longer allowed for this client"
                )));
            }
        }

        let policy_decision = self
            .auth_policy
            .evaluate(&AuthPolicyContext {
                user_id: stored.user_id,
                client_id: client.client_id.clone(),
                scopes: effective_scopes.clone(),
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
                action: AuthPolicyAction::TokenRefresh,
            })
            .await?;
        if let AuthPolicyDecision::Deny { reason } = policy_decision {
            return Err(OidcError::AccessDenied(reason));
        }

        let Some(user) = user else {
            return Err(OidcError::InvalidGrant("user no longer exists".into()));
        };

        // 2. Mint fresh JWT bundle outside any open DB transaction.
        let (response, next_refresh) = self
            .mint_token_bundle(
                cfg,
                &user,
                &client,
                &effective_scopes,
                now,
                None,
                None,
                None,
                None,
                stored.family_id,
                true,
                None,
                None,
            )
            .await?;
        let next_refresh = next_refresh.ok_or_else(|| {
            OidcError::ServerError("refresh token minting unexpectedly returned None".into())
        })?;

        // 3. Atomic single-UnitOfWork rotation: consume old + insert new + synchronous audit log.
        let mut tx = self.storage.begin().await?;
        let Some(consumed) = tx.consume_refresh_token(stored.id, now).await? else {
            // Lost a concurrent rotation race; re-check whether the token was consumed by another caller.
            let latest = tx.find_refresh_token_by_hash(&token_hash).await?;
            tx.rollback().await?;
            if latest.is_some_and(|t| t.used_at.is_some()) {
                return self
                    .handle_refresh_token_reuse(&client, &stored, now, ctx)
                    .await;
            }
            return Err(OidcError::InvalidGrant(
                "refresh token is expired or revoked".into(),
            ));
        };

        tx.create_refresh_token(&next_refresh).await?;
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(user.id),
            event_type: "oidc.token_refreshed".into(),
            ip_address: ctx.ip_address.clone(),
            user_agent: ctx.user_agent.clone(),
            metadata: json!({
                "client_id": client.client_id.as_str(),
                "family_id": consumed.family_id.to_string(),
            }),
            created_at: now,
        })
        .await?;
        tx.commit().await?;

        tracing::info!(
            client_id = %client.client_id,
            user_id = %user.id,
            family_id = %consumed.family_id,
            "rotated refresh token and issued fresh OIDC tokens"
        );
        Ok(response)
    }

    /// Handles `POST /oauth/token` with `grant_type=client_credentials` (RFC 6749 §4.4).
    ///
    /// Restricted to confidential clients explicitly granted `client_credentials` in `allowed_grants`.
    /// Issues a signed JWT `access_token` (`sub == client_id`, `client_id == Some(client_id)`)
    /// with `id_token: None` and `refresh_token: None`, and writes a synchronous
    /// `oidc.client_credentials_issued` audit log entry.
    pub async fn issue_client_credentials(
        &self,
        config: &OidcConfig,
        client_auth: &ClientAuth,
        req: ClientCredentialsGrantRequest,
        ctx: &RequestContext,
    ) -> Result<TokenResponse, OidcError> {
        let client = self.authenticate_client(client_auth).await?;
        if client.is_public {
            return Err(OidcError::InvalidClient(
                "public clients cannot use the client_credentials grant".into(),
            ));
        }
        if !client
            .allowed_grants
            .iter()
            .any(|g| g == GRANT_CLIENT_CREDENTIALS)
        {
            return Err(OidcError::UnauthorizedClient(
                "client is not authorized for the client_credentials grant".into(),
            ));
        }

        let scopes = if let Some(ref requested_scope) = req.scope {
            parse_and_validate_scopes(requested_scope, &client.allowed_scopes, false)?
        } else {
            client.allowed_scopes.clone()
        };

        let now = self.clock.now();
        let access_claims = build_client_credentials_access_token_claims(
            &config.issuer,
            &client.client_id,
            &scopes,
            now,
            config.access_token_ttl,
        );
        let access_token = self
            .key_manager
            .sign_jwt_for(client.signing_algorithm, &access_claims)
            .await?;

        let mut tx = self.storage.begin().await?;
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: None,
            event_type: "oidc.client_credentials_issued".into(),
            ip_address: ctx.ip_address.clone(),
            user_agent: ctx.user_agent.clone(),
            metadata: json!({
                "client_id": client.client_id.as_str(),
                "grant_type": GRANT_CLIENT_CREDENTIALS,
                "scopes": &scopes,
            }),
            created_at: now,
        })
        .await?;
        tx.commit().await?;

        tracing::info!(
            client_id = %client.client_id,
            "issued client_credentials M2M access token"
        );

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: config.access_token_ttl.whole_seconds(),
            id_token: None,
            refresh_token: None,
            scope: scopes.join(" "),
        })
    }

    async fn handle_refresh_token_reuse(
        &self,
        client: &OAuthClient,
        stored: &RefreshToken,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) -> Result<TokenResponse, OidcError> {
        let mut tx = self.storage.begin().await?;
        let revoked_count = tx
            .revoke_refresh_token_family(stored.family_id, now)
            .await?;
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(stored.user_id),
            event_type: "oidc.refresh_token_reused".into(),
            ip_address: ctx.ip_address.clone(),
            user_agent: ctx.user_agent.clone(),
            metadata: json!({
                "client_id": client.client_id.as_str(),
                "family_id": stored.family_id.to_string(),
                "revoked_tokens": revoked_count,
            }),
            created_at: now,
        })
        .await?;
        tx.commit().await?;

        if let Err(err) = self
            .events
            .publish(DomainEvent::RefreshTokenReused {
                user_id: stored.user_id,
                family_id: stored.family_id,
                occurred_at: now,
            })
            .await
        {
            tracing::warn!(error = %err, "failed to publish RefreshTokenReused domain event");
        }

        tracing::warn!(
            client_id = %client.client_id,
            user_id = %stored.user_id,
            family_id = %stored.family_id,
            revoked_tokens = revoked_count,
            "refresh token reuse detected; revoked entire token family"
        );
        Err(OidcError::InvalidGrant(
            "refresh token reuse detected; token family revoked".into(),
        ))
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

        let user_uuid = uuid::Uuid::parse_str(&claims.sub)
            .map_err(|_| OidcError::InvalidToken("invalid subject claim".into()))?;
        let user_id = UserId::from_uuid(user_uuid);

        let mut tx = self.storage.begin().await?;
        let user = tx
            .find_user_by_id(user_id)
            .await?
            .ok_or_else(|| OidcError::InvalidToken("subject user not found".into()))?;
        tx.commit().await?;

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

    /// Handles `POST /oauth/revoke` per RFC 7009.
    pub async fn revoke_token(
        &self,
        req: RevokeRequest,
        client_auth: &ClientAuth,
        ctx: &RequestContext,
    ) -> Result<(), OidcError> {
        let client = self.authenticate_client(client_auth).await?;
        let _hint = req.token_type_hint.as_deref();
        let now = self.clock.now();
        let token_hash = sha256_hex(req.token.expose_secret());

        let mut tx = self.storage.begin().await?;
        if let Some(stored) = tx.find_refresh_token_by_hash(&token_hash).await?
            && stored.client_id == client.client_id
        {
            let revoked = tx
                .revoke_refresh_token_family(stored.family_id, now)
                .await?;
            tx.insert_audit_log(&AuditLogEntry {
                id: AuditLogId::new_at(now),
                user_id: Some(stored.user_id),
                event_type: "oidc.token_revoked".into(),
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
                metadata: json!({
                    "client_id": client.client_id.as_str(),
                    "family_id": stored.family_id.to_string(),
                    "revoked_tokens": revoked,
                }),
                created_at: now,
            })
            .await?;
            tx.commit().await?;
            tracing::info!(
                client_id = %client.client_id,
                family_id = %stored.family_id,
                "revoked OIDC refresh token family"
            );
            return Ok(());
        }

        // RFC 7009 §2.2: invalid/unknown tokens still return 200 OK.
        tx.rollback().await?;
        Ok(())
    }

    /// Handles `POST /oauth/introspect` per RFC 7662.
    ///
    /// Restricted to authenticated confidential clients (`!is_public`) or internal services
    /// (`IntrospectCaller::InternalService`). Any invalid, expired, future-`nbf`, revoked,
    /// rotated/used, or malformed token returns `Ok(IntrospectResponse::inactive())` with zero
    /// error oracle.
    pub async fn introspect_token(
        &self,
        config: &OidcConfig,
        caller: IntrospectCaller<'_>,
        req: IntrospectRequest,
    ) -> Result<IntrospectResponse, OidcError> {
        let caller_client_id = match caller {
            IntrospectCaller::InternalService => None,
            IntrospectCaller::Client(client_auth) => {
                let client = self.authenticate_client(client_auth).await?;
                if client.is_public {
                    return Err(OidcError::InvalidClient(
                        "public clients cannot use the introspection endpoint".into(),
                    ));
                }
                Some(client.client_id)
            }
        };

        let raw_token = req.token.expose_secret().trim();
        if raw_token.is_empty() {
            return Ok(IntrospectResponse::inactive());
        }

        if req.token_type_hint.as_deref() == Some("refresh_token") {
            if let Some(resp) = self
                .introspect_refresh_token(config, raw_token, caller_client_id.as_ref())
                .await?
            {
                return Ok(resp);
            }
            if let Some(resp) = self
                .introspect_access_token(config, raw_token, caller_client_id.as_ref())
                .await
            {
                return Ok(resp);
            }
        } else {
            if let Some(resp) = self
                .introspect_access_token(config, raw_token, caller_client_id.as_ref())
                .await
            {
                return Ok(resp);
            }
            if let Some(resp) = self
                .introspect_refresh_token(config, raw_token, caller_client_id.as_ref())
                .await?
            {
                return Ok(resp);
            }
        }

        Ok(IntrospectResponse::inactive())
    }

    async fn introspect_access_token(
        &self,
        config: &OidcConfig,
        raw_token: &str,
        caller_client_id: Option<&ClientId>,
    ) -> Option<IntrospectResponse> {
        let claims = verify_access_token(
            &self.key_manager,
            self.clock.as_ref(),
            raw_token,
            &config.issuer,
        )
        .await
        .ok()?;

        if let Some(cid) = caller_client_id
            && claims.client_id.as_deref() != Some(cid.as_str())
            && claims.aud != cid.as_str()
        {
            return None;
        }

        let scope = (!claims.scope.is_empty()).then_some(claims.scope);
        let client_id = claims.client_id.or_else(|| Some(claims.aud.clone()));
        Some(IntrospectResponse {
            active: true,
            scope,
            client_id,
            token_type: Some("Bearer".to_owned()),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            nbf: claims.nbf,
            sub: Some(claims.sub),
            aud: Some(claims.aud),
            iss: Some(claims.iss),
            jti: Some(claims.jti),
            act: claims.act,
        })
    }

    async fn introspect_refresh_token(
        &self,
        config: &OidcConfig,
        raw_token: &str,
        caller_client_id: Option<&ClientId>,
    ) -> Result<Option<IntrospectResponse>, OidcError> {
        let token_hash = sha256_hex(raw_token);
        let now = self.clock.now();

        let mut tx = self.storage.begin().await?;
        let stored = tx.find_refresh_token_by_hash(&token_hash).await?;
        tx.commit().await?;

        let Some(stored) = stored else {
            return Ok(None);
        };
        if let Some(cid) = caller_client_id
            && stored.client_id != *cid
        {
            return Ok(None);
        }
        if stored.revoked_at.is_some() || stored.used_at.is_some() || stored.expires_at <= now {
            return Ok(None);
        }

        let scope = (!stored.scopes.is_empty()).then(|| stored.scopes.join(" "));
        let iat = stored.created_at.unix_timestamp();
        Ok(Some(IntrospectResponse {
            active: true,
            scope,
            client_id: Some(stored.client_id.as_str().to_owned()),
            token_type: Some("refresh_token".to_owned()),
            exp: Some(stored.expires_at.unix_timestamp()),
            iat: Some(iat),
            nbf: Some(iat),
            sub: Some(stored.user_id.to_string()),
            aud: Some(stored.client_id.as_str().to_owned()),
            iss: Some(config.issuer.clone()),
            jti: Some(stored.id.to_string()),
            act: None,
        }))
    }

    /// Handles `GET /oauth/logout` (OIDC RP-Initiated Logout 1.0).
    pub async fn logout(
        &self,
        cfg: &OidcConfig,
        req: LogoutRequest,
        session_token: Option<&SecretString>,
        ctx: &RequestContext,
    ) -> Result<LogoutOutcome, OidcError> {
        let now = self.clock.now();

        let hint_claims = match req.id_token_hint.as_ref() {
            Some(hint) if !hint.expose_secret().trim().is_empty() => Some(
                verify_id_token_hint(&self.key_manager, hint.expose_secret(), &cfg.issuer).await?,
            ),
            _ => None,
        };

        let resolved_client_id = if let Some(ref claims) = hint_claims {
            if let Some(ref explicit_cid) = req.client_id
                && explicit_cid != &claims.aud
            {
                return Err(OidcError::InvalidRequest(
                    "client_id does not match id_token_hint audience".into(),
                ));
            }
            Some(
                ClientId::new(&claims.aud)
                    .map_err(|_| OidcError::InvalidRequest("invalid id_token_hint aud".into()))?,
            )
        } else if let Some(ref explicit_cid) = req.client_id {
            Some(
                ClientId::new(explicit_cid)
                    .map_err(|_| OidcError::InvalidRequest("invalid client_id".into()))?,
            )
        } else {
            None
        };

        let mut tx = self.storage.begin().await?;

        // Validate post_logout_redirect_uri strictly BEFORE mutating session or redirecting.
        let redirect_url = if let Some(ref requested_uri) = req.post_logout_redirect_uri {
            let client_id = resolved_client_id.as_ref().ok_or_else(|| {
                OidcError::InvalidRequest(
                    "post_logout_redirect_uri requires id_token_hint or client_id".into(),
                )
            })?;
            let client = tx
                .find_oauth_client(client_id)
                .await?
                .ok_or_else(|| OidcError::InvalidRequest("unknown client_id".into()))?;

            let parsed = match_exact_redirect_uri(
                requested_uri,
                &client.post_logout_redirect_uris,
                "post_logout_redirect_uri",
            )?;
            if let Some(ref st) = req.state {
                Some(append_query_params(&parsed, &[("state", st.as_str())]))
            } else {
                Some(parsed.into())
            }
        } else {
            None
        };

        let mut revoked_event: Option<(idwick_core::ids::SessionId, UserId)> = None;
        let mut session_mismatched = false;
        if let Some(raw_session) = session_token {
            let hash = sha256_hex(raw_session.expose_secret());
            if let Some(session) = tx.find_session_by_hash(&hash).await? {
                let matches_hint = hint_claims
                    .as_ref()
                    .is_none_or(|c| c.sub == session.user_id.to_string());
                if !matches_hint {
                    session_mismatched = true;
                } else if tx.revoke_session(session.id, now).await? {
                    let revoked_client_sessions = tx
                        .revoke_client_sessions_for_sso_session(session.id, now)
                        .await?;
                    enqueue_backchannel_logout_outbox_events(
                        tx.as_mut(),
                        &revoked_client_sessions,
                        now,
                    )
                    .await?;
                    let webhook_endpoints = tx
                        .list_enabled_webhooks_for_event("session.revoked")
                        .await?;
                    for endpoint in webhook_endpoints {
                        tx.enqueue_outbox_event(&OutboxEvent {
                            id: OutboxEventId::new_at(now),
                            topic: OUTBOX_TOPIC_WEBHOOK.to_owned(),
                            payload: json!({
                                "endpoint_id": endpoint.id.as_uuid(),
                                "event": "session.revoked",
                                "data": {
                                    "session_id": session.id.as_uuid(),
                                    "user_id": session.user_id.as_uuid(),
                                    "source": "oidc.logout",
                                },
                                "occurred_at": now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                            }),
                            status: OutboxStatus::Pending,
                            attempts: 0,
                            max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
                            next_attempt_at: now,
                            last_error: None,
                            created_at: now,
                            delivered_at: None,
                        })
                        .await?;
                    }
                    tx.insert_audit_log(&AuditLogEntry {
                        id: AuditLogId::new_at(now),
                        user_id: Some(session.user_id),
                        event_type: "oidc.logout".into(),
                        ip_address: ctx.ip_address.clone(),
                        user_agent: ctx.user_agent.clone(),
                        metadata: json!({
                            "session_id": session.id.to_string(),
                            "client_id": resolved_client_id.as_ref().map(ClientId::as_str),
                        }),
                        created_at: now,
                    })
                    .await?;
                    revoked_event = Some((session.id, session.user_id));
                }
            }
        }

        tx.commit().await?;

        if let Some((session_id, user_id)) = revoked_event {
            if let Err(err) = self
                .events
                .publish(DomainEvent::SessionRevoked {
                    session_id,
                    user_id,
                    occurred_at: now,
                })
                .await
            {
                tracing::warn!(error = %err, "failed to publish SessionRevoked domain event");
            }
            tracing::info!(session_id = %session_id, user_id = %user_id, "revoked session on OIDC logout");
        }

        Ok(LogoutOutcome {
            redirect_url,
            clear_session_cookie: !session_mismatched,
        })
    }

    pub(crate) async fn authenticate_client(
        &self,
        auth: &ClientAuth,
    ) -> Result<OAuthClient, OidcError> {
        let client_id = ClientId::new(&auth.client_id)
            .map_err(|_| OidcError::InvalidClient("invalid client_id".into()))?;

        let mut tx = self.storage.begin().await?;
        let client = tx
            .find_oauth_client(&client_id)
            .await?
            .ok_or_else(|| OidcError::InvalidClient("client authentication failed".into()))?;
        tx.commit().await?;

        if client.is_public {
            if auth.client_secret.is_some() {
                return Err(OidcError::InvalidClient(
                    "client authentication failed".into(),
                ));
            }
            return Ok(client);
        }

        let Some(ref provided_secret) = auth.client_secret else {
            return Err(OidcError::InvalidClient(
                "client authentication failed".into(),
            ));
        };
        let Some(ref stored_hash) = client.client_secret_hash else {
            return Err(OidcError::InvalidClient(
                "client authentication failed".into(),
            ));
        };

        if !verify_client_secret_hash(provided_secret, stored_hash) {
            return Err(OidcError::InvalidClient(
                "client authentication failed".into(),
            ));
        }

        Ok(client)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn mint_token_bundle(
        &self,
        cfg: &OidcConfig,
        user: &User,
        client: &OAuthClient,
        scopes: &[String],
        now: OffsetDateTime,
        auth_time: Option<OffsetDateTime>,
        amr: Option<Vec<String>>,
        sid: Option<String>,
        nonce: Option<String>,
        family_id: TokenFamilyId,
        issue_refresh_token: bool,
        act: Option<ActorClaim>,
        max_ttl_override: Option<time::Duration>,
    ) -> Result<(TokenResponse, Option<RefreshToken>), OidcError> {
        let client_id = &client.client_id;
        let enriched = self
            .claims_enricher
            .enrich(&ClaimsContext {
                user: user.clone(),
                client_id: client_id.clone(),
                client: Some(client.clone()),
                scopes: scopes.to_vec(),
            })
            .await?;

        let access_ttl = max_ttl_override.map_or(cfg.access_token_ttl, |cap| {
            cfg.access_token_ttl
                .min(cap)
                .max(time::Duration::seconds(1))
        });
        let id_ttl = max_ttl_override.map_or(cfg.id_token_ttl, |cap| {
            cfg.id_token_ttl.min(cap).max(time::Duration::seconds(1))
        });

        let access_claims = build_access_token_claims(
            &cfg.issuer,
            user.id,
            client_id,
            scopes,
            now,
            access_ttl,
            act.clone(),
            enriched.access_token,
        );
        let access_token = self
            .key_manager
            .sign_jwt_for(client.signing_algorithm, &access_claims)
            .await?;

        let id_token = if scopes.iter().any(|s| s == "openid") {
            let id_claims = build_id_token_claims(
                &cfg.issuer,
                user,
                client_id,
                scopes,
                now,
                id_ttl,
                auth_time,
                amr,
                sid,
                nonce,
                &access_token,
                client.signing_algorithm,
                act,
                enriched.id_token,
            );
            Some(
                self.key_manager
                    .sign_jwt_for(client.signing_algorithm, &id_claims)
                    .await?,
            )
        } else {
            None
        };

        let (refresh_token, refresh_record) = if issue_refresh_token {
            let raw_refresh = generate_opaque_token(32)?;
            let refresh_hash = SecretString::from(sha256_hex(raw_refresh.expose_secret()));
            let record = RefreshToken {
                id: RefreshTokenId::new_at(now),
                family_id,
                user_id: user.id,
                client_id: client_id.clone(),
                token_hash: refresh_hash,
                scopes: scopes.to_vec(),
                expires_at: now + cfg.refresh_token_ttl,
                used_at: None,
                revoked_at: None,
                created_at: now,
            };
            (Some(raw_refresh.expose_secret().to_owned()), Some(record))
        } else {
            (None, None)
        };

        let response = TokenResponse {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: access_ttl.whole_seconds(),
            id_token,
            refresh_token,
            scope: scopes.join(" "),
        };

        Ok((response, refresh_record))
    }
}

/// Enqueues transactional `oidc.backchannel_logout` outbox events inside `tx` for every revoked
/// `OidcClientSession` whose OAuth client has a `backchannel_logout_uri` configured.
///
/// Deduplicates by `(client_id, sid)` so each client session receives one notification.
/// Never blocks on outbound HTTP delivery; the background outbox dispatcher signs and delivers
/// each `logout_token` asynchronously with retry and backoff.
pub async fn enqueue_backchannel_logout_outbox_events(
    tx: &mut dyn UnitOfWork,
    revoked_client_sessions: &[OidcClientSession],
    now: OffsetDateTime,
) -> Result<usize, idwick_core::CoreError> {
    let mut enqueued = 0usize;
    let mut client_cache: BTreeMap<String, Option<OAuthClient>> = BTreeMap::new();

    for cs in revoked_client_sessions {
        let client_opt = if let Some(cached) = client_cache.get(cs.client_id.as_str()) {
            cached.as_ref()
        } else {
            let loaded = tx.find_oauth_client(&cs.client_id).await?;
            client_cache.insert(cs.client_id.as_str().to_owned(), loaded);
            client_cache
                .get(cs.client_id.as_str())
                .and_then(|opt| opt.as_ref())
        };

        let Some(client) = client_opt else {
            continue;
        };
        let Some(ref uri) = client.backchannel_logout_uri else {
            continue;
        };

        tx.enqueue_outbox_event(&OutboxEvent {
            id: OutboxEventId::new_at(now),
            topic: OUTBOX_TOPIC_BACKCHANNEL_LOGOUT.to_owned(),
            payload: json!({
                "client_id": client.client_id.as_str(),
                "user_id": cs.user_id.as_uuid(),
                "sid": cs.sid.as_uuid(),
                "backchannel_logout_uri": uri,
                "backchannel_logout_session_required": client.backchannel_logout_session_required,
                "signing_algorithm": client.signing_algorithm.as_str(),
            }),
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        })
        .await?;
        enqueued += 1;
    }

    Ok(enqueued)
}
