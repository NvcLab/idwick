use idwick_core::domain::{AuditLogEntry, PAT_LAST_USED_THROTTLE_SECS, PAT_TOKEN_PREFIX};
use idwick_core::ids::{AuditLogId, ClientId, ClientSessionId, UserId};
use idwick_core::ports::{AuthPolicyAction, AuthPolicyContext, AuthPolicyDecision};
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::{constant_time_eq, sha256_hex};
use serde_json::json;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::tokens::verify_access_token;

use super::{
    ClientAuth, IntrospectCaller, IntrospectRequest, IntrospectResponse, OidcService,
    RequestContext, RevokeRequest,
};

impl OidcService {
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
        let raw_token = req.token.expose_secret().trim();
        let token_hash = sha256_hex(raw_token);

        let mut tx = self.storage.begin().await?;
        if raw_token.starts_with(PAT_TOKEN_PREFIX) {
            if !client.is_public
                && client.allow_pat_introspection
                && let Some(stored) = tx.find_pat_by_hash(&token_hash).await?
                && constant_time_eq(
                    stored.token_hash.expose_secret().as_bytes(),
                    token_hash.as_bytes(),
                )
                && stored.revoked_at.is_none()
                && tx.revoke_pat_by_id(stored.id, now).await?
            {
                tx.insert_audit_log(&AuditLogEntry {
                    id: AuditLogId::new_at(now),
                    user_id: Some(stored.user_id),
                    event_type: "pat.revoked".into(),
                    ip_address: ctx.ip_address.clone(),
                    user_agent: ctx.user_agent.clone(),
                    metadata: json!({
                        "pat_id": stored.id.to_string(),
                        "token_prefix": stored.token_prefix,
                        "client_id": client.client_id.as_str(),
                        "via": "oauth_revoke",
                    }),
                    created_at: now,
                })
                .await?;
                tx.commit().await?;
                tracing::info!(
                    client_id = %client.client_id,
                    pat_id = %stored.id,
                    "revoked personal access token via /oauth/revoke"
                );
                return Ok(());
            }
            // RFC 7009 §2.2: invalid, unknown, or unauthorized tokens still return 200 OK.
            tx.rollback().await?;
            return Ok(());
        }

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
        self.introspect_token_with_context(config, caller, req, &RequestContext::default(), true)
            .await
    }

    /// Handles `POST /oauth/introspect` per RFC 7662 with caller request context (for throttled
    /// PAT `last_used_ip` tracking) and effective `pat_enabled` toggle.
    pub async fn introspect_token_with_context(
        &self,
        config: &OidcConfig,
        caller: IntrospectCaller<'_>,
        req: IntrospectRequest,
        ctx: &RequestContext,
        pat_enabled: bool,
    ) -> Result<IntrospectResponse, OidcError> {
        let (caller_client_id, allow_pat_introspection) = match caller {
            IntrospectCaller::InternalService => (None, true),
            IntrospectCaller::Client(client_auth) => {
                let client = self.authenticate_client(client_auth).await?;
                if client.is_public {
                    return Err(OidcError::InvalidClient(
                        "public clients cannot use the introspection endpoint".into(),
                    ));
                }
                (Some(client.client_id), client.allow_pat_introspection)
            }
        };

        let raw_token = req.token.expose_secret().trim();
        if raw_token.is_empty() {
            return Ok(IntrospectResponse::inactive());
        }

        if raw_token.starts_with(PAT_TOKEN_PREFIX) {
            if !pat_enabled || !allow_pat_introspection {
                return Ok(IntrospectResponse::inactive());
            }
            if let Some(resp) = self
                .introspect_pat(config, raw_token, caller_client_id.as_ref(), ctx)
                .await?
            {
                return Ok(resp);
            }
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
                .await?
            {
                return Ok(resp);
            }
        } else {
            if let Some(resp) = self
                .introspect_access_token(config, raw_token, caller_client_id.as_ref())
                .await?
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
    ) -> Result<Option<IntrospectResponse>, OidcError> {
        let Ok(claims) = verify_access_token(
            &self.key_manager,
            self.clock.as_ref(),
            raw_token,
            &config.issuer,
        )
        .await
        else {
            return Ok(None);
        };

        if let Some(cid) = caller_client_id
            && claims.client_id.as_deref() != Some(cid.as_str())
            && claims.aud != cid.as_str()
        {
            return Ok(None);
        }

        // Real-time account status and `sid` session check for user-delegated access tokens.
        // M2M `client_credentials` tokens set `sub == client_id == aud` and have no user subject.
        let is_client_credentials =
            claims.client_id.as_deref() == Some(claims.sub.as_str()) && claims.aud == claims.sub;
        if !is_client_credentials {
            let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
                return Ok(None);
            };
            let user_id = UserId::from_uuid(user_uuid);
            let now = self.clock.now();
            let mut tx = self.storage.begin().await?;
            let user = tx.find_user_by_id(user_id).await?;
            let Some(user) = user else {
                tx.commit().await?;
                return Ok(None);
            };
            if !user.is_active(now) {
                tx.commit().await?;
                return Ok(None);
            }
            if let Some(ref sid_str) = claims.sid {
                let Ok(sid_uuid) = uuid::Uuid::parse_str(sid_str) else {
                    tx.commit().await?;
                    return Ok(None);
                };
                let client_session = tx
                    .find_client_session_by_sid(ClientSessionId::from_uuid(sid_uuid))
                    .await?;
                let session_active = client_session.is_some_and(|cs| {
                    cs.revoked_at.is_none()
                        && cs.user_id == user_id
                        && claims.client_id.as_deref() == Some(cs.client_id.as_str())
                });
                if !session_active {
                    tx.commit().await?;
                    return Ok(None);
                }
            }
            tx.commit().await?;
        }

        let scope = (!claims.scope.is_empty()).then_some(claims.scope);
        let client_id = claims.client_id.or_else(|| Some(claims.aud.clone()));
        Ok(Some(IntrospectResponse {
            active: true,
            scope,
            client_id,
            token_type: Some("Bearer".to_owned()),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            nbf: claims.nbf,
            sub: Some(claims.sub),
            username: None,
            email: None,
            aud: Some(claims.aud),
            iss: Some(claims.iss),
            jti: Some(claims.jti),
            acr: claims.acr,
            act: claims.act,
        }))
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
        let Some(stored) = stored else {
            tx.commit().await?;
            return Ok(None);
        };
        if let Some(cid) = caller_client_id
            && stored.client_id != *cid
        {
            tx.commit().await?;
            return Ok(None);
        }
        if stored.revoked_at.is_some() || stored.used_at.is_some() || stored.expires_at <= now {
            tx.commit().await?;
            return Ok(None);
        }
        let user = tx.find_user_by_id(stored.user_id).await?;
        tx.commit().await?;

        if user.is_none_or(|u| !u.is_active(now)) {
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
            username: None,
            email: None,
            aud: Some(stored.client_id.as_str().to_owned()),
            iss: Some(config.issuer.clone()),
            jti: Some(stored.id.to_string()),
            acr: None,
            act: None,
        }))
    }

    async fn introspect_pat(
        &self,
        config: &OidcConfig,
        raw_token: &str,
        caller_client_id: Option<&ClientId>,
        ctx: &RequestContext,
    ) -> Result<Option<IntrospectResponse>, OidcError> {
        let token_hash = sha256_hex(raw_token);
        let now = self.clock.now();

        let (stored, user) = {
            let mut tx = self.storage.begin_read().await?;
            let Some(stored) = tx.find_pat_by_hash(&token_hash).await? else {
                tx.commit().await?;
                return Ok(None);
            };
            if !constant_time_eq(
                stored.token_hash.expose_secret().as_bytes(),
                token_hash.as_bytes(),
            ) || !stored.is_active(now)
            {
                tx.commit().await?;
                return Ok(None);
            }
            let Some(user) = tx.find_user_by_id(stored.user_id).await? else {
                tx.commit().await?;
                return Ok(None);
            };
            tx.commit().await?;
            if !user.is_active(now) {
                return Ok(None);
            }
            (stored, user)
        };

        let policy_client_id = match caller_client_id {
            Some(cid) => cid.clone(),
            None => ClientId::new("internal-service")?,
        };
        let decision = self
            .auth_policy
            .evaluate(&AuthPolicyContext {
                user_id: user.id,
                client_id: policy_client_id,
                scopes: stored.scopes.clone(),
                action: AuthPolicyAction::TokenRefresh,
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
            })
            .await?;
        if matches!(decision, AuthPolicyDecision::Deny { .. }) {
            return Ok(None);
        }

        let should_touch = stored
            .last_used_at
            .is_none_or(|last| (now - last).whole_seconds() >= PAT_LAST_USED_THROTTLE_SECS);
        if should_touch {
            let mut tx = self.storage.begin().await?;
            tx.touch_pat_last_used(stored.id, now, ctx.ip_address.as_deref())
                .await?;
            tx.commit().await?;
        }

        let scope = (!stored.scopes.is_empty()).then(|| stored.scopes.join(" "));
        let iat = stored.created_at.unix_timestamp();
        Ok(Some(IntrospectResponse {
            active: true,
            scope,
            client_id: None,
            token_type: Some("personal_access_token".to_owned()),
            exp: stored.expires_at.map(|t| t.unix_timestamp()),
            iat: Some(iat),
            nbf: Some(iat),
            sub: Some(stored.user_id.to_string()),
            username: user.username,
            email: user.email,
            aud: None,
            iss: Some(config.issuer.clone()),
            jti: Some(stored.id.to_string()),
            acr: None,
            act: None,
        }))
    }
}
