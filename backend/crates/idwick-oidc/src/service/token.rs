use idwick_core::domain::{
    AuditLogEntry, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_REFRESH_TOKEN,
    OAuthClient, OidcClientSession, RefreshToken, User, UserAccountStatus,
};
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, ClientId, ClientSessionId, RefreshTokenId, TokenFamilyId};
use idwick_core::ports::{AuthPolicyAction, AuthPolicyContext, AuthPolicyDecision, ClaimsContext};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    generate_opaque_token, sha256_hex, verify_client_secret_hash, verify_pkce_s256,
};
use serde_json::json;
use time::OffsetDateTime;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::tokens::{
    ActorClaim, build_access_token_claims, build_client_credentials_access_token_claims,
    build_id_token_claims,
};
use crate::validation::{parse_and_validate_scopes, validate_and_authorize_resource};

use super::{
    AUTH_CODE_KEY_PREFIX, AuthCodeRecord, AuthorizationCodeGrantRequest, ClientAuth,
    ClientCredentialsGrantRequest, OidcService, RefreshTokenGrantRequest, RequestContext,
    TokenResponse,
};

impl OidcService {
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
                "redirect_uri does not match authorization request; hint: send the exact same redirect_uri to POST /oauth/token that was used in the initial authorization request"
                    .into(),
            ));
        }
        if !verify_pkce_s256(req.code_verifier.expose_secret(), &record.code_challenge) {
            return Err(OidcError::InvalidGrant(
                "PKCE code_verifier verification failed; hint: send the original unhashed code_verifier whose SHA-256 base64url digest matches the code_challenge from /oauth/authorize"
                    .into(),
            ));
        }

        // RFC 8707 exact resource binding between /oauth/authorize (or PAR) and /oauth/token.
        let requested_resource =
            validate_and_authorize_resource(req.resource.as_deref(), &client.allowed_resources)?;
        let effective_resource = match (&record.resource, &requested_resource) {
            (Some(auth_res), Some(tok_res)) if auth_res == tok_res => Some(auth_res.clone()),
            (Some(_), Some(_)) => {
                return Err(OidcError::InvalidTarget(
                    "resource parameter does not match the authorized resource; hint: omit resource or send the exact same resource URI authorized in /oauth/authorize or /oauth/par"
                        .into(),
                ));
            }
            (None, Some(_)) => {
                return Err(OidcError::InvalidTarget(
                    "resource parameter was not requested during authorization; hint: include the resource parameter in the initial /oauth/authorize or /oauth/par request"
                        .into(),
                ));
            }
            (Some(auth_res), None) => Some(auth_res.clone()),
            (None, None) => None,
        };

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
        match user.effective_status(now) {
            UserAccountStatus::Active => {}
            UserAccountStatus::Suspended => {
                return Err(OidcError::AccessDenied("account_suspended".into()));
            }
            UserAccountStatus::Banned => {
                return Err(OidcError::AccessDenied("account_banned".into()));
            }
            UserAccountStatus::PendingDeletion => {
                return Err(OidcError::AccessDenied("account_pending_deletion".into()));
            }
        }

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
        // If this authorization code was bound to an SSO session, verify that parent session
        // is still active (not revoked and not expired) before minting any tokens.
        if let Some(sso_session_id) = record.session_id {
            let mut tx = self.storage.begin().await?;
            let parent = tx.find_session_by_id(sso_session_id).await?;
            tx.commit().await?;
            let is_active = parent.is_some_and(|s| s.revoked_at.is_none() && s.expires_at > now);
            if !is_active {
                return Err(OidcError::InvalidGrant(
                    "parent session is no longer active".into(),
                ));
            }
        }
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
                effective_resource.as_deref(),
                now,
                Some(record.auth_time),
                record.acr,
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
            // Re-check active parent session inside the persistence transaction.
            let parent_active = tx
                .find_session_by_id(cs.session_id)
                .await?
                .is_some_and(|s| s.revoked_at.is_none() && s.expires_at > now);
            if !parent_active {
                return Err(OidcError::InvalidGrant(
                    "parent session is no longer active".into(),
                ));
            }
            tx.create_client_session(cs).await?;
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
                    "scope '{scope}' is no longer allowed for this client; hint: request only scopes currently granted to this OAuth client or re-authorize with updated scopes"
                )));
            }
        }

        // RFC 8707 resource binding on refresh_token exchange.
        let requested_resource =
            validate_and_authorize_resource(req.resource.as_deref(), &client.allowed_resources)?;
        let effective_resource = match (&stored.resource, &requested_resource) {
            (Some(rt_res), Some(tok_res)) if rt_res == tok_res => Some(rt_res.clone()),
            (Some(_), Some(_)) => {
                return Err(OidcError::InvalidTarget(
                    "resource parameter does not match the refresh token resource; hint: omit resource or send the exact same resource URI bound to the original grant"
                        .into(),
                ));
            }
            (None, Some(_)) => {
                return Err(OidcError::InvalidTarget(
                    "resource parameter was not bound to the original grant; hint: re-authorize with the desired RFC 8707 resource indicator"
                        .into(),
                ));
            }
            (Some(rt_res), None) => {
                // Re-check against current client.allowed_resources.
                validate_and_authorize_resource(Some(rt_res.as_str()), &client.allowed_resources)?
            }
            (None, None) => None,
        };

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
        match user.effective_status(now) {
            UserAccountStatus::Active => {}
            UserAccountStatus::Suspended => {
                return Err(OidcError::AccessDenied("account_suspended".into()));
            }
            UserAccountStatus::Banned => {
                return Err(OidcError::AccessDenied("account_banned".into()));
            }
            UserAccountStatus::PendingDeletion => {
                return Err(OidcError::AccessDenied("account_pending_deletion".into()));
            }
        }

        // 2. Mint fresh JWT bundle outside any open DB transaction.
        let (response, next_refresh) = self
            .mint_token_bundle(
                cfg,
                &user,
                &client,
                &effective_scopes,
                effective_resource.as_deref(),
                now,
                None,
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
            let parsed = parse_and_validate_scopes(requested_scope, &client.allowed_scopes, false)?;
            if parsed
                .iter()
                .any(|s| s == "openid" || s == "offline_access")
            {
                return Err(OidcError::InvalidScope(
                    "user-delegated scopes ('openid', 'offline_access') are not permitted for client_credentials"
                        .into(),
                ));
            }
            parsed
        } else {
            client
                .allowed_scopes
                .iter()
                .filter(|s| s.as_str() != "openid" && s.as_str() != "offline_access")
                .cloned()
                .collect()
        };

        let effective_resource =
            validate_and_authorize_resource(req.resource.as_deref(), &client.allowed_resources)?;

        let now = self.clock.now();
        let access_claims = build_client_credentials_access_token_claims(
            &config.issuer,
            &client.client_id,
            effective_resource.as_deref(),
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

    pub(crate) async fn authenticate_client(
        &self,
        auth: &ClientAuth,
    ) -> Result<OAuthClient, OidcError> {
        let client_id = ClientId::new(&auth.client_id)
            .map_err(|_| OidcError::InvalidClient("invalid client_id".into()))?;

        let mut tx = self.storage.begin_read().await?;
        let client = tx
            .find_oauth_client(&client_id)
            .await?
            .ok_or_else(|| OidcError::InvalidClient("client authentication failed".into()))?;
        tx.commit().await?;

        if client.dynamically_registered
            && client
                .dcr_expires_at
                .is_some_and(|exp| exp <= self.clock.now())
        {
            return Err(OidcError::InvalidClient(
                "dynamically registered client has expired".into(),
            ));
        }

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
        resource: Option<&str>,
        now: OffsetDateTime,
        auth_time: Option<OffsetDateTime>,
        acr: Option<String>,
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
            resource,
            scopes,
            now,
            access_ttl,
            sid.clone(),
            acr.clone(),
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
                acr,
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
                resource: resource.map(str::to_owned),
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
