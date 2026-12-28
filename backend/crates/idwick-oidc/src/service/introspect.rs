use idwick_core::domain::AuditLogEntry;
use idwick_core::ids::{AuditLogId, ClientId};
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::sha256_hex;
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
}
