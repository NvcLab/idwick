use std::str::FromStr;
use std::time::Duration as StdDuration;

use idwick_core::domain::{AuthAssuranceLevel, parse_requested_acr};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{AuthPolicyAction, AuthPolicyContext, AuthPolicyDecision};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{generate_opaque_token, is_valid_pkce_s256_challenge, sha256_hex};
use time::OffsetDateTime;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::validation::{
    append_query_params, match_exact_oauth_redirect_uri, parse_and_validate_scopes,
    validate_and_authorize_resource,
};

use super::{
    AUTH_CODE_KEY_PREFIX, AuthCodeRecord, AuthorizeOutcome, AuthorizeRequest,
    CONSENT_CHALLENGE_KEY_PREFIX, CONSENT_CHALLENGE_TTL_SECS, ConsentChallengeInfo,
    ConsentChallengeRecord, ConsentDecision, OidcService, PAR_KEY_PREFIX, PAR_REQUEST_URI_PREFIX,
    ParRecord, RequestContext,
};

impl OidcService {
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
            if client.dynamically_registered && client.dcr_expires_at.is_some_and(|exp| exp <= now)
            {
                return Err(OidcError::InvalidClient(
                    "dynamically registered client has expired".into(),
                ));
            }

            let user = if let Some(raw_session) = session_token {
                let hash = sha256_hex(raw_session.expose_secret());
                if let Some(session) = tx.find_session_by_hash(&hash).await? {
                    if session.revoked_at.is_none() && session.expires_at > now {
                        tx.find_user_by_id(session.user_id).await?.map(|u| {
                            (
                                u,
                                session.id,
                                session.auth_time,
                                session.acr,
                                session.step_up_at,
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

        let mut par_key_to_consume: Option<String> = None;
        let req = if let Some(ref raw_request_uri) = req.request_uri {
            if req.has_extra_par_params
                || !req.response_type.is_empty()
                || !req.redirect_uri.is_empty()
                || !req.scope.is_empty()
                || req.state.is_some()
                || req.nonce.is_some()
                || req.code_challenge.is_some()
                || req.code_challenge_method.is_some()
                || req.prompt.is_some()
                || req.max_age.is_some()
                || req.max_age_malformed
                || req.acr_values.is_some()
                || req.resource.is_some()
            {
                return Err(OidcError::InvalidRequest(
                    "authorization parameters must not be supplied alongside request_uri; hint: send only client_id and request_uri to GET /oauth/authorize when using PAR"
                        .into(),
                ));
            }

            let opaque = raw_request_uri
                .strip_prefix(PAR_REQUEST_URI_PREFIX)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 256
                        && !s
                            .bytes()
                            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                })
                .ok_or_else(|| {
                    OidcError::InvalidRequest(
                        "invalid request_uri; hint: pass the exact urn:ietf:params:oauth:request_uri:... value returned by POST /oauth/par"
                            .into(),
                    )
                })?;
            let par_key = format!("{PAR_KEY_PREFIX}{}", sha256_hex(opaque));

            let raw_record = self.cache.get(&par_key).await?.ok_or_else(|| {
                OidcError::InvalidRequest(
                    "request_uri is invalid or expired; hint: PAR request_uri values are single-use and short-lived — call POST /oauth/par again to obtain a fresh request_uri"
                        .into(),
                )
            })?;
            let record: ParRecord = serde_json::from_str(&raw_record)
                .map_err(|_| OidcError::ServerError("corrupted PAR record in cache".into()))?;

            if record.expires_at <= now {
                let _ = self.cache.delete(&par_key).await;
                return Err(OidcError::InvalidRequest(
                    "request_uri is invalid or expired; hint: PAR request_uri values are single-use and short-lived — call POST /oauth/par again to obtain a fresh request_uri"
                        .into(),
                ));
            }
            if record.client_id != client.client_id.as_str() {
                return Err(OidcError::InvalidRequest(
                    "request_uri does not belong to client_id; hint: use the same client_id on GET /oauth/authorize that authenticated the POST /oauth/par request"
                        .into(),
                ));
            }

            par_key_to_consume = Some(par_key);
            AuthorizeRequest {
                response_type: record.response_type,
                client_id: record.client_id,
                redirect_uri: record.redirect_uri,
                scope: record.scope,
                state: record.state,
                nonce: record.nonce,
                code_challenge: Some(record.code_challenge),
                code_challenge_method: Some(record.code_challenge_method),
                prompt: record.prompt,
                max_age: record.max_age,
                max_age_malformed: false,
                acr_values: record.acr_values,
                resource: record.resource,
                request_uri: None,
                has_extra_par_params: false,
                require_consent: req.require_consent,
            }
        } else {
            if cfg.require_pushed_authorization_requests
                || client.require_pushed_authorization_requests
            {
                return Err(OidcError::InvalidRequest(
                    "pushed authorization request (PAR) is required; hint: submit authorization parameters via POST /oauth/par first, then redirect to GET /oauth/authorize with client_id and the returned request_uri"
                        .into(),
                ));
            }
            req
        };

        // Exact redirect_uri match BEFORE any redirectable error response.
        let redirect_url = match_exact_oauth_redirect_uri(
            &req.redirect_uri,
            &client.redirect_uris,
            "redirect_uri",
        )?;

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
                "PKCE code_challenge is required; hint: generate a 43-128 character code_verifier and send code_challenge=BASE64URL(SHA256(code_verifier)) with code_challenge_method=S256"
                    .into(),
            )));
        };
        if req.code_challenge_method.as_deref() != Some("S256") {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "PKCE code_challenge_method must be S256; hint: plain PKCE is not supported — compute code_challenge=BASE64URL(SHA256(code_verifier)) and set code_challenge_method=S256"
                    .into(),
            )));
        }
        if !is_valid_pkce_s256_challenge(code_challenge) {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "PKCE code_challenge is malformed; hint: send a 43-character unpadded base64url-encoded SHA-256 digest of your code_verifier"
                    .into(),
            )));
        }

        let scopes = match parse_and_validate_scopes(&req.scope, &client.allowed_scopes, true) {
            Ok(s) => s,
            Err(err) => return Ok(error_redirect(&err)),
        };

        let validated_resource = match validate_and_authorize_resource(
            req.resource.as_deref(),
            &client.allowed_resources,
        ) {
            Ok(r) => r,
            Err(err) => return Ok(error_redirect(&err)),
        };

        if req.max_age_malformed {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "max_age must be a non-negative integer".into(),
            )));
        }
        if let Some(ref raw_acr) = req.acr_values
            && (raw_acr.len() > 512 || raw_acr.bytes().any(|b| b.is_ascii_control()))
        {
            return Ok(error_redirect(&OidcError::InvalidRequest(
                "acr_values is malformed".into(),
            )));
        }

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

        let Some((
            user,
            sso_session_id,
            auth_time,
            session_acr,
            step_up_at,
            amr,
            impersonated_by,
            session_expires_at,
        )) = authenticated_user
        else {
            if prompt_none {
                self.consume_par_if_present(
                    par_key_to_consume.as_deref(),
                    client.client_id.as_str(),
                    now,
                )
                .await?;
                return Ok(error_redirect(&OidcError::LoginRequired(
                    "authentication required".into(),
                )));
            }
            return Ok(AuthorizeOutcome::LoginRequired);
        };

        // OIDC Core 1.0 §3.1.2.1: enforce effective `max_age` and `acr_values`.
        // `client.default_max_age_secs` acts as an enforceable ceiling: `req.max_age` may tighten
        // it (smaller value) but can never relax or bypass the client's configured policy.
        let effective_max_age = match (req.max_age, client.default_max_age_secs) {
            (Some(req_max), Some(default_max)) => Some(req_max.min(default_max)),
            (Some(req_max), None) => Some(req_max),
            (None, Some(default_max)) => Some(default_max),
            (None, None) => None,
        };
        let required_aal =
            parse_requested_acr(req.acr_values.as_deref(), &client.default_acr_values);
        let session_aal =
            AuthAssuranceLevel::from_str(&session_acr).unwrap_or(AuthAssuranceLevel::Aal1);

        let stale = match effective_max_age {
            None => false,
            Some(0) => {
                // `max_age=0` ALWAYS requires a freshly completed step-up authentication.
                // A normal initial login has `step_up_at = None` and triggers step-up; once
                // completed, the immediate redirect back to `/oauth/authorize` is accepted
                // within a tight 60-second window.
                !step_up_at.is_some_and(|t| {
                    let elapsed = (now - t).whole_seconds();
                    (0..=60).contains(&elapsed)
                })
            }
            Some(max_secs) => {
                let elapsed = (now - auth_time).whole_seconds();
                elapsed > i64::try_from(max_secs).unwrap_or(i64::MAX)
            }
        };
        let insufficient_acr = required_aal.is_some_and(|req_aal| !session_aal.satisfies(req_aal));

        if stale || insufficient_acr {
            if prompt_none {
                self.consume_par_if_present(
                    par_key_to_consume.as_deref(),
                    client.client_id.as_str(),
                    now,
                )
                .await?;
                if stale && !insufficient_acr {
                    return Ok(error_redirect(&OidcError::LoginRequired(
                        "fresh authentication required".into(),
                    )));
                }
                if insufficient_acr {
                    return Ok(error_redirect(&OidcError::UnmetAuthenticationRequirements(
                        "authentication assurance level requirements not met".into(),
                    )));
                }
                return Ok(error_redirect(&OidcError::LoginRequired(
                    "fresh authentication required".into(),
                )));
            }
            return Ok(AuthorizeOutcome::StepUpRequired {
                required_acr: required_aal.map(|aal| aal.as_str().to_owned()),
                max_age: effective_max_age,
            });
        }

        // Atomically consume the PAR entry via GETDEL before proceeding to policy/consent/code issuance.
        // Under concurrent requests with the same request_uri, only one caller succeeds.
        self.consume_par_if_present(
            par_key_to_consume.as_deref(),
            client.client_id.as_str(),
            now,
        )
        .await?;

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

        if req.require_consent || prompt_consent || client.dynamically_registered {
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
                resource: validated_resource,
                code_challenge: code_challenge.to_owned(),
                nonce: req.nonce,
                state: req.state,
                auth_time,
                acr: Some(session_acr),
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
                validated_resource,
                code_challenge,
                req.nonce,
                req.state.as_deref(),
                auth_time,
                Some(session_acr),
                amr,
                impersonated_by,
                impersonation_expires_at,
                now,
            )
            .await?;
        Ok(AuthorizeOutcome::Redirect(target))
    }

    async fn consume_par_if_present(
        &self,
        par_key: Option<&str>,
        expected_client_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), OidcError> {
        let Some(key) = par_key else {
            return Ok(());
        };
        let raw = self.cache.get_del(key).await?.ok_or_else(|| {
            OidcError::InvalidRequest(
                "request_uri is invalid or expired; hint: PAR request_uri values are single-use and short-lived — call POST /oauth/par again to obtain a fresh request_uri"
                    .into(),
            )
        })?;
        let record: ParRecord = serde_json::from_str(&raw)
            .map_err(|_| OidcError::ServerError("corrupted PAR record in cache".into()))?;
        if record.expires_at <= now || record.client_id != expected_client_id {
            return Err(OidcError::InvalidRequest(
                "request_uri is invalid or expired; hint: PAR request_uri values are single-use and short-lived — call POST /oauth/par again to obtain a fresh request_uri"
                    .into(),
            ));
        }
        Ok(())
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

    /// Atomically resolves (`GETDEL`) a pending consent challenge for `user_id` and `session_id`,
    /// re-validating client registration, `redirect_uri`, and `allowed_scopes` before returning the
    /// redirect URL with either an authorization `code` or `error=access_denied`.
    pub async fn resolve_consent_challenge(
        &self,
        cfg: &OidcConfig,
        challenge_token: &SecretString,
        user_id: UserId,
        session_id: SessionId,
        decision: ConsentDecision,
        ctx: &RequestContext,
    ) -> Result<String, OidcError> {
        let token = challenge_token.expose_secret().trim();
        if token.is_empty() {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }
        let challenge_key = format!("{CONSENT_CHALLENGE_KEY_PREFIX}{}", sha256_hex(token));

        // Verify ownership and session binding before atomic GETDEL so another user/session cannot invalidate the challenge.
        let Some(peek_raw) = self.cache.get(&challenge_key).await? else {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        };
        let peek: ConsentChallengeRecord = serde_json::from_str(&peek_raw)
            .map_err(|_| OidcError::ServerError("corrupted consent challenge payload".into()))?;
        let now = self.clock.now();
        if peek.user_id != user_id
            || peek.session_id.is_some_and(|sid| sid != session_id)
            || peek.expires_at <= now
        {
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
        if record.user_id != user_id
            || record.session_id.is_some_and(|sid| sid != session_id)
            || record.expires_at <= now
        {
            return Err(OidcError::InvalidRequest(
                "consent challenge is invalid or expired".into(),
            ));
        }

        // Reload client and re-verify exact redirect_uri & allowed_scopes so revocations during the
        // consent window take effect immediately.
        let client_id = ClientId::new(&record.client_id)
            .map_err(|_| OidcError::ServerError("stored consent client_id is invalid".into()))?;
        let client = {
            let mut tx = self.storage.begin().await?;
            let client = tx.find_oauth_client(&client_id).await?;
            tx.commit().await?;
            client.ok_or_else(|| {
                OidcError::InvalidRequest("consent client no longer exists".into())
            })?
        };
        let redirect_url = match_exact_oauth_redirect_uri(
            &record.redirect_uri,
            &client.redirect_uris,
            "redirect_uri",
        )
        .map_err(|_| {
            OidcError::InvalidRequest("consent redirect_uri is no longer registered".into())
        })?;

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
                if !record
                    .scopes
                    .iter()
                    .all(|scope| client.allowed_scopes.iter().any(|allowed| allowed == scope))
                {
                    let mut params: Vec<(&str, &str)> = vec![
                        ("error", "invalid_scope"),
                        (
                            "error_description",
                            "requested scope is no longer permitted",
                        ),
                    ];
                    if let Some(ref st) = record.state {
                        params.push(("state", st.as_str()));
                    }
                    return Ok(append_query_params(&redirect_url, &params));
                }

                let policy_decision = self
                    .auth_policy
                    .evaluate(&AuthPolicyContext {
                        user_id: record.user_id,
                        client_id,
                        scopes: record.scopes.clone(),
                        ip_address: ctx.ip_address.clone(),
                        user_agent: ctx.user_agent.clone(),
                        action: AuthPolicyAction::Authorize,
                    })
                    .await?;
                if let AuthPolicyDecision::Deny { reason } = policy_decision {
                    let mut params: Vec<(&str, &str)> = vec![
                        ("error", "access_denied"),
                        ("error_description", reason.as_str()),
                    ];
                    if let Some(ref st) = record.state {
                        params.push(("state", st.as_str()));
                    }
                    return Ok(append_query_params(&redirect_url, &params));
                }

                self.issue_authorization_code(
                    cfg,
                    record.user_id,
                    record.session_id,
                    &record.client_id,
                    &record.redirect_uri,
                    &redirect_url,
                    record.scopes,
                    record.resource,
                    &record.code_challenge,
                    record.nonce,
                    record.state.as_deref(),
                    record.auth_time,
                    record.acr,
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
        resource: Option<String>,
        code_challenge: &str,
        nonce: Option<String>,
        state: Option<&str>,
        auth_time: OffsetDateTime,
        acr: Option<String>,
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
            resource,
            code_challenge: code_challenge.to_owned(),
            nonce,
            auth_time,
            acr,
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
}
