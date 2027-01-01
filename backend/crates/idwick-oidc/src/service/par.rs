use std::time::Duration as StdDuration;

use idwick_core::domain::GRANT_AUTHORIZATION_CODE;
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::{generate_opaque_token, is_valid_pkce_s256_challenge, sha256_hex};

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::validation::{
    match_exact_oauth_redirect_uri, parse_and_validate_scopes, validate_and_authorize_resource,
};

use super::{
    ClientAuth, OidcService, PAR_KEY_PREFIX, PAR_REQUEST_URI_PREFIX, ParRecord, ParRequest,
    ParResponse,
};

const MAX_PAR_STATE_LEN: usize = 1024;
const MAX_PAR_NONCE_LEN: usize = 1024;
const MAX_PAR_PROMPT_LEN: usize = 128;

impl OidcService {
    /// Handles `POST /oauth/par` (RFC 9126 Pushed Authorization Requests).
    ///
    /// Authenticates the client, validates every authorization parameter up front before
    /// issuing a `request_uri`, and stores the validated payload in `CacheStore` under
    /// `par:<sha256(opaque)>` bound strictly to the authenticated `client_id`.
    pub async fn push_authorization_request(
        &self,
        cfg: &OidcConfig,
        auth: &ClientAuth,
        req: ParRequest,
    ) -> Result<ParResponse, OidcError> {
        let client = self.authenticate_client(auth).await?;

        // RFC 9126 §2.1: The `request_uri` parameter MUST NOT be provided in a PAR request.
        if req.request_uri.is_some() {
            return Err(OidcError::InvalidRequest(
                "request_uri parameter is not allowed in pushed authorization requests".into(),
            ));
        }

        if !client
            .allowed_grants
            .iter()
            .any(|g| g == GRANT_AUTHORIZATION_CODE)
        {
            return Err(OidcError::UnauthorizedClient(
                "client is not authorized for authorization_code grant".into(),
            ));
        }

        // Strict exact redirect_uri match before issuing any request_uri.
        let _ = match_exact_oauth_redirect_uri(
            &req.redirect_uri,
            &client.redirect_uris,
            "redirect_uri",
        )?;

        if req.response_type != "code" {
            return Err(OidcError::UnsupportedResponseType(
                "only response_type=code is supported".into(),
            ));
        }

        let code_challenge = req.code_challenge.as_deref().ok_or_else(|| {
            OidcError::InvalidRequest(
                "PKCE code_challenge is required; hint: generate a 43-128 character code_verifier and send code_challenge=BASE64URL(SHA256(code_verifier)) with code_challenge_method=S256"
                    .into(),
            )
        })?;
        if req.code_challenge_method.as_deref() != Some("S256") {
            return Err(OidcError::InvalidRequest(
                "PKCE code_challenge_method must be S256; hint: plain PKCE is not supported — compute code_challenge=BASE64URL(SHA256(code_verifier)) and set code_challenge_method=S256"
                    .into(),
            ));
        }
        if !is_valid_pkce_s256_challenge(code_challenge) {
            return Err(OidcError::InvalidRequest(
                "PKCE code_challenge is malformed; hint: send a 43-character unpadded base64url-encoded SHA-256 digest of your code_verifier"
                    .into(),
            ));
        }

        let _ = parse_and_validate_scopes(&req.scope, &client.allowed_scopes, true)?;
        let validated_resource =
            validate_and_authorize_resource(req.resource.as_deref(), &client.allowed_resources)?;

        if req.max_age_malformed {
            return Err(OidcError::InvalidRequest(
                "max_age must be a non-negative integer".into(),
            ));
        }
        if let Some(ref raw_acr) = req.acr_values
            && (raw_acr.len() > 512 || raw_acr.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(OidcError::InvalidRequest("acr_values is malformed".into()));
        }
        if let Some(ref raw_state) = req.state
            && (raw_state.len() > MAX_PAR_STATE_LEN
                || raw_state.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(OidcError::InvalidRequest(
                "state exceeds maximum length or contains control characters".into(),
            ));
        }
        if let Some(ref raw_nonce) = req.nonce
            && (raw_nonce.len() > MAX_PAR_NONCE_LEN
                || raw_nonce.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(OidcError::InvalidRequest(
                "nonce exceeds maximum length or contains control characters".into(),
            ));
        }
        if let Some(ref raw_prompt) = req.prompt
            && (raw_prompt.len() > MAX_PAR_PROMPT_LEN
                || raw_prompt.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(OidcError::InvalidRequest("prompt is malformed".into()));
        }

        let prompt_tokens: Vec<&str> = req
            .prompt
            .as_deref()
            .map(|p| p.split_whitespace().collect())
            .unwrap_or_default();
        if prompt_tokens.contains(&"none") && prompt_tokens.len() > 1 {
            return Err(OidcError::InvalidRequest(
                "prompt=none cannot be combined with other prompt values".into(),
            ));
        }

        let opaque = generate_opaque_token(32)?;
        let request_uri = format!("{PAR_REQUEST_URI_PREFIX}{}", opaque.expose_secret());
        let par_key = format!("{PAR_KEY_PREFIX}{}", sha256_hex(opaque.expose_secret()));
        let now = self.clock.now();
        let ttl_secs = u64::try_from(cfg.par_ttl.whole_seconds())
            .map_err(|_| OidcError::ServerError("invalid PAR TTL configuration".into()))?;

        let record = ParRecord {
            client_id: client.client_id.as_str().to_owned(),
            response_type: req.response_type,
            redirect_uri: req.redirect_uri,
            scope: req.scope,
            state: req.state,
            nonce: req.nonce,
            code_challenge: code_challenge.to_owned(),
            code_challenge_method: "S256".to_owned(),
            prompt: req.prompt,
            max_age: req.max_age,
            acr_values: req.acr_values,
            resource: validated_resource,
            expires_at: now + cfg.par_ttl,
        };
        let payload = serde_json::to_string(&record)
            .map_err(|_| OidcError::ServerError("failed to serialize PAR payload".into()))?;

        self.cache
            .set_ex(&par_key, &payload, StdDuration::from_secs(ttl_secs))
            .await?;

        Ok(ParResponse {
            request_uri,
            expires_in: cfg.par_ttl.whole_seconds(),
        })
    }
}
