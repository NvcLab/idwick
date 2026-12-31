//! High-level OIDC Authorization Code + PKCE (`S256`) and optional PAR `AuthFlow` helper.

use std::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use url::Url;

use crate::client::{IdwickClient, build_authorize_url_with_request_uri};
use crate::error::IdwickError;
use crate::models::{
    AuthorizeUrlOptions, IdTokenVerifyOptions, IdwickClaims, ParClientAuthMethod, ParRequest,
    TokenExchangeRequest, TokenResponse,
};
use crate::pkce::generate_pkce;

/// Options for [`AuthFlow::start_login`].
#[derive(Debug, Clone, Default)]
pub struct StartLoginOptions {
    pub scopes: Option<Vec<String>>,
    pub prompt: Option<String>,
    pub acr_values: Option<Vec<String>>,
    pub max_age: Option<u64>,
    pub resource: Option<String>,
    pub use_par: Option<bool>,
}

/// Ephemeral login parameters produced by [`AuthFlow::start_login`].
#[derive(Clone)]
pub struct StartLoginResult {
    pub authorization_url: Url,
    pub state: String,
    pub nonce: String,
    pub code_verifier: SecretString,
    pub resource: Option<String>,
    pub request_uri: Option<String>,
    pub expires_in: Option<u64>,
}

impl fmt::Debug for StartLoginResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartLoginResult")
            .field("authorization_url", &self.authorization_url.as_str())
            .field("state", &self.state)
            .field("nonce", &self.nonce)
            .field("code_verifier", &"[REDACTED]")
            .field("resource", &self.resource)
            .field("request_uri", &self.request_uri)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Parameters for [`AuthFlow::handle_callback`].
#[derive(Clone)]
pub struct CallbackRequest {
    /// Full callback URL (alternative to passing `code` + `state`).
    pub callback_url: Option<String>,
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub expected_state: String,
    pub code_verifier: SecretString,
    pub expected_nonce: Option<String>,
    pub resource: Option<String>,
    /// Verify returned `id_token` when present (default: `true`).
    pub verify_id_token: bool,
    /// Verify returned `access_token` (default: `false`).
    pub verify_access_token: bool,
}

impl CallbackRequest {
    /// Creates a callback request from a full redirect callback URL.
    #[must_use]
    pub fn from_callback_url(
        callback_url: impl Into<String>,
        expected_state: impl Into<String>,
        code_verifier: SecretString,
    ) -> Self {
        Self {
            callback_url: Some(callback_url.into()),
            code: None,
            state: None,
            error: None,
            error_description: None,
            expected_state: expected_state.into(),
            code_verifier,
            expected_nonce: None,
            resource: None,
            verify_id_token: true,
            verify_access_token: false,
        }
    }
}

impl fmt::Debug for CallbackRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackRequest")
            .field(
                "callback_url",
                &self.callback_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expected_state", &self.expected_state)
            .field("code_verifier", &"[REDACTED]")
            .field("verify_id_token", &self.verify_id_token)
            .field("verify_access_token", &self.verify_access_token)
            .finish()
    }
}

/// Result returned by [`AuthFlow::handle_callback`].
#[derive(Debug, Clone)]
pub struct AuthFlowResult {
    pub tokens: TokenResponse,
    pub id_token_claims: Option<IdwickClaims>,
    pub access_token_claims: Option<IdwickClaims>,
}

/// High-level OIDC Authorization Code + PKCE (`S256`) flow helper with optional PAR and RFC 8707
/// `resource` support.
#[derive(Debug, Clone)]
pub struct AuthFlow {
    client: IdwickClient,
    redirect_uri: String,
    default_scopes: Vec<String>,
    default_resource: Option<String>,
    default_use_par: bool,
    par_auth_method: ParClientAuthMethod,
}

impl AuthFlow {
    /// Creates a new [`AuthFlow`] wrapping an [`IdwickClient`].
    pub fn new(client: IdwickClient, redirect_uri: impl Into<String>) -> Result<Self, IdwickError> {
        let redirect = redirect_uri.into().trim().to_owned();
        if redirect.is_empty() {
            return Err(IdwickError::Config(
                "redirect_uri must not be empty".to_owned(),
            ));
        }
        if client.client_id().is_none() {
            return Err(IdwickError::MissingCredential("client_id"));
        }
        Ok(Self {
            client,
            redirect_uri: redirect,
            default_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            default_resource: None,
            default_use_par: false,
            par_auth_method: ParClientAuthMethod::ClientSecretBasic,
        })
    }

    /// Sets default OAuth2 scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: Vec<String>) -> Self {
        self.default_scopes = scopes;
        self
    }

    /// Sets default RFC 8707 `resource` URI.
    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        let cleaned = resource.into().trim().to_owned();
        if !cleaned.is_empty() {
            self.default_resource = Some(cleaned);
        }
        self
    }

    /// Enables RFC 9126 Pushed Authorization Requests (`POST /oauth/par`) by default.
    #[must_use]
    pub const fn with_par(mut self, use_par: bool) -> Self {
        self.default_use_par = use_par;
        self
    }

    /// Starts a login flow: generates PKCE `S256`, `state`, and `nonce`, optionally pushes via
    /// PAR, and returns the redirect URL plus ephemeral session state.
    pub async fn start_login(
        &self,
        options: &StartLoginOptions,
    ) -> Result<StartLoginResult, IdwickError> {
        let discovery = self.client.discover().await?;
        let pkce = generate_pkce()?;
        let state = generate_random_urlsafe(32)?;
        let nonce = generate_random_urlsafe(32)?;

        let scopes = options
            .scopes
            .clone()
            .unwrap_or_else(|| self.default_scopes.clone());
        let resource = options
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| self.default_resource.clone());
        let use_par = options.use_par.unwrap_or(self.default_use_par);

        if use_par {
            let par = self
                .client
                .push_authorization_request(&ParRequest {
                    redirect_uri: self.redirect_uri.clone(),
                    scopes,
                    code_challenge: pkce.code_challenge,
                    state: Some(state.clone()),
                    nonce: Some(nonce.clone()),
                    prompt: options.prompt.clone(),
                    acr_values: options.acr_values.clone(),
                    max_age: options.max_age,
                    resource: resource.clone(),
                    auth_method: self.par_auth_method,
                })
                .await?;
            let client_id = self
                .client
                .client_id()
                .ok_or(IdwickError::MissingCredential("client_id"))?;
            let authorization_url = build_authorize_url_with_request_uri(
                &discovery.authorization_endpoint,
                client_id,
                &par.request_uri,
            )?;
            return Ok(StartLoginResult {
                authorization_url,
                state,
                nonce,
                code_verifier: pkce.code_verifier,
                resource,
                request_uri: Some(par.request_uri),
                expires_in: Some(par.expires_in),
            });
        }

        let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let authorization_url = self.client.build_authorization_url_with_options(
            &self.redirect_uri,
            &scope_refs,
            &state,
            &pkce,
            Some(&nonce),
            &AuthorizeUrlOptions {
                prompt: options.prompt.clone(),
                acr_values: options.acr_values.clone(),
                max_age: options.max_age,
                resource: resource.clone(),
            },
        )?;

        Ok(StartLoginResult {
            authorization_url,
            state,
            nonce,
            code_verifier: pkce.code_verifier,
            resource,
            request_uri: None,
            expires_in: None,
        })
    }

    /// Validates callback `state`, exchanges the authorization `code` + PKCE verifier, and
    /// verifies returned ID/access tokens.
    pub async fn handle_callback(
        &self,
        req: &CallbackRequest,
    ) -> Result<AuthFlowResult, IdwickError> {
        let mut code = req.code.clone();
        let mut state = req.state.clone();
        let mut error = req.error.clone();
        let mut error_description = req.error_description.clone();

        if let Some(raw_url) = &req.callback_url {
            let parsed = Url::parse(raw_url)
                .map_err(|err| IdwickError::Config(format!("invalid callback_url: {err}")))?;
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "code" if code.is_none() => code = Some(v.into_owned()),
                    "state" if state.is_none() => state = Some(v.into_owned()),
                    "error" if error.is_none() => error = Some(v.into_owned()),
                    "error_description" if error_description.is_none() => {
                        error_description = Some(v.into_owned());
                    }
                    _ => {}
                }
            }
        }

        if let Some(err_code) = error {
            return Err(IdwickError::Api {
                status: 400,
                code: Some(err_code.clone()),
                message: error_description.unwrap_or(err_code),
            });
        }

        let Some(received_state) = state.as_deref() else {
            return Err(IdwickError::MalformedToken(
                "OAuth2 callback is missing state parameter".to_owned(),
            ));
        };
        if req.expected_state.is_empty()
            || verify_slices_are_equal(received_state.as_bytes(), req.expected_state.as_bytes())
                .is_err()
        {
            return Err(IdwickError::MalformedToken(
                "OAuth2 callback state mismatch".to_owned(),
            ));
        }

        let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
            return Err(IdwickError::MalformedToken(
                "OAuth2 callback is missing authorization code".to_owned(),
            ));
        };

        let resource = req
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| self.default_resource.clone());

        let tokens = self
            .client
            .exchange_code(&TokenExchangeRequest {
                code: auth_code,
                redirect_uri: self.redirect_uri.clone(),
                code_verifier: Some(req.code_verifier.clone()),
                resource: resource.clone(),
            })
            .await?;

        let id_token_claims = if req.verify_id_token
            && let Some(id_token) = &tokens.id_token
        {
            use secrecy::ExposeSecret;
            Some(
                self.client
                    .verify_id_token_with_options(
                        id_token.expose_secret(),
                        &IdTokenVerifyOptions {
                            expected_nonce: req.expected_nonce.as_deref(),
                            authorized_party: self.client.client_id(),
                            max_age_secs: None,
                            required_acr_values: None,
                        },
                    )
                    .await?,
            )
        } else {
            None
        };

        let access_token_claims = if req.verify_access_token {
            use secrecy::ExposeSecret;
            if let Some(res) = resource.as_deref() {
                Some(
                    self.client
                        .verify_access_token_for_resource(tokens.access_token.expose_secret(), res)
                        .await?,
                )
            } else {
                Some(
                    self.client
                        .verify_access_token(tokens.access_token.expose_secret())
                        .await?,
                )
            }
        } else {
            None
        };

        Ok(AuthFlowResult {
            tokens,
            id_token_claims,
            access_token_claims,
        })
    }
}

fn generate_random_urlsafe(byte_len: usize) -> Result<String, IdwickError> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; byte_len];
    rng.fill(&mut buf).map_err(|_| IdwickError::CryptoRng)?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}
