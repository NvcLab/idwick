use idwick_core::CoreError;
use thiserror::Error;

/// Standardized OAuth2 / OIDC error codes and descriptions (RFC 6749 §5.2 / §4.1.2.1).
#[derive(Debug, Error)]
pub enum OidcError {
    #[error("invalid_request: {0}")]
    InvalidRequest(String),

    #[error("unauthorized_client: {0}")]
    UnauthorizedClient(String),

    #[error("access_denied: {0}")]
    AccessDenied(String),

    #[error("unsupported_response_type: {0}")]
    UnsupportedResponseType(String),

    #[error("invalid_scope: {0}")]
    InvalidScope(String),

    #[error("invalid_target: {0}")]
    InvalidTarget(String),

    #[error("invalid_client: {0}")]
    InvalidClient(String),

    #[error("invalid_grant: {0}")]
    InvalidGrant(String),

    #[error("unsupported_grant_type: {0}")]
    UnsupportedGrantType(String),

    #[error("invalid_token: {0}")]
    InvalidToken(String),

    #[error("login_required: {0}")]
    LoginRequired(String),

    #[error("consent_required: {0}")]
    ConsentRequired(String),

    #[error("unmet_authentication_requirements: {0}")]
    UnmetAuthenticationRequirements(String),

    #[error("authorization_pending: {0}")]
    AuthorizationPending(String),

    #[error("slow_down: {0}")]
    SlowDown(String),

    #[error("expired_token: {0}")]
    ExpiredToken(String),

    #[error("server_error: {0}")]
    ServerError(String),
}

impl OidcError {
    /// Returns the RFC 6749 / OIDC machine-readable `error` code.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::UnauthorizedClient(_) => "unauthorized_client",
            Self::AccessDenied(_) => "access_denied",
            Self::UnsupportedResponseType(_) => "unsupported_response_type",
            Self::InvalidScope(_) => "invalid_scope",
            Self::InvalidTarget(_) => "invalid_target",
            Self::InvalidClient(_) => "invalid_client",
            Self::InvalidGrant(_) => "invalid_grant",
            Self::UnsupportedGrantType(_) => "unsupported_grant_type",
            Self::InvalidToken(_) => "invalid_token",
            Self::LoginRequired(_) => "login_required",
            Self::ConsentRequired(_) => "consent_required",
            Self::UnmetAuthenticationRequirements(_) => "unmet_authentication_requirements",
            Self::AuthorizationPending(_) => "authorization_pending",
            Self::SlowDown(_) => "slow_down",
            Self::ExpiredToken(_) => "expired_token",
            Self::ServerError(_) => "server_error",
        }
    }

    /// Returns a safe client-facing `error_description` (never containing secrets or raw SQL errors).
    #[must_use]
    pub fn error_description(&self) -> &str {
        match self {
            Self::InvalidRequest(msg)
            | Self::UnauthorizedClient(msg)
            | Self::AccessDenied(msg)
            | Self::UnsupportedResponseType(msg)
            | Self::InvalidScope(msg)
            | Self::InvalidTarget(msg)
            | Self::InvalidClient(msg)
            | Self::InvalidGrant(msg)
            | Self::UnsupportedGrantType(msg)
            | Self::InvalidToken(msg)
            | Self::LoginRequired(msg)
            | Self::ConsentRequired(msg)
            | Self::UnmetAuthenticationRequirements(msg)
            | Self::AuthorizationPending(msg)
            | Self::SlowDown(msg)
            | Self::ExpiredToken(msg) => msg.as_str(),
            Self::ServerError(_) => "internal server error",
        }
    }
}

impl From<CoreError> for OidcError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Unauthorized(msg) => Self::InvalidToken(msg),
            CoreError::Forbidden(msg) => Self::AccessDenied(msg),
            CoreError::InvalidInput(msg) => Self::InvalidRequest(msg),
            CoreError::NotFound(msg) => Self::InvalidGrant(msg),
            CoreError::Conflict(msg) => Self::InvalidRequest(msg),
            CoreError::Storage(msg)
            | CoreError::Cache(msg)
            | CoreError::Crypto(msg)
            | CoreError::Internal(msg) => Self::ServerError(msg),
        }
    }
}
