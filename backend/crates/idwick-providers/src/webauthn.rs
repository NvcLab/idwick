//! WebAuthn / Passkeys (FIDO2) Relying Party adapter built on `webauthn-rs`.

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_core::CoreError;
use idwick_core::ids::UserId;
use idwick_core::ports::{IdentityProvider, ProviderKind};
use url::Url;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, CredentialID, DiscoverableAuthentication,
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn, WebauthnBuilder,
    WebauthnError,
};

pub use webauthn_rs::prelude::{
    AuthenticationResult as WebAuthnAuthenticationResult,
    CreationChallengeResponse as WebAuthnCreationChallengeResponse,
    CredentialID as WebAuthnCredentialId,
    DiscoverableAuthentication as WebAuthnDiscoverableAuthentication, Passkey as WebAuthnPasskey,
    PasskeyAuthentication as WebAuthnPasskeyAuthentication,
    PasskeyRegistration as WebAuthnPasskeyRegistration,
    PublicKeyCredential as WebAuthnPublicKeyCredential,
    RegisterPublicKeyCredential as WebAuthnRegisterPublicKeyCredential,
    RequestChallengeResponse as WebAuthnRequestChallengeResponse,
};

/// Relying Party configuration for `WebAuthnProvider`.
#[derive(Debug, Clone)]
pub struct WebAuthnConfig {
    pub rp_id: String,
    pub rp_origin: Url,
    pub rp_name: String,
}

/// Non-secret metadata extracted from a verified `Passkey` for persistence and UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyMetadata {
    pub external_id: String,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// Production WebAuthn / Passkeys Relying Party adapter wrapping `webauthn_rs::Webauthn`.
#[derive(Debug)]
pub struct WebAuthnProvider {
    webauthn: Webauthn,
}

impl WebAuthnProvider {
    /// Initializes a validated `WebAuthnProvider` using `webauthn_rs::WebauthnBuilder`.
    pub fn new(config: WebAuthnConfig) -> Result<Self, CoreError> {
        let rp_id = config.rp_id.trim();
        let rp_name = config.rp_name.trim();
        if rp_id.is_empty() {
            return Err(CoreError::InvalidInput(
                "webauthn rp_id must not be empty".into(),
            ));
        }
        if rp_name.is_empty() {
            return Err(CoreError::InvalidInput(
                "webauthn rp_name must not be empty".into(),
            ));
        }

        let builder = WebauthnBuilder::new(rp_id, &config.rp_origin)
            .map_err(|err| map_webauthn_config_error(&err))?
            .rp_name(rp_name);
        let webauthn = builder
            .build()
            .map_err(|err| map_webauthn_config_error(&err))?;

        Ok(Self { webauthn })
    }

    /// Starts resident/discoverable Passkey registration for an authenticated user.
    pub fn start_passkey_registration(
        &self,
        user_id: UserId,
        user_name: &str,
        user_display_name: &str,
        exclude_credentials: Option<Vec<CredentialID>>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), CoreError> {
        self.webauthn
            .start_passkey_registration(
                user_id.as_uuid(),
                user_name,
                user_display_name,
                exclude_credentials,
            )
            .map_err(|err| map_webauthn_runtime_error(&err))
    }

    /// Verifies attestation from the authenticator and returns the new `Passkey`.
    pub fn finish_passkey_registration(
        &self,
        reg: &RegisterPublicKeyCredential,
        state: &PasskeyRegistration,
    ) -> Result<Passkey, CoreError> {
        self.webauthn
            .finish_passkey_registration(reg, state)
            .map_err(|err| map_webauthn_runtime_error(&err))
    }

    /// Starts passwordless discoverable / Conditional UI authentication.
    pub fn start_discoverable_authentication(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), CoreError> {
        self.webauthn
            .start_discoverable_authentication()
            .map_err(|err| map_webauthn_runtime_error(&err))
    }

    /// Extracts `(UserId, encoded_external_id)` from a discoverable assertion prior to lookup.
    pub fn identify_discoverable_authentication(
        &self,
        cred: &PublicKeyCredential,
    ) -> Result<(UserId, String), CoreError> {
        let (user_uuid, raw_cred_id) = self
            .webauthn
            .identify_discoverable_authentication(cred)
            .map_err(|err| map_webauthn_runtime_error(&err))?;
        Ok((
            UserId::from_uuid(user_uuid),
            encode_credential_id(raw_cred_id),
        ))
    }

    /// Completes discoverable authentication, validates sign counter / clone invariants,
    /// and updates the stored `Passkey` in-place.
    pub fn finish_discoverable_authentication(
        &self,
        cred: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        passkey: &mut Passkey,
    ) -> Result<AuthenticationResult, CoreError> {
        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(cred, state, &*passkey)
            .map_err(|err| map_webauthn_runtime_error(&err))?;

        verify_and_apply_auth_result(passkey, &result)?;
        Ok(result)
    }

    /// Starts user-identified (username-hinted) passkey authentication.
    pub fn start_passkey_authentication(
        &self,
        passkeys: &[Passkey],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication), CoreError> {
        self.webauthn
            .start_passkey_authentication(passkeys)
            .map_err(|err| map_webauthn_runtime_error(&err))
    }

    /// Completes user-identified passkey authentication, validates sign counter / clone invariants,
    /// and updates the stored `Passkey` in-place.
    pub fn finish_passkey_authentication(
        &self,
        cred: &PublicKeyCredential,
        state: &PasskeyAuthentication,
        passkey: &mut Passkey,
    ) -> Result<AuthenticationResult, CoreError> {
        let result = self
            .webauthn
            .finish_passkey_authentication(cred, state)
            .map_err(|err| map_webauthn_runtime_error(&err))?;

        verify_and_apply_auth_result(passkey, &result)?;
        Ok(result)
    }
}

/// Encodes raw WebAuthn credential ID bytes into canonical URL-safe Base64 without padding.
#[must_use]
pub fn encode_credential_id(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// Decodes a canonical URL-safe Base64 credential ID into a `webauthn_rs::prelude::CredentialID`.
pub fn decode_credential_id(encoded: &str) -> Result<CredentialID, CoreError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CoreError::InvalidInput("invalid encoded passkey credential id".into()))?;
    Ok(CredentialID::from(bytes))
}

/// Serializes a `Passkey` into JSON bytes suitable for `user_credentials.secret_data`.
pub fn serialize_passkey(passkey: &Passkey) -> Result<Vec<u8>, CoreError> {
    serde_json::to_vec(passkey)
        .map_err(|_| CoreError::Internal("failed to serialize passkey credential".into()))
}

/// Deserializes a `Passkey` from `user_credentials.secret_data`.
pub fn deserialize_passkey(bytes: &[u8]) -> Result<Passkey, CoreError> {
    serde_json::from_slice(bytes)
        .map_err(|_| CoreError::Internal("stored passkey credential is corrupted".into()))
}

/// Extracts non-secret metadata (external ID, transports, backup flags) from a `Passkey`.
#[must_use]
pub fn extract_passkey_metadata(passkey: &Passkey) -> PasskeyMetadata {
    let external_id = encode_credential_id(passkey.cred_id().as_ref());
    let val = serde_json::to_value(passkey).ok();
    let cred = val.as_ref().and_then(|v| v.get("cred"));

    let transports = cred
        .and_then(|c| c.get("transports"))
        .and_then(|t| t.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .unwrap_or_default();

    let backup_eligible = cred
        .and_then(|c| c.get("backup_eligible"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let backup_state = cred
        .and_then(|c| c.get("backup_state"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    PasskeyMetadata {
        external_id,
        transports,
        backup_eligible,
        backup_state,
    }
}

fn verify_and_apply_auth_result(
    passkey: &mut Passkey,
    result: &AuthenticationResult,
) -> Result<(), CoreError> {
    let updated = passkey.update_credential(result);
    if updated.is_none() {
        return Err(CoreError::Unauthorized(
            "passkey assertion does not match stored credential".into(),
        ));
    }
    Ok(())
}

fn map_webauthn_config_error(err: &WebauthnError) -> CoreError {
    CoreError::InvalidInput(format!("invalid webauthn configuration: {err}"))
}

fn map_webauthn_runtime_error(err: &WebauthnError) -> CoreError {
    match err {
        WebauthnError::CredentialPossibleCompromise => CoreError::Unauthorized(
            "passkey sign counter regression detected (possible cloned authenticator)".into(),
        ),
        WebauthnError::InvalidRPIDHash
        | WebauthnError::InvalidRPOrigin
        | WebauthnError::ChallengeNotFound
        | WebauthnError::MismatchedChallenge
        | WebauthnError::UserNotPresent
        | WebauthnError::UserNotVerified
        | WebauthnError::CredentialNotFound
        | WebauthnError::AttestationNotVerifiable => {
            CoreError::Unauthorized("passkey verification failed".into())
        }
        _ => CoreError::Unauthorized("passkey verification failed".into()),
    }
}

#[async_trait]
impl IdentityProvider for WebAuthnProvider {
    fn id(&self) -> &str {
        "webauthn"
    }

    fn display_name(&self) -> &str {
        "Passkey"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::WebAuthn
    }
}
