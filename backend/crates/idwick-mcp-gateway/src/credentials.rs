use idwick_core::domain::{McpUpstreamCredentials, UserMcpOAuthCredentials};
use idwick_core::ports::KeyCipher;
use idwick_core::secrets::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::McpGatewayError;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct WireUserOAuthCredentials {
    access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_unix: Option<i64>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireCredentials {
    BearerStatic {
        token: String,
    },
    HeaderStatic {
        header_name: String,
        header_value: String,
    },
}

/// Encrypts upstream MCP credentials using `idwick`'s AES-256-GCM versioned KEK cipher.
pub fn encrypt_credentials(
    cipher: &dyn KeyCipher,
    credentials: &McpUpstreamCredentials,
) -> Result<(i16, Vec<u8>), McpGatewayError> {
    let wire = match credentials {
        McpUpstreamCredentials::BearerStatic { token } => WireCredentials::BearerStatic {
            token: token.expose_secret().to_owned(),
        },
        McpUpstreamCredentials::HeaderStatic {
            header_name,
            header_value,
        } => WireCredentials::HeaderStatic {
            header_name: header_name.clone(),
            header_value: header_value.expose_secret().to_owned(),
        },
    };

    let json_bytes = Zeroizing::new(
        serde_json::to_vec(&wire)
            .map_err(|_| McpGatewayError::Credentials("failed to encode credentials".into()))?,
    );

    cipher
        .encrypt(&json_bytes)
        .map_err(|err| McpGatewayError::Credentials(format!("encryption failed: {err}")))
}

/// Decrypts upstream MCP credentials from `kek_version` + AES-256-GCM `ciphertext`.
pub fn decrypt_credentials(
    cipher: &dyn KeyCipher,
    kek_version: i16,
    ciphertext: &[u8],
) -> Result<McpUpstreamCredentials, McpGatewayError> {
    let plaintext = cipher
        .decrypt(kek_version, ciphertext)
        .map_err(|err| McpGatewayError::Credentials(format!("decryption failed: {err}")))?;

    let mut wire: WireCredentials = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| McpGatewayError::Credentials("corrupted credential payload".into()))?;

    match &mut wire {
        WireCredentials::BearerStatic { token } => Ok(McpUpstreamCredentials::BearerStatic {
            token: SecretString::from(std::mem::take(token)),
        }),
        WireCredentials::HeaderStatic {
            header_name,
            header_value,
        } => Ok(McpUpstreamCredentials::HeaderStatic {
            header_name: std::mem::take(header_name),
            header_value: SecretString::from(std::mem::take(header_value)),
        }),
    }
}

/// Encrypts per-user delegated OAuth credentials using `idwick`'s AES-256-GCM versioned KEK cipher.
pub fn encrypt_user_oauth_credentials(
    cipher: &dyn KeyCipher,
    credentials: &UserMcpOAuthCredentials,
) -> Result<(i16, Vec<u8>), McpGatewayError> {
    let wire = WireUserOAuthCredentials {
        access_token: credentials.access_token.expose_secret().to_owned(),
        refresh_token: credentials
            .refresh_token
            .as_ref()
            .map(|s| s.expose_secret().to_owned()),
        token_url: credentials.token_url.clone(),
        client_id: credentials.client_id.clone(),
        client_secret: credentials
            .client_secret
            .as_ref()
            .map(|s| s.expose_secret().to_owned()),
        expires_at_unix: credentials.expires_at.map(OffsetDateTime::unix_timestamp),
    };

    let json_bytes = Zeroizing::new(serde_json::to_vec(&wire).map_err(|_| {
        McpGatewayError::Credentials("failed to encode user OAuth credentials".into())
    })?);

    cipher
        .encrypt(&json_bytes)
        .map_err(|err| McpGatewayError::Credentials(format!("encryption failed: {err}")))
}

/// Decrypts per-user delegated OAuth credentials from `kek_version` + AES-256-GCM `ciphertext`.
pub fn decrypt_user_oauth_credentials(
    cipher: &dyn KeyCipher,
    kek_version: i16,
    ciphertext: &[u8],
) -> Result<UserMcpOAuthCredentials, McpGatewayError> {
    let plaintext = cipher
        .decrypt(kek_version, ciphertext)
        .map_err(|err| McpGatewayError::Credentials(format!("decryption failed: {err}")))?;

    let mut wire: WireUserOAuthCredentials = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| McpGatewayError::Credentials("corrupted user OAuth payload".into()))?;

    let expires_at = wire
        .expires_at_unix
        .map(|ts| {
            OffsetDateTime::from_unix_timestamp(ts).map_err(|_| {
                McpGatewayError::Credentials("invalid expires_at in user OAuth payload".into())
            })
        })
        .transpose()?;

    Ok(UserMcpOAuthCredentials {
        access_token: SecretString::from(std::mem::take(&mut wire.access_token)),
        refresh_token: wire.refresh_token.take().map(SecretString::from),
        token_url: wire.token_url.take(),
        client_id: wire.client_id.take(),
        client_secret: wire.client_secret.take().map(SecretString::from),
        expires_at,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use idwick_crypto::AesGcmCipher;

    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_bearer_and_header() {
        let key = SecretString::from(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        );
        let cipher = AesGcmCipher::from_single_key(1, &key).expect("valid test key");

        let bearer = McpUpstreamCredentials::BearerStatic {
            token: SecretString::from("ghp_super_secret_token".to_owned()),
        };
        let (kv, ct) = encrypt_credentials(&cipher, &bearer).expect("encrypt bearer");
        assert_eq!(kv, 1);
        assert!(!ct.windows(16).any(|w| w == b"ghp_super_secret"));

        match decrypt_credentials(&cipher, kv, &ct).expect("decrypt bearer") {
            McpUpstreamCredentials::BearerStatic { token } => {
                assert_eq!(token.expose_secret(), "ghp_super_secret_token");
            }
            McpUpstreamCredentials::HeaderStatic { .. } => unreachable!("expected bearer"),
        }

        let header = McpUpstreamCredentials::HeaderStatic {
            header_name: "X-Api-Key".to_owned(),
            header_value: SecretString::from("sk-live-secret-123".to_owned()),
        };
        let (kv2, ct2) = encrypt_credentials(&cipher, &header).expect("encrypt header");
        match decrypt_credentials(&cipher, kv2, &ct2).expect("decrypt header") {
            McpUpstreamCredentials::HeaderStatic {
                header_name,
                header_value,
            } => {
                assert_eq!(header_name, "X-Api-Key");
                assert_eq!(header_value.expose_secret(), "sk-live-secret-123");
            }
            McpUpstreamCredentials::BearerStatic { .. } => unreachable!("expected header"),
        }
    }
}
