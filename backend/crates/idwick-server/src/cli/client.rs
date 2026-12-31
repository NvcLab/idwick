use std::str::FromStr;

use idwick_core::ExposeSecret;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OAUTH_GRANTS, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS,
    OAuthClient, SUPPORTED_OAUTH_GRANTS, SigningAlgorithm,
};
use idwick_core::ids::{AuditLogId, ClientId};
use idwick_core::ports::Storage;
use idwick_crypto::{generate_opaque_token, hash_client_secret};
use idwick_oidc::{validate_oauth_redirect_uri_syntax, validate_redirect_uri_syntax};
use serde::Serialize;
use serde_json::json;

use crate::routes::v1::admin_presets::canonical_presets;

const MAX_CLIENT_NAME_LEN: usize = 128;
const MAX_REDIRECT_URIS: usize = 50;
const MAX_ALLOWED_SCOPES: usize = 50;

/// Serializable summary of an OAuth client (strictly non-secret; never contains secret hashes).
#[derive(Debug, Clone, Serialize)]
pub struct CliOAuthClientSummary {
    pub client_id: String,
    pub name: String,
    pub is_public: bool,
    pub allowed_grants: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub signing_algorithm: String,
}

impl From<&OAuthClient> for CliOAuthClientSummary {
    fn from(client: &OAuthClient) -> Self {
        Self {
            client_id: client.client_id.as_str().to_owned(),
            name: client.name.clone(),
            is_public: client.is_public,
            allowed_grants: client.allowed_grants.clone(),
            allowed_scopes: client.allowed_scopes.clone(),
            redirect_uris: client.redirect_uris.clone(),
            signing_algorithm: client.signing_algorithm.as_str().to_owned(),
        }
    }
}

/// Parameters for creating an OAuth client via `idwick client create`.
#[derive(Debug, Clone)]
pub struct CliCreateClientInput {
    pub client_id: Option<String>,
    pub name: Option<String>,
    pub is_public: Option<bool>,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub grants: Vec<String>,
    pub preset: Option<String>,
    pub app_url: Option<String>,
    pub signing_algorithm: Option<SigningAlgorithm>,
}

/// Result of `create_oauth_client_cli`, including the one-time plaintext secret for confidential clients.
#[derive(Debug, Clone)]
pub struct CliCreateClientResult {
    pub client: CliOAuthClientSummary,
    pub plaintext_secret: Option<String>,
    pub preset_used: Option<String>,
}

/// Lists all registered OAuth clients sorted by `client_id`.
pub async fn list_oauth_clients_cli(
    storage: &dyn Storage,
) -> anyhow::Result<Vec<CliOAuthClientSummary>> {
    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to start transaction: {err}"))?;
    let mut clients = tx
        .list_oauth_clients()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list OAuth clients: {err}"))?;
    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to commit read transaction: {err}"))?;

    clients.sort_by(|a, b| a.client_id.as_str().cmp(b.client_id.as_str()));
    Ok(clients.iter().map(CliOAuthClientSummary::from).collect())
}

/// Creates a new OAuth client directly in storage with transactional audit logging.
pub async fn create_oauth_client_cli(
    storage: &dyn Storage,
    clock: &dyn Clock,
    input: CliCreateClientInput,
) -> anyhow::Result<CliCreateClientResult> {
    let preset_dto = if let Some(ref preset_id) = input.preset {
        let normalized = preset_id.trim().to_ascii_lowercase();
        let found = canonical_presets()
            .into_iter()
            .find(|p| p.id == normalized)
            .ok_or_else(|| {
                let valid: Vec<String> = canonical_presets()
                    .into_iter()
                    .filter(|p| p.kind == "oidc_client")
                    .map(|p| p.id)
                    .collect();
                anyhow::anyhow!(
                    "unknown preset '{preset_id}' (available OIDC presets: {})",
                    valid.join(", ")
                )
            })?;
        if found.kind != "oidc_client" {
            anyhow::bail!(
                "preset '{}' is a {} integration and does not require an OAuth client",
                found.id,
                found.kind
            );
        }
        Some(found)
    } else {
        None
    };

    let raw_client_id = input
        .client_id
        .or_else(|| preset_dto.as_ref().map(|p| p.suggested_client_id.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!("--client-id is required (or pass --preset to use a preset default)")
        })?;
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| anyhow::anyhow!("invalid client_id '{raw_client_id}': {err}"))?;

    let raw_name = input
        .name
        .or_else(|| preset_dto.as_ref().map(|p| p.name.clone()))
        .unwrap_or_else(|| client_id.as_str().to_owned());
    let name = validate_client_name(&raw_name)?;

    let is_public = input
        .is_public
        .or_else(|| preset_dto.as_ref().map(|p| p.is_public))
        .unwrap_or(false);

    let raw_grants = if !input.grants.is_empty() {
        input.grants
    } else if let Some(ref p) = preset_dto {
        p.allowed_grants.clone()
    } else {
        DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect()
    };
    let allowed_grants = validate_grants(&raw_grants, is_public)?;

    let signing_algorithm = if let Some(alg) = input.signing_algorithm {
        alg
    } else if let Some(ref p) = preset_dto {
        SigningAlgorithm::from_str(&p.signing_algorithm)
            .map_err(|err| anyhow::anyhow!("invalid preset signing algorithm: {err}"))?
    } else {
        SigningAlgorithm::default()
    };

    let has_auth_code = allowed_grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE);

    let mut raw_redirect_uris = input.redirect_uris;
    let mut raw_post_logout_uris = Vec::new();
    if raw_redirect_uris.is_empty()
        && let Some(ref p) = preset_dto
        && let Some(ref app_url) = input.app_url
    {
        let base = app_url.trim().trim_end_matches('/');
        for tmpl in &p.redirect_uri_templates {
            raw_redirect_uris.push(tmpl.replace("{{app_url}}", base));
        }
        for opt in &p.optional_redirect_uris {
            if opt.default_enabled {
                raw_redirect_uris.push(opt.uri.clone());
            }
        }
        for tmpl in &p.post_logout_redirect_uri_templates {
            raw_post_logout_uris.push(tmpl.replace("{{app_url}}", base));
        }
    }

    let redirect_uris = validate_uri_list(&raw_redirect_uris, "redirect_uri", has_auth_code, true)?;
    let post_logout_redirect_uris = validate_uri_list(
        &raw_post_logout_uris,
        "post_logout_redirect_uri",
        false,
        false,
    )?;

    let raw_scopes = if !input.scopes.is_empty() {
        input.scopes
    } else if let Some(ref p) = preset_dto {
        p.allowed_scopes.clone()
    } else {
        vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
        ]
    };
    let allowed_scopes = validate_scopes(&raw_scopes, has_auth_code)?;

    let (plaintext_secret, secret_hash) = if is_public {
        (None, None)
    } else {
        let raw_secret = generate_opaque_token(32)
            .map_err(|err| anyhow::anyhow!("failed to generate client secret: {err}"))?;
        let hash = hash_client_secret(&raw_secret);
        (Some(raw_secret.expose_secret().to_owned()), Some(hash))
    };

    let now = clock.now();
    let domain_client = OAuthClient {
        client_id: client_id.clone(),
        name,
        client_secret_hash: secret_hash,
        redirect_uris,
        post_logout_redirect_uris,
        allowed_scopes,
        allowed_grants,
        signing_algorithm,
        is_public,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };

    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to start transaction: {err}"))?;

    let stored = match tx.create_oauth_client(&domain_client).await {
        Ok(client) => client,
        Err(idwick_core::CoreError::Conflict(_)) => {
            let _ = tx.rollback().await;
            anyhow::bail!("OAuth client '{}' already exists", client_id.as_str());
        }
        Err(err) => {
            let _ = tx.rollback().await;
            anyhow::bail!("failed to create OAuth client: {err}");
        }
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: None,
        event_type: "admin.client_created".to_owned(),
        ip_address: None,
        user_agent: Some("idwick-cli".to_owned()),
        metadata: json!({
            "source": "cli",
            "client_id": stored.client_id.as_str(),
            "is_public": stored.is_public,
            "preset": preset_dto.as_ref().map(|p| p.id.as_str()),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| anyhow::anyhow!("failed to write audit log: {err}"))?;

    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to commit OAuth client creation: {err}"))?;

    Ok(CliCreateClientResult {
        client: CliOAuthClientSummary::from(&stored),
        plaintext_secret,
        preset_used: preset_dto.map(|p| p.id),
    })
}

/// Formats a clean aligned table for `idwick client list`.
#[must_use]
pub fn format_client_list_table(clients: &[CliOAuthClientSummary]) -> String {
    if clients.is_empty() {
        return "No OAuth clients registered.".to_owned();
    }

    let id_w = clients
        .iter()
        .map(|c| c.client_id.len())
        .max()
        .unwrap_or(9)
        .max("CLIENT ID".len());
    let name_w = clients
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(4)
        .max("NAME".len());
    let type_w = "confidential".len();
    let alg_w = "ALG".len().max(5);

    let mut lines = Vec::with_capacity(clients.len() + 2);
    lines.push(format!(
        "{:<id_w$}  {:<name_w$}  {:<type_w$}  {:<alg_w$}  {:<32}  SCOPES",
        "CLIENT ID", "NAME", "TYPE", "ALG", "GRANTS"
    ));
    lines.push(format!(
        "{:-<id_w$}  {:-<name_w$}  {:-<type_w$}  {:-<alg_w$}  {:-<32}  ------",
        "", "", "", "", ""
    ));

    for client in clients {
        let kind = if client.is_public {
            "public"
        } else {
            "confidential"
        };
        let grants = client.allowed_grants.join(",");
        let scopes = client.allowed_scopes.join(" ");
        lines.push(format!(
            "{:<id_w$}  {:<name_w$}  {:<type_w$}  {:<alg_w$}  {:<32}  {}",
            client.client_id, client.name, kind, client.signing_algorithm, grants, scopes
        ));
    }

    lines.join("\n")
}

/// Renders a ready-to-paste `.env` snippet for a newly created OAuth client.
#[must_use]
pub fn format_client_create_env_snippet(issuer: &str, result: &CliCreateClientResult) -> String {
    let mut lines = vec![
        format!(
            "Created {} OAuth client '{}' ({}).",
            if result.client.is_public {
                "public"
            } else {
                "confidential"
            },
            result.client.client_id,
            result.client.name
        ),
        String::new(),
        "# Ready-to-paste .env snippet:".to_owned(),
        format!("OIDC_ISSUER={issuer}"),
        format!("OIDC_CLIENT_ID={}", result.client.client_id),
    ];

    if let Some(ref secret) = result.plaintext_secret {
        lines.push(format!("OIDC_CLIENT_SECRET={secret}"));
    }

    if let Some(first_redirect) = result.client.redirect_uris.first() {
        lines.push(format!("OIDC_REDIRECT_URI={first_redirect}"));
    }

    if !result.client.allowed_scopes.is_empty() {
        lines.push(format!(
            "OIDC_SCOPES=\"{}\"",
            result.client.allowed_scopes.join(" ")
        ));
    }

    if result.plaintext_secret.is_some() {
        lines.push(String::new());
        lines.push(
            "IMPORTANT: Save OIDC_CLIENT_SECRET now — it is hashed in storage and will not be shown again."
                .to_owned(),
        );
    }

    lines.join("\n")
}

fn validate_client_name(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CLIENT_NAME_LEN {
        anyhow::bail!("client name must be between 1 and {MAX_CLIENT_NAME_LEN} characters");
    }
    Ok(trimmed.to_owned())
}

fn validate_uri_list(
    uris: &[String],
    field_name: &str,
    require_non_empty: bool,
    allow_native_reverse_dns: bool,
) -> anyhow::Result<Vec<String>> {
    if require_non_empty && uris.is_empty() {
        anyhow::bail!("{field_name} must contain at least one URI (pass --redirect-uri)");
    }
    if uris.len() > MAX_REDIRECT_URIS {
        anyhow::bail!("{field_name} must not exceed {MAX_REDIRECT_URIS} entries");
    }
    let mut validated = Vec::with_capacity(uris.len());
    for uri in uris {
        if uri.contains('*') {
            anyhow::bail!("{field_name} entry '{uri}' must not contain wildcards");
        }
        let syntax_res = if allow_native_reverse_dns {
            validate_oauth_redirect_uri_syntax(uri)
        } else {
            validate_redirect_uri_syntax(uri)
        };
        syntax_res.map_err(|err| anyhow::anyhow!("{field_name}: {err}"))?;
        if !validated.iter().any(|existing| existing == uri) {
            validated.push(uri.clone());
        }
    }
    Ok(validated)
}

fn validate_scopes(scopes: &[String], default_openid: bool) -> anyhow::Result<Vec<String>> {
    if scopes.len() > MAX_ALLOWED_SCOPES {
        anyhow::bail!("allowed_scopes must not exceed {MAX_ALLOWED_SCOPES} entries");
    }
    let mut out = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            anyhow::bail!("invalid scope token '{scope}'");
        }
        if !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if default_openid && out.is_empty() {
        out.push("openid".to_owned());
    }
    Ok(out)
}

fn validate_grants(grants: &[String], is_public: bool) -> anyhow::Result<Vec<String>> {
    if grants.is_empty() {
        anyhow::bail!("allowed_grants must contain at least one grant type");
    }
    let mut out = Vec::with_capacity(grants.len());
    for grant in grants {
        let trimmed = grant.trim();
        if !SUPPORTED_OAUTH_GRANTS.contains(&trimmed) {
            anyhow::bail!("unsupported grant type '{grant}'");
        }
        if !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if is_public && out.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS) {
        anyhow::bail!("public clients cannot enable the client_credentials grant");
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use idwick_core::clock::FakeClock;
    use idwick_core::ports::AuditLogFilter;
    use idwick_storage::MemoryStorage;
    use time::OffsetDateTime;

    use super::*;

    #[tokio::test]
    async fn create_and_list_oauth_clients_writes_audit_log_and_rejects_wildcards() {
        let clock = FakeClock::new(OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap());
        let storage = MemoryStorage::new();

        // Wildcard redirect URI must be rejected
        let bad = create_oauth_client_cli(
            &storage,
            &clock,
            CliCreateClientInput {
                client_id: Some("bad-client".to_owned()),
                name: Some("Bad".to_owned()),
                is_public: Some(true),
                redirect_uris: vec!["https://app.example.com/*".to_owned()],
                scopes: Vec::new(),
                grants: Vec::new(),
                preset: None,
                app_url: None,
                signing_algorithm: None,
            },
        )
        .await;
        assert!(bad.is_err());

        // Confidential client via preset
        let created = create_oauth_client_cli(
            &storage,
            &clock,
            CliCreateClientInput {
                client_id: None,
                name: None,
                is_public: None,
                redirect_uris: Vec::new(),
                scopes: Vec::new(),
                grants: Vec::new(),
                preset: Some("grafana".to_owned()),
                app_url: Some("https://grafana.example.com".to_owned()),
                signing_algorithm: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(created.client.client_id, "grafana");
        assert!(!created.client.is_public);
        assert!(created.plaintext_secret.is_some());
        assert_eq!(
            created.client.redirect_uris,
            vec!["https://grafana.example.com/login/generic_oauth"]
        );

        let listed = list_oauth_clients_cli(&storage).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].client_id, "grafana");

        let mut tx = storage.begin().await.unwrap();
        let logs = tx
            .list_audit_logs(&AuditLogFilter {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(logs.total, 1);
        assert_eq!(logs.items[0].event_type, "admin.client_created");
    }
}
