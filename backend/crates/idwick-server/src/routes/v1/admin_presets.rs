//! Canonical headless catalog and injection-safe configuration renderer for popular
//! self-hosted OIDC and ForwardAuth application presets (`/api/v1/admin/clients/presets`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use idwick_core::ids::ClientId;
use idwick_oidc::validate_redirect_uri_syntax;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;
use utoipa::ToSchema;

use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, verify_csrf};
use crate::state::AppState;

const MAX_APP_URL_LEN: usize = 512;
const MAX_CLIENT_SECRET_LEN: usize = 512;
const CLIENT_SECRET_PLACEHOLDER: &str = "<CLIENT_SECRET>";

/// Optional additional redirect URI that can be toggled when creating a client from a preset.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PresetOptionalRedirectUriDto {
    pub id: String,
    pub label: String,
    pub uri: String,
    pub default_enabled: bool,
}

/// Canonical preset definition returned by `GET /api/v1/admin/clients/presets`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminClientPresetDto {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Category tag (`"observability" | "git" | "files" | "media" | "docs" | "containers" | "proxy"`).
    pub category: String,
    /// Preset kind (`"oidc_client"` or `"forward_auth"`).
    pub kind: String,
    pub suggested_client_id: String,
    pub is_public: bool,
    pub allowed_scopes: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub signing_algorithm: String,
    pub redirect_uri_templates: Vec<String>,
    pub post_logout_redirect_uri_templates: Vec<String>,
    pub optional_redirect_uris: Vec<PresetOptionalRedirectUriDto>,
    pub example_app_url: String,
    pub docs_url: String,
    pub notes: Vec<String>,
}

/// Response body for `GET /api/v1/admin/clients/presets`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminClientPresetsResponse {
    pub issuer: String,
    pub presets: Vec<AdminClientPresetDto>,
}

/// Request body for `POST /api/v1/admin/clients/presets/{preset_id}/render`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RenderAdminClientPresetRequest {
    /// Base URL of the protected application (HTTPS origin, or loopback HTTP for local development).
    pub app_url: String,
    /// Optional client ID override (defaults to the preset's `suggested_client_id`).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional plaintext client secret to interpolate into generated setup snippets.
    /// Never logged or persisted by the server.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Optional list of `PresetOptionalRedirectUriDto.id` values to include.
    /// When omitted, optional redirects with `default_enabled: true` are included.
    #[serde(default)]
    pub enabled_optional_redirects: Option<Vec<String>>,
}

/// A single rendered copy-paste configuration snippet for an application preset.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RenderedPresetSnippetDto {
    pub id: String,
    pub label: String,
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub content: String,
}

/// Response body for `POST /api/v1/admin/clients/presets/{preset_id}/render`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RenderAdminClientPresetResponse {
    pub preset_id: String,
    pub kind: String,
    pub issuer: String,
    pub app_url: String,
    pub app_origin: String,
    pub client_id: String,
    pub is_public: bool,
    pub allowed_scopes: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub signing_algorithm: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub snippets: Vec<RenderedPresetSnippetDto>,
    pub notes: Vec<String>,
}

pub(crate) fn canonical_presets() -> Vec<AdminClientPresetDto> {
    let auth_code_refresh = vec!["authorization_code".to_owned(), "refresh_token".to_owned()];
    let basic_scopes = vec![
        "openid".to_owned(),
        "profile".to_owned(),
        "email".to_owned(),
    ];

    vec![
        AdminClientPresetDto {
            id: "grafana".to_owned(),
            name: "Grafana".to_owned(),
            description: "Observability dashboards with Generic OAuth2 and JMESPath role mapping."
                .to_owned(),
            category: "observability".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "grafana".to_owned(),
            is_public: false,
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "roles".to_owned(),
            ],
            allowed_grants: auth_code_refresh.clone(),
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec!["{{app_url}}/login/generic_oauth".to_owned()],
            post_logout_redirect_uri_templates: vec!["{{app_url}}/login".to_owned()],
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://grafana.example.com".to_owned(),
            docs_url: "https://grafana.com/docs/grafana/latest/setup-grafana/configure-security/configure-authentication/generic-oauth/".to_owned(),
            notes: vec![
                "Assign per-client roles (admin, editor, viewer) to users in idwick so the JMESPath role_attribute_path maps Grafana roles automatically.".to_owned(),
                "PKCE (use_pkce = true) is required because idwick enforces PKCE S256 for all Authorization Code clients.".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "forgejo".to_owned(),
            name: "Forgejo / Gitea".to_owned(),
            description: "Self-hosted Git forge via OpenID Connect auto-discovery.".to_owned(),
            category: "git".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "forgejo".to_owned(),
            is_public: false,
            allowed_scopes: basic_scopes.clone(),
            allowed_grants: auth_code_refresh.clone(),
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec!["{{app_url}}/user/oauth2/idwick/callback".to_owned()],
            post_logout_redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://git.example.com".to_owned(),
            docs_url: "https://forgejo.org/docs/latest/admin/config-cheat-sheet/#oauth2-client-oauth2_client".to_owned(),
            notes: vec![
                "The --name 'idwick' flag must match the callback path segment /user/oauth2/idwick/callback.".to_owned(),
                "For Gitea installations, replace the `forgejo` CLI binary with `gitea`.".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "nextcloud".to_owned(),
            name: "Nextcloud".to_owned(),
            description: "Cloud storage & collaboration using the official user_oidc app.".to_owned(),
            category: "files".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "nextcloud".to_owned(),
            is_public: false,
            allowed_scopes: basic_scopes.clone(),
            allowed_grants: auth_code_refresh.clone(),
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec!["{{app_url}}/apps/user_oidc/code".to_owned()],
            post_logout_redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://cloud.example.com".to_owned(),
            docs_url: "https://github.com/nextcloud/user_oidc".to_owned(),
            notes: vec![
                "Install the official `user_oidc` app first (`php occ app:install user_oidc`).".to_owned(),
                "Keep `--pkce=1` enabled so Nextcloud sends a PKCE S256 challenge.".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "opencloud".to_owned(),
            name: "OpenCloud".to_owned(),
            description: "Modern file sync & share configured as a public PKCE SPA client.".to_owned(),
            category: "files".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "opencloud-web".to_owned(),
            is_public: true,
            allowed_scopes: basic_scopes.clone(),
            allowed_grants: auth_code_refresh.clone(),
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec![
                "{{app_url}}/oidc-callback.html".to_owned(),
                "{{app_url}}/oidc-silent-redirect.html".to_owned(),
            ],
            post_logout_redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://files.example.com".to_owned(),
            docs_url: "https://docs.opencloud.eu/docs/admin/configuration/services/proxy".to_owned(),
            notes: vec![
                "Configured as a public PKCE client: the OpenCloud web SPA requires no client secret.".to_owned(),
                "Ensure OC_OIDC_ISSUER matches your idwick issuer URL without a trailing slash.".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "immich".to_owned(),
            name: "Immich".to_owned(),
            description: "Self-hosted photo & video management with web and mobile OAuth2 support."
                .to_owned(),
            category: "media".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "immich".to_owned(),
            is_public: false,
            allowed_scopes: basic_scopes.clone(),
            allowed_grants: auth_code_refresh.clone(),
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec![
                "{{app_url}}/auth/login".to_owned(),
                "{{app_url}}/user-settings".to_owned(),
                "{{app_url}}/api/oauth/mobile-redirect".to_owned(),
            ],
            post_logout_redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            optional_redirect_uris: vec![PresetOptionalRedirectUriDto {
                id: "mobile_deep_link".to_owned(),
                label: "Immich mobile app deep-link (app.immich:///oauth-callback)".to_owned(),
                uri: "app.immich:///oauth-callback".to_owned(),
                default_enabled: true,
            }],
            example_app_url: "https://photos.example.com".to_owned(),
            docs_url: "https://immich.app/docs/administration/oauth/".to_owned(),
            notes: vec![
                "Paste the Issuer URL, Client ID, and Client Secret under Immich Administration -> Settings -> OAuth Authentication.".to_owned(),
                "Keep `app.immich:///oauth-callback` enabled for direct iOS/Android mobile app OAuth redirects (RFC 8252 §7.1).".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "outline".to_owned(),
            name: "Outline".to_owned(),
            description: "Team knowledge base & wiki using standard OIDC environment variables."
                .to_owned(),
            category: "docs".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "outline".to_owned(),
            is_public: false,
            allowed_scopes: basic_scopes.clone(),
            allowed_grants: auth_code_refresh.clone(),
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec!["{{app_url}}/auth/oidc.callback".to_owned()],
            post_logout_redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://docs.example.com".to_owned(),
            docs_url: "https://docs.getoutline.com/s/hosting/doc/oidc-8CPBm6uC0I".to_owned(),
            notes: vec![
                "Set the OIDC_* environment variables on your Outline container and restart it."
                    .to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "portainer".to_owned(),
            name: "Portainer".to_owned(),
            description: "Container management UI configured via Custom OAuth settings.".to_owned(),
            category: "containers".to_owned(),
            kind: "oidc_client".to_owned(),
            suggested_client_id: "portainer".to_owned(),
            is_public: false,
            allowed_scopes: basic_scopes,
            allowed_grants: auth_code_refresh,
            signing_algorithm: "RS256".to_owned(),
            redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            post_logout_redirect_uri_templates: vec!["{{app_url}}".to_owned()],
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://portainer.example.com".to_owned(),
            docs_url: "https://docs.portainer.io/admin/settings/authentication/oauth".to_owned(),
            notes: vec![
                "In Portainer Settings -> Authentication -> OAuth, select Custom and copy each field below.".to_owned(),
                "Portainer requires the Redirect URL to match your exact base URL with no trailing slash.".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "forward-auth".to_owned(),
            name: "Caddy / Nginx / Traefik ForwardAuth".to_owned(),
            description: "Protect any web app behind a reverse proxy without creating an OAuth client."
                .to_owned(),
            category: "proxy".to_owned(),
            kind: "forward_auth".to_owned(),
            suggested_client_id: String::new(),
            is_public: false,
            allowed_scopes: Vec::new(),
            allowed_grants: Vec::new(),
            signing_algorithm: "EdDSA".to_owned(),
            redirect_uri_templates: Vec::new(),
            post_logout_redirect_uri_templates: Vec::new(),
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://app.example.com".to_owned(),
            docs_url: "https://github.com/NvcLab/idwick/tree/main/examples/caddy-forward-auth"
                .to_owned(),
            notes: vec![
                "No OAuth client is needed: your reverse proxy delegates authentication to GET /api/v1/auth/forward.".to_owned(),
                "All generated proxy snippets strip incoming X-Idwick-* headers before ForwardAuth to prevent identity header spoofing.".to_owned(),
                "Add the protected origin to FORWARD_AUTH_ALLOWED_ORIGINS and ensure your proxy IP is in TRUSTED_PROXIES.".to_owned(),
            ],
        },
        AdminClientPresetDto {
            id: "mcp-server".to_owned(),
            name: "MCP Server (OAuth 2.1)".to_owned(),
            description: "Model Context Protocol (MCP) server with RFC 9728 Protected Resource Metadata and RFC 8707 audience binding."
                .to_owned(),
            category: "ai".to_owned(),
            kind: "forward_auth".to_owned(),
            suggested_client_id: String::new(),
            is_public: true,
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "offline_access".to_owned(),
            ],
            allowed_grants: vec![
                "authorization_code".to_owned(),
                "refresh_token".to_owned(),
            ],
            signing_algorithm: "EdDSA".to_owned(),
            redirect_uri_templates: Vec::new(),
            post_logout_redirect_uri_templates: Vec::new(),
            optional_redirect_uris: Vec::new(),
            example_app_url: "https://mcp.example.com".to_owned(),
            docs_url: "https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization"
                .to_owned(),
            notes: vec![
                "Expose GET /.well-known/oauth-protected-resource on your MCP server pointing authorization_servers to your idwick issuer.".to_owned(),
                "On unauthenticated requests, return HTTP 401 with WWW-Authenticate: Bearer resource_metadata=\"<mcp_url>/.well-known/oauth-protected-resource\".".to_owned(),
                "Verify every incoming Bearer JWT against idwick's JWKS (/.well-known/jwks.json), checking iss == idwick issuer and aud == your exact MCP server resource URI.".to_owned(),
                "For dynamic MCP clients (Claude Desktop, Cursor, VS Code), enable Initial Access Token or Open DCR under Admin -> Settings -> MCP & DCR.".to_owned(),
            ],
        },
    ]
}

struct NormalizedAppUrl {
    base_url: String,
    origin: String,
    host_with_port: String,
    host: String,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

/// Validates and normalizes a user-provided application base URL.
///
/// Strictly enforces:
/// - `https://` scheme, or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]`
/// - No control characters, whitespace, quotes, shell metacharacters, query strings, fragments,
///   userinfo, or path traversal
fn validate_and_normalize_app_url(raw: &str) -> Result<NormalizedAppUrl, ApiProblem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiProblem::bad_request(
            "invalid_app_url",
            "app_url must not be empty",
        ));
    }
    if trimmed.len() > MAX_APP_URL_LEN {
        return Err(ApiProblem::bad_request(
            "invalid_app_url",
            format!("app_url must not exceed {MAX_APP_URL_LEN} bytes"),
        ));
    }
    if trimmed.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'\\' | b'{' | b'}'
            )
    }) {
        return Err(ApiProblem::bad_request(
            "invalid_app_url",
            "app_url contains disallowed characters",
        ));
    }

    let parsed = validate_redirect_uri_syntax(trimmed).map_err(|err| {
        ApiProblem::bad_request("invalid_app_url", format!("invalid app_url: {err}"))
    })?;

    if parsed.query().is_some() {
        return Err(ApiProblem::bad_request(
            "invalid_app_url",
            "app_url must not contain query parameters",
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| ApiProblem::bad_request("invalid_app_url", "app_url must include a host"))?
        .to_owned();

    if parsed.scheme() == "http" && !is_loopback_host(&host) {
        return Err(ApiProblem::bad_request(
            "invalid_app_url",
            "app_url must use https:// (http:// is only permitted for localhost / loopback)",
        ));
    }

    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(ApiProblem::bad_request(
            "invalid_app_url",
            "app_url has an invalid origin",
        ));
    }

    let path = parsed.path().trim_end_matches('/');
    let base_url = if path.is_empty() {
        origin.clone()
    } else {
        format!("{origin}{path}")
    };

    let host_with_port = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    };

    Ok(NormalizedAppUrl {
        base_url,
        origin,
        host_with_port,
        host,
    })
}

fn validate_optional_secret(raw: Option<&str>) -> Result<String, ApiProblem> {
    let Some(secret) = raw else {
        return Ok(CLIENT_SECRET_PLACEHOLDER.to_owned());
    };
    if secret.is_empty() {
        return Ok(CLIENT_SECRET_PLACEHOLDER.to_owned());
    }
    if secret.len() > MAX_CLIENT_SECRET_LEN {
        return Err(ApiProblem::bad_request(
            "invalid_client_secret",
            format!("client_secret must not exceed {MAX_CLIENT_SECRET_LEN} bytes"),
        ));
    }
    if secret.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiProblem::bad_request(
            "invalid_client_secret",
            "client_secret must not contain control characters",
        ));
    }
    Ok(secret.to_owned())
}

/// Wraps a string in POSIX shell single quotes with `'` escaped as `'\''`.
fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Escapes a value for double-quoted `.env` / YAML / INI strings.
fn double_quote_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '`' => out.push_str("\\`"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Formats an INI value, quoting safely if it contains INI comment or whitespace characters.
fn ini_value(value: &str) -> String {
    if value
        .chars()
        .any(|c| matches!(c, '#' | ';' | '"' | '\\' | ' ' | '\t'))
    {
        double_quote_escape(value)
    } else {
        value.to_owned()
    }
}

/// Formats an `.env` value, quoting safely if it contains special shell/dotenv characters.
fn dotenv_value(value: &str) -> String {
    if value.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t' | '#' | '"' | '\'' | '$' | '`' | '\\' | '&' | '|' | ';'
        )
    }) {
        double_quote_escape(value)
    } else {
        value.to_owned()
    }
}

fn percent_encode_query_value(value: &str) -> String {
    let mut url = Url::parse("https://placeholder.invalid/").ok();
    if let Some(ref mut u) = url {
        u.query_pairs_mut().append_pair("v", value);
        if let Some(q) = u.query()
            && let Some(encoded) = q.strip_prefix("v=")
        {
            return encoded.to_owned();
        }
    }
    value.to_owned()
}

fn resolve_optional_redirects(
    preset: &AdminClientPresetDto,
    requested: Option<&[String]>,
) -> Vec<String> {
    preset
        .optional_redirect_uris
        .iter()
        .filter(|opt| match requested {
            Some(ids) => ids.iter().any(|id| id == &opt.id),
            None => opt.default_enabled,
        })
        .map(|opt| opt.uri.clone())
        .collect()
}

fn render_snippets(
    preset: &AdminClientPresetDto,
    issuer: &str,
    app: &NormalizedAppUrl,
    client_id: &str,
    client_secret: &str,
    enabled_optional: &[String],
) -> Vec<RenderedPresetSnippetDto> {
    let issuer = issuer.trim_end_matches('/');
    let discovery_url = format!("{issuer}/.well-known/openid-configuration");
    let auth_url = format!("{issuer}/oauth/authorize");
    let token_url = format!("{issuer}/oauth/token");
    let userinfo_url = format!("{issuer}/oauth/userinfo");
    let logout_url = format!("{issuer}/oauth/logout");

    match preset.id.as_str() {
        "grafana" => {
            let signout_target = format!("{}/login", app.base_url);
            let signout_url = format!(
                "{logout_url}?post_logout_redirect_uri={}",
                percent_encode_query_value(&signout_target)
            );
            let role_expr = "contains(roles[*], 'admin') && 'Admin' || contains(roles[*], 'editor') && 'Editor' || 'Viewer'";

            let env_content = format!(
                "GF_AUTH_GENERIC_OAUTH_ENABLED=true\n\
                 GF_AUTH_GENERIC_OAUTH_NAME=idwick\n\
                 GF_AUTH_GENERIC_OAUTH_CLIENT_ID={}\n\
                 GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET={}\n\
                 GF_AUTH_GENERIC_OAUTH_SCOPES=\"openid profile email roles\"\n\
                 GF_AUTH_GENERIC_OAUTH_AUTH_URL={auth_url}\n\
                 GF_AUTH_GENERIC_OAUTH_TOKEN_URL={token_url}\n\
                 GF_AUTH_GENERIC_OAUTH_API_URL={userinfo_url}\n\
                 GF_AUTH_GENERIC_OAUTH_USE_PKCE=true\n\
                 GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=\"{role_expr}\"\n\
                 GF_AUTH_SIGNOUT_REDIRECT_URL={signout_url}",
                dotenv_value(client_id),
                dotenv_value(client_secret),
            );

            let ini_content = format!(
                "[auth]\n\
                 signout_redirect_url = {signout_url}\n\
                 \n\
                 [auth.generic_oauth]\n\
                 enabled = true\n\
                 name = idwick\n\
                 allow_sign_up = true\n\
                 client_id = {}\n\
                 client_secret = {}\n\
                 scopes = openid profile email roles\n\
                 auth_url = {auth_url}\n\
                 token_url = {token_url}\n\
                 api_url = {userinfo_url}\n\
                 use_pkce = true\n\
                 role_attribute_path = {role_expr}",
                ini_value(client_id),
                ini_value(client_secret),
            );

            vec![
                RenderedPresetSnippetDto {
                    id: "docker-env".to_owned(),
                    label: "Docker / .env".to_owned(),
                    language: "dotenv".to_owned(),
                    filename: Some(".env".to_owned()),
                    content: env_content,
                },
                RenderedPresetSnippetDto {
                    id: "grafana-ini".to_owned(),
                    label: "grafana.ini".to_owned(),
                    language: "ini".to_owned(),
                    filename: Some("grafana.ini".to_owned()),
                    content: ini_content,
                },
            ]
        }
        "forgejo" => {
            let cli_content = format!(
                "forgejo admin auth add-oauth \\\n\
                   --name 'idwick' \\\n\
                   --provider 'openidConnect' \\\n\
                   --key {} \\\n\
                   --secret {} \\\n\
                   --auto-discover-url {} \\\n\
                   --scopes 'openid profile email'",
                shell_single_quote(client_id),
                shell_single_quote(client_secret),
                shell_single_quote(&discovery_url),
            );

            let ini_content = "[oauth2_client]\n\
                 ENABLE_AUTO_REGISTRATION = true\n\
                 ACCOUNT_LINKING = login\n\
                 USERNAME = nickname\n\
                 UPDATE_AVATAR = true"
                .to_owned();

            vec![
                RenderedPresetSnippetDto {
                    id: "forgejo-cli".to_owned(),
                    label: "Forgejo CLI".to_owned(),
                    language: "bash".to_owned(),
                    filename: Some("add-oauth.sh".to_owned()),
                    content: cli_content,
                },
                RenderedPresetSnippetDto {
                    id: "app-ini".to_owned(),
                    label: "app.ini".to_owned(),
                    language: "ini".to_owned(),
                    filename: Some("app.ini".to_owned()),
                    content: ini_content,
                },
            ]
        }
        "nextcloud" => {
            let occ_content = format!(
                "php occ user_oidc:provider idwick \\\n\
                   --clientid={} \\\n\
                   --clientsecret={} \\\n\
                   --discoveryuri={} \\\n\
                   --scope='openid profile email' \\\n\
                   --mapping-uid='preferred_username' \\\n\
                   --mapping-display-name='name' \\\n\
                   --mapping-email='email' \\\n\
                   --pkce=1 \\\n\
                   --unique-uid=0",
                shell_single_quote(client_id),
                shell_single_quote(client_secret),
                shell_single_quote(&discovery_url),
            );

            vec![RenderedPresetSnippetDto {
                id: "nextcloud-occ".to_owned(),
                label: "occ CLI".to_owned(),
                language: "bash".to_owned(),
                filename: Some("setup-user-oidc.sh".to_owned()),
                content: occ_content,
            }]
        }
        "opencloud" => {
            let env_content = format!(
                "OC_OIDC_ISSUER={issuer}\n\
                 WEB_OIDC_CLIENT_ID={}\n\
                 PROXY_OIDC_REWRITE_WELLKNOWN=true\n\
                 PROXY_USER_OIDC_CLAIM=preferred_username\n\
                 PROXY_AUTOPROVISION_ACCOUNTS=true\n\
                 OC_EXCLUDE_RUN_SERVICES=idp",
                dotenv_value(client_id),
            );

            let yaml_content = format!(
                "oidc_issuer: {}\n\
                 oidc_access_token_verify_method: jwt\n\
                 user_oidc_claim: preferred_username\n\
                 web:\n\
                   oidc:\n\
                     client_id: {}\n\
                     scope: \"openid profile email\"",
                double_quote_escape(issuer),
                double_quote_escape(client_id),
            );

            vec![
                RenderedPresetSnippetDto {
                    id: "opencloud-env".to_owned(),
                    label: "Docker / .env".to_owned(),
                    language: "dotenv".to_owned(),
                    filename: Some(".env".to_owned()),
                    content: env_content,
                },
                RenderedPresetSnippetDto {
                    id: "opencloud-yaml".to_owned(),
                    label: "proxy.yaml".to_owned(),
                    language: "yaml".to_owned(),
                    filename: Some("proxy.yaml".to_owned()),
                    content: yaml_content,
                },
            ]
        }
        "immich" => {
            let has_mobile_deep_link = enabled_optional
                .iter()
                .any(|uri| uri == "app.immich:///oauth-callback");
            let mobile_redirect_uri = if has_mobile_deep_link {
                "app.immich:///oauth-callback".to_owned()
            } else {
                format!("{}/api/oauth/mobile-redirect", app.base_url)
            };

            let settings_content = format!(
                "Issuer URL:          {issuer}\n\
                 Client ID:           {client_id}\n\
                 Client Secret:       {client_secret}\n\
                 Scope:               openid profile email\n\
                 Signing Algorithm:   RS256\n\
                 Mobile Redirect URI: {mobile_redirect_uri}\n\
                 Auto Register:       Enabled"
            );

            let config_json = json!({
                "oauth": {
                    "enabled": true,
                    "issuerUrl": issuer,
                    "clientId": client_id,
                    "clientSecret": client_secret,
                    "scope": "openid profile email",
                    "signingAlgorithm": "RS256",
                    "autoRegister": true,
                    "mobileOverrideEnabled": !has_mobile_deep_link,
                    "mobileRedirectUri": mobile_redirect_uri,
                }
            });
            let json_content =
                serde_json::to_string_pretty(&config_json).unwrap_or_else(|_| "{}".to_owned());

            vec![
                RenderedPresetSnippetDto {
                    id: "immich-ui".to_owned(),
                    label: "Immich OAuth UI".to_owned(),
                    language: "text".to_owned(),
                    filename: Some("immich-oauth.txt".to_owned()),
                    content: settings_content,
                },
                RenderedPresetSnippetDto {
                    id: "immich-json".to_owned(),
                    label: "immich-config.json".to_owned(),
                    language: "json".to_owned(),
                    filename: Some("immich-config.json".to_owned()),
                    content: json_content,
                },
            ]
        }
        "outline" => {
            let env_content = format!(
                "OIDC_CLIENT_ID={}\n\
                 OIDC_CLIENT_SECRET={}\n\
                 OIDC_AUTH_URI={auth_url}\n\
                 OIDC_TOKEN_URI={token_url}\n\
                 OIDC_USERINFO_URI={userinfo_url}\n\
                 OIDC_LOGOUT_URI={logout_url}\n\
                 OIDC_USERNAME_CLAIM=preferred_username\n\
                 OIDC_DISPLAY_NAME=idwick\n\
                 OIDC_SCOPES=\"openid profile email\"",
                dotenv_value(client_id),
                dotenv_value(client_secret),
            );

            vec![RenderedPresetSnippetDto {
                id: "outline-env".to_owned(),
                label: "Outline .env".to_owned(),
                language: "dotenv".to_owned(),
                filename: Some(".env".to_owned()),
                content: env_content,
            }]
        }
        "portainer" => {
            let logout_target = format!(
                "{logout_url}?post_logout_redirect_uri={}",
                percent_encode_query_value(&app.base_url)
            );
            let fields_content = format!(
                "Provider:            Custom\n\
                 Client ID:           {client_id}\n\
                 Client secret:       {client_secret}\n\
                 Authorization URL:   {auth_url}\n\
                 Access token URL:    {token_url}\n\
                 Resource URL:        {userinfo_url}\n\
                 Redirect URL:        {}\n\
                 Logout URL:          {logout_target}\n\
                 User identifier:     preferred_username\n\
                 Scopes:              openid profile email",
                app.base_url,
            );

            vec![RenderedPresetSnippetDto {
                id: "portainer-fields".to_owned(),
                label: "Portainer OAuth UI".to_owned(),
                language: "text".to_owned(),
                filename: Some("portainer-oauth.txt".to_owned()),
                content: fields_content,
            }]
        }
        "forward-auth" => {
            let caddy_content = format!(
                "{} {{\n\
                 \t# Strip any client-supplied X-Idwick-* headers before ForwardAuth so they can never be spoofed.\n\
                 \trequest_header -X-Idwick-User-Id\n\
                 \trequest_header -X-Idwick-Username\n\
                 \trequest_header -X-Idwick-Email\n\
                 \trequest_header -X-Idwick-Role\n\
                 \n\
                 \tforward_auth idwick:8080 {{\n\
                 \t\turi /api/v1/auth/forward?mode=redirect\n\
                 \t\tcopy_headers X-Idwick-User-Id X-Idwick-Username X-Idwick-Email X-Idwick-Role\n\
                 \t\theader_up X-Forwarded-Proto {{scheme}}\n\
                 \t\theader_up X-Forwarded-Host {{host}}\n\
                 \t\theader_up X-Forwarded-Uri {{uri}}\n\
                 \t}}\n\
                 \n\
                 \treverse_proxy upstream-app:3000\n\
                 }}",
                app.host_with_port,
            );

            let nginx_content = format!(
                "server {{\n\
                 \tserver_name {};\n\
                 \n\
                 \tlocation = /_idwick_auth {{\n\
                 \t\tinternal;\n\
                 \t\tproxy_pass http://idwick:8080/api/v1/auth/forward?mode=status;\n\
                 \t\tproxy_pass_request_body off;\n\
                 \t\tproxy_set_header Content-Length \"\";\n\
                 \t\tproxy_set_header X-Forwarded-Proto $scheme;\n\
                 \t\tproxy_set_header X-Forwarded-Host $http_host;\n\
                 \t\tproxy_set_header X-Forwarded-Uri $request_uri;\n\
                 \t}}\n\
                 \n\
                 \tlocation / {{\n\
                 \t\t# Strip client-supplied identity headers before forwarding.\n\
                 \t\tproxy_set_header X-Idwick-User-Id \"\";\n\
                 \t\tproxy_set_header X-Idwick-Username \"\";\n\
                 \t\tproxy_set_header X-Idwick-Email \"\";\n\
                 \t\tproxy_set_header X-Idwick-Role \"\";\n\
                 \n\
                 \t\tauth_request /_idwick_auth;\n\
                 \t\tauth_request_set $idwick_user_id $upstream_http_x_idwick_user_id;\n\
                 \t\tauth_request_set $idwick_username $upstream_http_x_idwick_username;\n\
                 \t\tauth_request_set $idwick_email $upstream_http_x_idwick_email;\n\
                 \t\tauth_request_set $idwick_role $upstream_http_x_idwick_role;\n\
                 \t\terror_page 401 = @idwick_login;\n\
                 \n\
                 \t\tproxy_set_header X-Idwick-User-Id $idwick_user_id;\n\
                 \t\tproxy_set_header X-Idwick-Username $idwick_username;\n\
                 \t\tproxy_set_header X-Idwick-Email $idwick_email;\n\
                 \t\tproxy_set_header X-Idwick-Role $idwick_role;\n\
                 \t\tproxy_pass http://upstream-app:3000;\n\
                 \t}}\n\
                 \n\
                 \tlocation @idwick_login {{\n\
                 \t\treturn 302 {issuer}/login?return_to=$scheme://$http_host$request_uri;\n\
                 \t}}\n\
                 }}",
                app.host,
            );

            let traefik_content = format!(
                "services:\n\
                   upstream-app:\n\
                     labels:\n\
                       - \"traefik.enable=true\"\n\
                       - \"traefik.http.routers.app.rule=Host(`{}`)\"\n\
                       - \"traefik.http.routers.app.middlewares=idwick-strip-headers,idwick-forward-auth\"\n\
                       # Strip incoming X-Idwick-* headers before ForwardAuth runs.\n\
                       - \"traefik.http.middlewares.idwick-strip-headers.headers.customRequestHeaders.X-Idwick-User-Id=\"\n\
                       - \"traefik.http.middlewares.idwick-strip-headers.headers.customRequestHeaders.X-Idwick-Username=\"\n\
                       - \"traefik.http.middlewares.idwick-strip-headers.headers.customRequestHeaders.X-Idwick-Email=\"\n\
                       - \"traefik.http.middlewares.idwick-strip-headers.headers.customRequestHeaders.X-Idwick-Role=\"\n\
                       - \"traefik.http.middlewares.idwick-forward-auth.forwardauth.address=http://idwick:8080/api/v1/auth/forward?mode=redirect\"\n\
                       - \"traefik.http.middlewares.idwick-forward-auth.forwardauth.trustForwardHeader=true\"\n\
                       - \"traefik.http.middlewares.idwick-forward-auth.forwardauth.authResponseHeaders=X-Idwick-User-Id,X-Idwick-Username,X-Idwick-Email,X-Idwick-Role\"",
                app.host,
            );

            let idwick_env_content = format!(
                "OIDC_ISSUER={issuer}\n\
                 SERVE_UI=true\n\
                 TRUSTED_PROXIES=127.0.0.1/32,172.16.0.0/12\n\
                 FORWARD_AUTH_ALLOWED_ORIGINS={}",
                app.origin,
            );

            vec![
                RenderedPresetSnippetDto {
                    id: "caddy".to_owned(),
                    label: "Caddy".to_owned(),
                    language: "caddyfile".to_owned(),
                    filename: Some("Caddyfile".to_owned()),
                    content: caddy_content,
                },
                RenderedPresetSnippetDto {
                    id: "nginx".to_owned(),
                    label: "Nginx".to_owned(),
                    language: "nginx".to_owned(),
                    filename: Some("nginx.conf".to_owned()),
                    content: nginx_content,
                },
                RenderedPresetSnippetDto {
                    id: "traefik".to_owned(),
                    label: "Traefik".to_owned(),
                    language: "yaml".to_owned(),
                    filename: Some("compose.override.yml".to_owned()),
                    content: traefik_content,
                },
                RenderedPresetSnippetDto {
                    id: "idwick-env".to_owned(),
                    label: "idwick .env".to_owned(),
                    language: "dotenv".to_owned(),
                    filename: Some(".env".to_owned()),
                    content: idwick_env_content,
                },
            ]
        }
        "mcp-server" => {
            let resource = &app.base_url;
            let metadata_url = format!("{resource}/.well-known/oauth-protected-resource");
            let metadata_json = serde_json::to_string_pretty(&serde_json::json!({
                "resource": resource,
                "authorization_servers": [issuer],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["openid", "profile", "email", "offline_access"],
            }))
            .unwrap_or_default();
            let www_auth = format!("Bearer resource_metadata=\"{metadata_url}\"");

            let caddy_content = format!(
                "{} {{\n\
                 \thandle /.well-known/oauth-protected-resource {{\n\
                 \t\theader Content-Type \"application/json\"\n\
                 \t\theader Cache-Control \"public, max-age=300\"\n\
                 \t\trespond `{}` 200\n\
                 \t}}\n\
                 \treverse_proxy mcp-server:8000\n\
                 }}",
                app.host, metadata_json,
            );

            let nginx_json = metadata_json.replace('\n', "").replace('\'', "\\'");
            let nginx_content = format!(
                "server {{\n\
                 \tlisten 443 ssl http2;\n\
                 \tserver_name {};\n\
                 \n\
                 \tlocation = /.well-known/oauth-protected-resource {{\n\
                 \t\tdefault_type application/json;\n\
                 \t\tadd_header Cache-Control \"public, max-age=300\" always;\n\
                 \t\treturn 200 '{}';\n\
                 \t}}\n\
                 \n\
                 \tlocation / {{\n\
                 \t\tproxy_pass http://mcp-server:8000;\n\
                 \t\tproxy_set_header Host $host;\n\
                 \t\tproxy_set_header X-Forwarded-Proto $scheme;\n\
                 \t}}\n\
                 }}",
                app.host, nginx_json,
            );

            let fastapi_content = format!(
                "from fastapi import FastAPI, HTTPException, Request\n\
                 \n\
                 app = FastAPI()\n\
                 RESOURCE = \"{}\"\n\
                 ISSUER = \"{}\"\n\
                 WWW_AUTH = 'Bearer resource_metadata=\"{}\"'\n\
                 \n\
                 @app.get(\"/.well-known/oauth-protected-resource\")\n\
                 async def protected_resource_metadata():\n\
                     return {{\n\
                         \"resource\": RESOURCE,\n\
                         \"authorization_servers\": [ISSUER],\n\
                         \"bearer_methods_supported\": [\"header\"],\n\
                         \"scopes_supported\": [\"openid\", \"profile\", \"email\", \"offline_access\"],\n\
                     }}\n\
                 \n\
                 # On missing/invalid Bearer JWT (verify iss == ISSUER and aud == RESOURCE via {}/jwks):\n\
                 def unauthorized():\n\
                     raise HTTPException(status_code=401, headers={{\"WWW-Authenticate\": WWW_AUTH}})\n",
                double_quote_escape(resource),
                double_quote_escape(issuer),
                double_quote_escape(&metadata_url),
                double_quote_escape(&format!("{issuer}/.well-known/jwks.json")),
            );

            let express_content = format!(
                "import express from \"express\";\n\
                 \n\
                 const app = express();\n\
                 const RESOURCE = \"{}\";\n\
                 const ISSUER = \"{}\";\n\
                 const WWW_AUTH = 'Bearer resource_metadata=\"{}\"';\n\
                 \n\
                 app.get(\"/.well-known/oauth-protected-resource\", (_req, res) => {{\n\
                   res.setHeader(\"Cache-Control\", \"public, max-age=300\");\n\
                   res.json({{\n\
                     resource: RESOURCE,\n\
                     authorization_servers: [ISSUER],\n\
                     bearer_methods_supported: [\"header\"],\n\
                     scopes_supported: [\"openid\", \"profile\", \"email\", \"offline_access\"],\n\
                   }});\n\
                 }});\n\
                 \n\
                 // On 401 Unauthorized, send: res.setHeader(\"WWW-Authenticate\", WWW_AUTH).status(401).end();\n",
                double_quote_escape(resource),
                double_quote_escape(issuer),
                double_quote_escape(&metadata_url),
            );

            let axum_content = format!(
                "use axum::{{Json, http::{{HeaderValue, StatusCode, header::WWW_AUTHENTICATE}}, response::IntoResponse}};\n\
                 use serde_json::json;\n\
                 \n\
                 pub async fn protected_resource_metadata() -> impl IntoResponse {{\n\
                     Json(json!({{\n\
                         \"resource\": \"{}\",\n\
                         \"authorization_servers\": [\"{}\"],\n\
                         \"bearer_methods_supported\": [\"header\"],\n\
                         \"scopes_supported\": [\"openid\", \"profile\", \"email\", \"offline_access\"],\n\
                     }}))\n\
                 }}\n\
                 \n\
                 pub fn unauthorized_challenge() -> impl IntoResponse {{\n\
                     (\n\
                         StatusCode::UNAUTHORIZED,\n\
                         [(WWW_AUTHENTICATE, HeaderValue::from_static(\"{}\"))],\n\
                     )\n\
                 }}\n",
                double_quote_escape(resource),
                double_quote_escape(issuer),
                double_quote_escape(&www_auth),
            );

            vec![
                RenderedPresetSnippetDto {
                    id: "caddy".to_owned(),
                    label: "Caddy".to_owned(),
                    language: "caddyfile".to_owned(),
                    filename: Some("Caddyfile".to_owned()),
                    content: caddy_content,
                },
                RenderedPresetSnippetDto {
                    id: "nginx".to_owned(),
                    label: "Nginx".to_owned(),
                    language: "nginx".to_owned(),
                    filename: Some("mcp.conf".to_owned()),
                    content: nginx_content,
                },
                RenderedPresetSnippetDto {
                    id: "fastapi".to_owned(),
                    label: "FastAPI (Python)".to_owned(),
                    language: "python".to_owned(),
                    filename: Some("mcp_auth.py".to_owned()),
                    content: fastapi_content,
                },
                RenderedPresetSnippetDto {
                    id: "express".to_owned(),
                    label: "Express (TypeScript)".to_owned(),
                    language: "typescript".to_owned(),
                    filename: Some("mcp-auth.ts".to_owned()),
                    content: express_content,
                },
                RenderedPresetSnippetDto {
                    id: "axum".to_owned(),
                    label: "Axum (Rust)".to_owned(),
                    language: "rust".to_owned(),
                    filename: Some("mcp_auth.rs".to_owned()),
                    content: axum_content,
                },
            ]
        }
        _ => Vec::new(),
    }
}

/// Lists all canonical self-hosted OIDC and ForwardAuth application presets (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/clients/presets",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Canonical OIDC & ForwardAuth application presets", body = AdminClientPresetsResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_client_presets(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminClientPresetsResponse>, ApiProblem> {
    let issuer = state.runtime_config.load().oidc.issuer.clone();
    Ok(Json(AdminClientPresetsResponse {
        issuer,
        presets: canonical_presets(),
    }))
}

/// Validates an application URL and renders concrete redirect URIs and injection-safe
/// setup snippets for a specific preset (admin only, CSRF-protected).
#[utoipa::path(
    post,
    path = "/api/v1/admin/clients/presets/{preset_id}/render",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("preset_id" = String, Path, description = "Preset identifier (e.g. grafana, immich, forward-auth)")),
    request_body = RenderAdminClientPresetRequest,
    responses(
        (status = 200, description = "Rendered redirect URIs and setup snippets", body = RenderAdminClientPresetResponse),
        (status = 400, description = "Invalid app_url, client_id, or client_secret", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Preset not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn render_client_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    _admin: AdminSession,
    Path(preset_id): Path<String>,
    payload: Result<Json<RenderAdminClientPresetRequest>, JsonRejection>,
) -> Result<Json<RenderAdminClientPresetResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let preset = canonical_presets()
        .into_iter()
        .find(|p| p.id == preset_id)
        .ok_or_else(|| {
            ApiProblem::not_found("preset_not_found", format!("unknown preset '{preset_id}'"))
        })?;

    let app = validate_and_normalize_app_url(&req.app_url)?;
    let client_id = if preset.kind == "forward_auth" {
        String::new()
    } else {
        match req.client_id.as_deref().map(str::trim) {
            Some(custom) if !custom.is_empty() => {
                ClientId::new(custom)
                    .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;
                custom.to_owned()
            }
            _ => preset.suggested_client_id.clone(),
        }
    };
    let client_secret = validate_optional_secret(req.client_secret.as_deref())?;

    let enabled_optional =
        resolve_optional_redirects(&preset, req.enabled_optional_redirects.as_deref());

    let mut redirect_uris: Vec<String> = preset
        .redirect_uri_templates
        .iter()
        .map(|tpl| tpl.replace("{{app_url}}", &app.base_url))
        .collect();
    for opt_uri in &enabled_optional {
        if !redirect_uris.iter().any(|existing| existing == opt_uri) {
            redirect_uris.push(opt_uri.clone());
        }
    }

    let post_logout_redirect_uris: Vec<String> = preset
        .post_logout_redirect_uri_templates
        .iter()
        .map(|tpl| tpl.replace("{{app_url}}", &app.base_url))
        .collect();

    let issuer = state.runtime_config.load().oidc.issuer.clone();
    let snippets = render_snippets(
        &preset,
        &issuer,
        &app,
        &client_id,
        &client_secret,
        &enabled_optional,
    );

    Ok(Json(RenderAdminClientPresetResponse {
        preset_id: preset.id,
        kind: preset.kind,
        issuer,
        app_url: app.base_url,
        app_origin: app.origin,
        client_id,
        is_public: preset.is_public,
        allowed_scopes: preset.allowed_scopes,
        allowed_grants: preset.allowed_grants,
        signing_algorithm: preset.signing_algorithm,
        redirect_uris,
        post_logout_redirect_uris,
        snippets,
        notes: preset.notes,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn canonical_presets_contains_all_nine_expected_apps() {
        let presets = canonical_presets();
        let ids: Vec<&str> = presets.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "grafana",
                "forgejo",
                "nextcloud",
                "opencloud",
                "immich",
                "outline",
                "portainer",
                "forward-auth",
                "mcp-server",
            ]
        );
    }

    #[test]
    fn app_url_validation_rejects_injection_and_non_loopback_http() {
        assert!(validate_and_normalize_app_url("https://grafana.example.com/").is_ok());
        assert!(validate_and_normalize_app_url("https://apps.example.com/grafana/").is_ok());
        assert!(validate_and_normalize_app_url("http://localhost:3000").is_ok());
        assert!(validate_and_normalize_app_url("http://127.0.0.1:8080").is_ok());

        let invalid = [
            "",
            "http://grafana.example.com",
            "javascript:alert(1)",
            "https://example.com\nEvil=1",
            "https://example.com';rm -rf /",
            "https://example.com$(whoami)",
            "https://example.com/path?query=1",
            "https://example.com/#frag",
            "https://user:pass@example.com",
            "https://example.com/../etc",
            "app.immich:///oauth-callback",
        ];
        for bad in invalid {
            assert!(
                validate_and_normalize_app_url(bad).is_err(),
                "expected invalid app_url to fail: {bad}"
            );
        }
    }

    #[test]
    fn shell_single_quote_neutralizes_metacharacters() {
        assert_eq!(shell_single_quote("abc'def"), "'abc'\\''def'");
        assert_eq!(shell_single_quote("$(id)`ls`"), "'$(id)`ls`'");
    }
}
