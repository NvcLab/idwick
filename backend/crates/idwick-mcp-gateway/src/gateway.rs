use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    ACR_AAL2, DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES,
    DEFAULT_MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE, DEFAULT_MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE,
    DEFAULT_MCP_SERVER_TIMEOUT_SECS, McpAccessBundle, McpAuthType, McpServer,
    McpUpstreamCredentials, UserMcpConnection, UserMcpOAuthCredentials,
};
use idwick_core::ids::{McpServerId, UserId};
use idwick_core::ports::{CacheStore, KeyCipher, Storage};
use idwick_core::secrets::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use time::Duration as TimeDuration;

use crate::client::UpstreamMcpClient;
use crate::credentials::{
    decrypt_credentials, decrypt_user_oauth_credentials, encrypt_user_oauth_credentials,
};
use crate::error::McpGatewayError;
use crate::policy::{
    is_server_accessible_with_bundles, is_step_up_required, is_tool_allowed_with_bundles,
    pattern_matches_tool,
};
use crate::protocol::{
    JSONRPC_ACCESS_DENIED, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_RATE_LIMITED, JSONRPC_STEP_UP_REQUIRED,
    JSONRPC_UPSTREAM_ERROR, JSONRPC_VERSION, JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION,
    namespace_item, namespace_resource_uri, split_namespaced_item, split_namespaced_resource_uri,
};

/// Default TTL (seconds) for caching upstream `tools/list` metadata in `CacheStore`.
pub const DEFAULT_TOOLS_CACHE_TTL_SECS: u64 = 60;

/// Runtime configuration for `McpGatewayService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpGatewayConfig {
    pub allow_private_upstreams: bool,
    pub default_timeout_secs: u32,
    pub max_response_bytes: usize,
    pub tools_cache_ttl_secs: u64,
    pub tool_rate_limit_per_minute: u32,
    pub user_rate_limit_per_minute: u32,
}

impl Default for McpGatewayConfig {
    fn default() -> Self {
        Self {
            allow_private_upstreams: false,
            default_timeout_secs: u32::try_from(DEFAULT_MCP_SERVER_TIMEOUT_SECS).unwrap_or(30),
            max_response_bytes: DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES,
            tools_cache_ttl_secs: DEFAULT_TOOLS_CACHE_TTL_SECS,
            tool_rate_limit_per_minute: DEFAULT_MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE,
            user_rate_limit_per_minute: DEFAULT_MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE,
        }
    }
}

/// Authenticated caller identity passed from `POST /mcp` into `McpGatewayService`.
#[derive(Clone)]
pub struct McpCallerContext {
    pub user_id: UserId,
    pub role: String,
    pub scopes: Vec<String>,
    /// Authentication Context Class Reference (`urn:idwick:aal:1` or `urn:idwick:aal:2`).
    pub acr: Option<String>,
    /// Present only when the caller authenticated with an OAuth 2.1 Bearer JWT.
    pub raw_bearer_token: Option<SecretString>,
}

impl std::fmt::Debug for McpCallerContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpCallerContext")
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .field("acr", &self.acr)
            .field(
                "raw_bearer_token",
                &self.raw_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Bounded outcome status for MCP tool calls (used for Prometheus metrics and audit logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpToolCallStatus {
    Ok,
    Denied,
    RateLimited,
    StepUpRequired,
    UpstreamError,
}

/// Bounded reason category for upstream MCP errors (zero PII, zero URLs/secrets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpUpstreamErrorReason {
    Timeout,
    Transport,
    SsrfBlocked,
    ResponseTooLarge,
    InvalidResponse,
    RpcError,
    Credentials,
}

impl McpUpstreamErrorReason {
    #[must_use]
    pub fn from_gateway_error(err: &McpGatewayError) -> Self {
        match err {
            McpGatewayError::UpstreamTimeout(_) => Self::Timeout,
            McpGatewayError::UpstreamTransport(_) | McpGatewayError::InvalidUrl(_) => {
                Self::Transport
            }
            McpGatewayError::SsrfBlocked(_) => Self::SsrfBlocked,
            McpGatewayError::ResponseTooLarge(_) => Self::ResponseTooLarge,
            McpGatewayError::InvalidUpstreamResponse(_) => Self::InvalidResponse,
            McpGatewayError::UpstreamRpcError { .. } => Self::RpcError,
            McpGatewayError::Credentials(_) | McpGatewayError::Storage(_) => Self::Credentials,
        }
    }
}

/// Sanitized audit metadata returned after a `tools/call` invocation (never includes secrets/args).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolCallAudit {
    pub server_id: McpServerId,
    pub slug: String,
    pub tool_name: String,
    pub success: bool,
    pub status: McpToolCallStatus,
    pub upstream_error_reason: Option<McpUpstreamErrorReason>,
}

/// Result of handling a single JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone)]
pub struct McpHandleOutcome {
    /// `None` for JSON-RPC notifications (no `id` field), which HTTP responds to with `202 Accepted`.
    pub response: Option<JsonRpcResponse>,
    /// Optional HTTP status override (e.g., `403` for step-up required, `429` for rate limited).
    pub http_status: Option<u16>,
    /// Optional `Retry-After` seconds when rate limited.
    pub retry_after_secs: Option<u64>,
    /// Populated when a `tools/call` was routed to a specific upstream server.
    pub tool_call_audit: Option<McpToolCallAudit>,
}

impl McpHandleOutcome {
    fn ok_response(response: JsonRpcResponse) -> Self {
        Self {
            response: Some(response),
            http_status: None,
            retry_after_secs: None,
            tool_call_audit: None,
        }
    }

    fn notification() -> Self {
        Self {
            response: None,
            http_status: None,
            retry_after_secs: None,
            tool_call_audit: None,
        }
    }
}

/// Connectivity test result returned by `POST /api/v1/admin/mcp-servers/{id}/test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUpstreamTestResult {
    pub ok: bool,
    pub tool_count: usize,
    pub latency_ms: u64,
    pub error: Option<String>,
}

/// Returns `true` when `server` is enabled and accessible to `caller.role`.
#[must_use]
pub fn is_server_accessible(server: &McpServer, caller: &McpCallerContext) -> bool {
    if !server.enabled {
        return false;
    }
    if server.allowed_roles.is_empty() {
        return true;
    }
    server
        .allowed_roles
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&caller.role))
}

/// Returns `true` when `raw_tool_name` is permitted by `server`'s `allowed_tools` / `denied_tools`
/// (supports `*` glob wildcards; deny always wins over allow).
#[must_use]
pub fn is_tool_allowed(server: &McpServer, raw_tool_name: &str) -> bool {
    if server
        .denied_tools
        .iter()
        .any(|d| pattern_matches_tool(d, &server.slug, raw_tool_name))
    {
        return false;
    }
    if !server.allowed_tools.is_empty()
        && !server
            .allowed_tools
            .iter()
            .any(|a| pattern_matches_tool(a, &server.slug, raw_tool_name))
    {
        return false;
    }
    true
}

/// Unified MCP Gateway service aggregating and routing MCP Streamable HTTP JSON-RPC 2.0 calls.
pub struct McpGatewayService {
    storage: Arc<dyn Storage>,
    cache: Arc<dyn CacheStore>,
    cipher: Arc<dyn KeyCipher>,
    clock: Arc<dyn Clock>,
    config: McpGatewayConfig,
    client: UpstreamMcpClient,
}

impl McpGatewayService {
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        cache: Arc<dyn CacheStore>,
        cipher: Arc<dyn KeyCipher>,
        clock: Arc<dyn Clock>,
        config: McpGatewayConfig,
    ) -> Self {
        let client = UpstreamMcpClient {
            allow_private_upstreams: config.allow_private_upstreams,
            default_timeout_secs: config.default_timeout_secs,
            max_response_bytes: config.max_response_bytes,
        };
        Self {
            storage,
            cache,
            cipher,
            clock,
            config,
            client,
        }
    }

    /// Handles a single JSON-RPC 2.0 request/notification on `POST /mcp`.
    pub async fn handle_request(
        &self,
        caller: &McpCallerContext,
        req: JsonRpcRequest,
    ) -> McpHandleOutcome {
        if req.jsonrpc != JSONRPC_VERSION {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                req.id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "jsonrpc must be '2.0'",
            ));
        }

        // JSON-RPC notifications (no `id`) receive no JSON-RPC body (HTTP 202 Accepted).
        let Some(id) = req.id else {
            return McpHandleOutcome::notification();
        };

        let params = req.params.unwrap_or_else(|| json!({}));

        match req.method.as_str() {
            "initialize" => McpHandleOutcome::ok_response(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "idwick-mcp-gateway",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )),
            "ping" => McpHandleOutcome::ok_response(JsonRpcResponse::ok(id, json!({}))),
            "tools/list" => self.handle_tools_list(caller, id).await,
            "tools/call" => self.handle_tools_call(caller, id, params).await,
            "resources/list" => self.handle_resources_list(caller, id).await,
            "resources/read" => self.handle_resources_read(caller, id, params).await,
            "prompts/list" => self.handle_prompts_list(caller, id).await,
            "prompts/get" => self.handle_prompts_get(caller, id, params).await,
            other => McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_METHOD_NOT_FOUND,
                format!("unsupported MCP method '{other}'"),
            )),
        }
    }

    /// Tests connectivity to a single upstream MCP server by invoking `tools/list` directly.
    pub async fn test_upstream(&self, server: &McpServer) -> McpUpstreamTestResult {
        let started = Instant::now();
        let auth_header = match self.resolve_auth_header(server, None).await {
            Ok(hdr) => hdr,
            Err(err) => {
                return McpUpstreamTestResult {
                    ok: false,
                    tool_count: 0,
                    latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    error: Some(err.to_string()),
                };
            }
        };

        match self
            .client
            .call_method(server, "tools/list", json!({}), auth_header)
            .await
        {
            Ok(result) => {
                let tool_count = result
                    .get("tools")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                McpUpstreamTestResult {
                    ok: true,
                    tool_count,
                    latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    error: None,
                }
            }
            Err(err) => McpUpstreamTestResult {
                ok: false,
                tool_count: 0,
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                error: Some(err.to_string()),
            },
        }
    }

    async fn load_accessible_servers_and_bundles(
        &self,
        caller: &McpCallerContext,
    ) -> Result<(Vec<McpServer>, Vec<McpAccessBundle>), McpGatewayError> {
        let mut tx = self.storage.begin_read().await?;
        let servers = tx.list_mcp_servers().await?;
        let bundles = tx.list_mcp_access_bundles().await?;
        tx.commit().await?;
        let accessible = servers
            .into_iter()
            .filter(|s| is_server_accessible_with_bundles(s, &bundles, caller))
            .collect();
        Ok((accessible, bundles))
    }

    async fn find_server_and_bundles_by_slug(
        &self,
        slug: &str,
    ) -> Result<(Option<McpServer>, Vec<McpAccessBundle>), McpGatewayError> {
        let mut tx = self.storage.begin_read().await?;
        let server = tx.find_mcp_server_by_slug(slug).await?;
        let bundles = tx.list_mcp_access_bundles().await?;
        tx.commit().await?;
        Ok((server, bundles))
    }

    async fn resolve_delegated_oauth_header(
        &self,
        server: &McpServer,
        caller: &McpCallerContext,
    ) -> Result<(String, SecretString), McpGatewayError> {
        let mut tx = self.storage.begin_read().await?;
        let conn = tx
            .find_user_mcp_connection(caller.user_id, server.id)
            .await?;
        tx.commit().await?;

        let Some(conn) = conn else {
            return Err(McpGatewayError::Credentials(
                "no delegated OAuth connection configured for this MCP server".into(),
            ));
        };

        let creds = decrypt_user_oauth_credentials(
            self.cipher.as_ref(),
            conn.kek_version,
            &conn.encrypted_credentials,
        )?;

        let now = self.clock.now();
        let effective_expires = creds.expires_at.or(conn.expires_at);
        let is_expired = effective_expires.is_some_and(|exp| exp <= now);

        if !is_expired {
            return Ok((
                "Authorization".to_owned(),
                SecretString::from(format!("Bearer {}", creds.access_token.expose_secret())),
            ));
        }

        // Attempt transparent refresh if refresh_token + token_url are present (SSRF-validated).
        let (Some(refresh_token), Some(token_url)) =
            (creds.refresh_token.as_ref(), creds.token_url.as_deref())
        else {
            return Err(McpGatewayError::Credentials(
                "delegated OAuth access token expired and cannot be refreshed".into(),
            ));
        };

        let refreshed = self
            .client
            .refresh_oauth_token(
                token_url,
                refresh_token,
                creds.client_id.as_deref(),
                creds.client_secret.as_ref(),
            )
            .await?;

        let new_expires_at = refreshed
            .expires_in
            .filter(|&secs| secs > 0)
            .map(|secs| now + TimeDuration::seconds(secs));

        let updated_creds = UserMcpOAuthCredentials {
            access_token: refreshed.access_token.clone(),
            refresh_token: refreshed.refresh_token.or(creds.refresh_token),
            token_url: creds.token_url,
            client_id: creds.client_id,
            client_secret: creds.client_secret,
            expires_at: new_expires_at,
        };

        let (kek_version, encrypted_credentials) =
            encrypt_user_oauth_credentials(self.cipher.as_ref(), &updated_creds)?;

        let updated_conn = UserMcpConnection {
            kek_version,
            encrypted_credentials,
            expires_at: new_expires_at,
            updated_at: now,
            ..conn
        };

        let mut tx = self.storage.begin().await?;
        tx.upsert_user_mcp_connection(&updated_conn).await?;
        tx.commit().await?;

        Ok((
            "Authorization".to_owned(),
            SecretString::from(format!("Bearer {}", refreshed.access_token.expose_secret())),
        ))
    }

    async fn resolve_auth_header(
        &self,
        server: &McpServer,
        caller: Option<&McpCallerContext>,
    ) -> Result<Option<(String, SecretString)>, McpGatewayError> {
        match server.auth_type {
            McpAuthType::None => Ok(None),
            McpAuthType::BearerStatic => {
                let (Some(kv), Some(ct)) = (server.kek_version, &server.encrypted_credentials)
                else {
                    return Err(McpGatewayError::Credentials(
                        "upstream is configured for bearer_static but has no stored credentials"
                            .into(),
                    ));
                };
                match decrypt_credentials(self.cipher.as_ref(), kv, ct)? {
                    McpUpstreamCredentials::BearerStatic { token } => Ok(Some((
                        "Authorization".to_owned(),
                        SecretString::from(format!("Bearer {}", token.expose_secret())),
                    ))),
                    McpUpstreamCredentials::HeaderStatic { .. } => {
                        Err(McpGatewayError::Credentials(
                            "stored credential kind does not match bearer_static".into(),
                        ))
                    }
                }
            }
            McpAuthType::HeaderStatic => {
                let (Some(kv), Some(ct)) = (server.kek_version, &server.encrypted_credentials)
                else {
                    return Err(McpGatewayError::Credentials(
                        "upstream is configured for header_static but has no stored credentials"
                            .into(),
                    ));
                };
                match decrypt_credentials(self.cipher.as_ref(), kv, ct)? {
                    McpUpstreamCredentials::HeaderStatic {
                        header_name,
                        header_value,
                    } => Ok(Some((header_name, header_value))),
                    McpUpstreamCredentials::BearerStatic { .. } => {
                        Err(McpGatewayError::Credentials(
                            "stored credential kind does not match header_static".into(),
                        ))
                    }
                }
            }
            McpAuthType::OauthDelegated => {
                let Some(caller) = caller else {
                    // Admin connectivity tests run without a user connection.
                    return Ok(None);
                };
                self.resolve_delegated_oauth_header(server, caller)
                    .await
                    .map(Some)
            }
        }
    }

    async fn fetch_upstream_tools(
        &self,
        server: &McpServer,
        caller: &McpCallerContext,
    ) -> Result<Vec<Value>, McpGatewayError> {
        let can_cache =
            server.auth_type != McpAuthType::OauthDelegated && self.config.tools_cache_ttl_secs > 0;
        let cache_key = format!(
            "mcp_gw:tools:{}:{}",
            server.id,
            server.updated_at.unix_timestamp_nanos()
        );

        if can_cache
            && let Ok(Some(cached)) = self.cache.get(&cache_key).await
            && let Ok(tools) = serde_json::from_str::<Vec<Value>>(&cached)
        {
            return Ok(tools);
        }

        let auth_header = self.resolve_auth_header(server, Some(caller)).await?;
        let result = self
            .client
            .call_method(server, "tools/list", json!({}), auth_header)
            .await?;

        let tools = result
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        if can_cache && let Ok(serialized) = serde_json::to_string(&tools) {
            let _ = self
                .cache
                .set_ex(
                    &cache_key,
                    &serialized,
                    Duration::from_secs(self.config.tools_cache_ttl_secs),
                )
                .await;
        }

        Ok(tools)
    }

    async fn handle_tools_list(&self, caller: &McpCallerContext, id: Value) -> McpHandleOutcome {
        let (servers, bundles) = match self.load_accessible_servers_and_bundles(caller).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(error = %err, "failed to load MCP servers for tools/list");
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to load registered MCP servers",
                ));
            }
        };

        let futures = servers
            .iter()
            .map(|server| async move { (server, self.fetch_upstream_tools(server, caller).await) });
        let results = join_all(futures).await;

        let mut aggregated = Vec::new();
        for (server, outcome) in results {
            match outcome {
                Ok(tools) => {
                    for mut tool in tools {
                        let Some(raw_name) =
                            tool.get("name").and_then(Value::as_str).map(str::to_owned)
                        else {
                            continue;
                        };
                        if !is_tool_allowed_with_bundles(server, &bundles, caller, &raw_name) {
                            continue;
                        }
                        if let Some(obj) = tool.as_object_mut() {
                            obj.insert(
                                "name".to_owned(),
                                Value::String(namespace_item(&server.slug, &raw_name)),
                            );
                        }
                        aggregated.push(tool);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        slug = %server.slug,
                        error = %err,
                        "skipping failing upstream MCP server during tools/list aggregation"
                    );
                }
            }
        }

        McpHandleOutcome::ok_response(JsonRpcResponse::ok(id, json!({ "tools": aggregated })))
    }

    /// Returns a client-safe error description without exposing internal storage or KEK details.
    fn client_safe_error_message(err: &McpGatewayError) -> String {
        match err {
            McpGatewayError::Storage(_) => {
                "internal storage error while processing MCP request".to_owned()
            }
            McpGatewayError::Credentials(msg)
                if msg.starts_with("decryption failed")
                    || msg.starts_with("encryption failed")
                    || msg.starts_with("corrupted ") =>
            {
                "upstream MCP server credentials could not be decrypted".to_owned()
            }
            other => other.to_string(),
        }
    }

    async fn check_user_rate_limit(&self, caller: &McpCallerContext) -> Option<u64> {
        if self.config.user_rate_limit_per_minute == 0 {
            return None;
        }
        let now = self.clock.now();
        let window = Duration::from_secs(60);
        let user_key = format!("mcp_gw:rl:user:{}", caller.user_id);
        match self
            .cache
            .check_rate_limit(
                &user_key,
                u64::from(self.config.user_rate_limit_per_minute),
                window,
                now,
            )
            .await
        {
            Ok(outcome) if !outcome.allowed => Some(outcome.reset_after_secs.max(1)),
            Ok(_) => None,
            Err(err) => {
                tracing::warn!(error = %err, "MCP per-user rate-limit check failed");
                None
            }
        }
    }

    async fn check_tool_rate_limits(
        &self,
        caller: &McpCallerContext,
        server_slug: &str,
        raw_tool_name: &str,
    ) -> Option<u64> {
        if let Some(retry_after) = self.check_user_rate_limit(caller).await {
            return Some(retry_after);
        }

        if self.config.tool_rate_limit_per_minute > 0 {
            let now = self.clock.now();
            let window = Duration::from_secs(60);
            let tool_key = format!(
                "mcp_gw:rl:tool:{}:{server_slug}:{raw_tool_name}",
                caller.user_id
            );
            match self
                .cache
                .check_rate_limit(
                    &tool_key,
                    u64::from(self.config.tool_rate_limit_per_minute),
                    window,
                    now,
                )
                .await
            {
                Ok(outcome) if !outcome.allowed => return Some(outcome.reset_after_secs.max(1)),
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, slug = %server_slug, "MCP per-tool rate-limit check failed");
                }
            }
        }

        None
    }

    async fn handle_tools_call(
        &self,
        caller: &McpCallerContext,
        id: Value,
        mut params: Value,
    ) -> McpHandleOutcome {
        let Some(namespaced_name) = params
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "tools/call requires string 'name' parameter",
            ));
        };

        let Some((slug, raw_tool_name)) = split_namespaced_item(&namespaced_name) else {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "tool name must be namespaced as '<server_slug>__<tool_name>'",
            ));
        };

        let (server, bundles) = match self.find_server_and_bundles_by_slug(slug).await {
            Ok((Some(s), b)) => (s, b),
            Ok((None, _)) => {
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!("unknown MCP upstream server '{slug}'"),
                ));
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to look up MCP server");
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to look up MCP upstream server",
                ));
            }
        };

        if !is_tool_allowed_with_bundles(&server, &bundles, caller, raw_tool_name) {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_ACCESS_DENIED,
                    "MCP server or tool is disabled or not permitted for this caller",
                )),
                http_status: None,
                retry_after_secs: None,
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: false,
                    status: McpToolCallStatus::Denied,
                    upstream_error_reason: None,
                }),
            };
        }

        // Step-Up guardrail: high-risk tools require AAL2 (`urn:idwick:aal:2`).
        if is_step_up_required(&server, &bundles, caller, raw_tool_name)
            && caller.acr.as_deref() != Some(ACR_AAL2)
        {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err_with_data(
                    id,
                    JSONRPC_STEP_UP_REQUIRED,
                    "insufficient_assurance: step-up authentication (AAL2) required for this tool",
                    json!({
                        "error": "insufficient_assurance",
                        "required_acr": ACR_AAL2,
                    }),
                )),
                http_status: Some(403),
                retry_after_secs: None,
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: false,
                    status: McpToolCallStatus::StepUpRequired,
                    upstream_error_reason: None,
                }),
            };
        }

        // Per-user and per-tool sliding-window rate limits backed by CacheStore.
        if let Some(retry_after) = self
            .check_tool_rate_limits(caller, &server.slug, raw_tool_name)
            .await
        {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err_with_data(
                    id,
                    JSONRPC_RATE_LIMITED,
                    "MCP tool rate limit exceeded",
                    json!({
                        "error": "rate_limited",
                        "retry_after_secs": retry_after,
                    }),
                )),
                http_status: Some(429),
                retry_after_secs: Some(retry_after),
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: false,
                    status: McpToolCallStatus::RateLimited,
                    upstream_error_reason: None,
                }),
            };
        }

        if let Some(obj) = params.as_object_mut() {
            obj.insert("name".to_owned(), Value::String(raw_tool_name.to_owned()));
        }

        let auth_header = match self.resolve_auth_header(&server, Some(caller)).await {
            Ok(hdr) => hdr,
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "failed to resolve MCP upstream credentials");
                let (rpc_code, status, reason) = if server.auth_type == McpAuthType::OauthDelegated
                    && matches!(err, McpGatewayError::Credentials(_))
                {
                    (
                        JSONRPC_ACCESS_DENIED,
                        McpToolCallStatus::Denied,
                        Some(McpUpstreamErrorReason::Credentials),
                    )
                } else {
                    (
                        JSONRPC_UPSTREAM_ERROR,
                        McpToolCallStatus::UpstreamError,
                        Some(McpUpstreamErrorReason::from_gateway_error(&err)),
                    )
                };
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        rpc_code,
                        Self::client_safe_error_message(&err),
                    )),
                    http_status: None,
                    retry_after_secs: None,
                    tool_call_audit: Some(McpToolCallAudit {
                        server_id: server.id,
                        slug: server.slug,
                        tool_name: raw_tool_name.to_owned(),
                        success: false,
                        status,
                        upstream_error_reason: reason,
                    }),
                };
            }
        };

        match self
            .client
            .call_method(&server, "tools/call", params, auth_header)
            .await
        {
            Ok(result) => McpHandleOutcome {
                response: Some(JsonRpcResponse::ok(id, result)),
                http_status: None,
                retry_after_secs: None,
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: true,
                    status: McpToolCallStatus::Ok,
                    upstream_error_reason: None,
                }),
            },
            Err(McpGatewayError::UpstreamRpcError { code, message }) => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(id, code, message)),
                http_status: None,
                retry_after_secs: None,
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: false,
                    status: McpToolCallStatus::UpstreamError,
                    upstream_error_reason: Some(McpUpstreamErrorReason::RpcError),
                }),
            },
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "upstream tools/call failed");
                let reason = McpUpstreamErrorReason::from_gateway_error(&err);
                McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_UPSTREAM_ERROR,
                        Self::client_safe_error_message(&err),
                    )),
                    http_status: None,
                    retry_after_secs: None,
                    tool_call_audit: Some(McpToolCallAudit {
                        server_id: server.id,
                        slug: server.slug,
                        tool_name: raw_tool_name.to_owned(),
                        success: false,
                        status: McpToolCallStatus::UpstreamError,
                        upstream_error_reason: Some(reason),
                    }),
                }
            }
        }
    }

    async fn handle_resources_list(
        &self,
        caller: &McpCallerContext,
        id: Value,
    ) -> McpHandleOutcome {
        let (servers, _bundles) = match self.load_accessible_servers_and_bundles(caller).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(error = %err, "failed to load MCP servers for resources/list");
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to load registered MCP servers",
                ));
            }
        };

        let futures = servers.iter().map(|server| async move {
            let auth_header = self.resolve_auth_header(server, Some(caller)).await?;
            let res = self
                .client
                .call_method(server, "resources/list", json!({}), auth_header)
                .await?;
            Ok::<_, McpGatewayError>((server, res))
        });

        let mut aggregated = Vec::new();
        for outcome in join_all(futures).await {
            match outcome {
                Ok((server, result)) => {
                    let resources = result
                        .get("resources")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    for mut resource in resources {
                        let Some(raw_uri) = resource
                            .get("uri")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                        else {
                            continue;
                        };
                        if let Some(obj) = resource.as_object_mut() {
                            obj.insert(
                                "uri".to_owned(),
                                Value::String(namespace_resource_uri(&server.slug, &raw_uri)),
                            );
                        }
                        aggregated.push(resource);
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "skipping failing upstream during resources/list");
                }
            }
        }

        McpHandleOutcome::ok_response(JsonRpcResponse::ok(id, json!({ "resources": aggregated })))
    }

    async fn handle_resources_read(
        &self,
        caller: &McpCallerContext,
        id: Value,
        mut params: Value,
    ) -> McpHandleOutcome {
        let Some(namespaced_uri) = params.get("uri").and_then(Value::as_str).map(str::to_owned)
        else {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "resources/read requires string 'uri' parameter",
            ));
        };

        let Some((slug, raw_uri)) = split_namespaced_resource_uri(&namespaced_uri) else {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "resource uri must be namespaced as '<server_slug>::<uri>'",
            ));
        };

        let (server, bundles) = match self.find_server_and_bundles_by_slug(slug).await {
            Ok((Some(s), b)) => (s, b),
            Ok((None, _)) => {
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!("unknown MCP upstream server '{slug}'"),
                ));
            }
            Err(_) => {
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to look up MCP upstream server",
                ));
            }
        };

        if !is_server_accessible_with_bundles(&server, &bundles, caller) {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_ACCESS_DENIED,
                "MCP server is disabled or not permitted for this caller",
            ));
        }

        if let Some(retry_after) = self.check_user_rate_limit(caller).await {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err_with_data(
                    id,
                    JSONRPC_RATE_LIMITED,
                    "MCP rate limit exceeded",
                    json!({
                        "error": "rate_limited",
                        "retry_after_secs": retry_after,
                    }),
                )),
                http_status: Some(429),
                retry_after_secs: Some(retry_after),
                tool_call_audit: None,
            };
        }

        if let Some(obj) = params.as_object_mut() {
            obj.insert("uri".to_owned(), Value::String(raw_uri.to_owned()));
        }

        let auth_header = match self.resolve_auth_header(&server, Some(caller)).await {
            Ok(hdr) => hdr,
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "failed to resolve MCP upstream credentials for resources/read");
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_ACCESS_DENIED,
                    Self::client_safe_error_message(&err),
                ));
            }
        };

        match self
            .client
            .call_method(&server, "resources/read", params, auth_header)
            .await
        {
            Ok(result) => McpHandleOutcome::ok_response(JsonRpcResponse::ok(id, result)),
            Err(McpGatewayError::UpstreamRpcError { code, message }) => {
                McpHandleOutcome::ok_response(JsonRpcResponse::err(id, code, message))
            }
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "upstream resources/read failed");
                McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_UPSTREAM_ERROR,
                    Self::client_safe_error_message(&err),
                ))
            }
        }
    }

    async fn handle_prompts_list(&self, caller: &McpCallerContext, id: Value) -> McpHandleOutcome {
        let (servers, _bundles) = match self.load_accessible_servers_and_bundles(caller).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(error = %err, "failed to load MCP servers for prompts/list");
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to load registered MCP servers",
                ));
            }
        };

        let futures = servers.iter().map(|server| async move {
            let auth_header = self.resolve_auth_header(server, Some(caller)).await?;
            let res = self
                .client
                .call_method(server, "prompts/list", json!({}), auth_header)
                .await?;
            Ok::<_, McpGatewayError>((server, res))
        });

        let mut aggregated = Vec::new();
        for outcome in join_all(futures).await {
            match outcome {
                Ok((server, result)) => {
                    let prompts = result
                        .get("prompts")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    for mut prompt in prompts {
                        let Some(raw_name) = prompt
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                        else {
                            continue;
                        };
                        if let Some(obj) = prompt.as_object_mut() {
                            obj.insert(
                                "name".to_owned(),
                                Value::String(namespace_item(&server.slug, &raw_name)),
                            );
                        }
                        aggregated.push(prompt);
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "skipping failing upstream during prompts/list");
                }
            }
        }

        McpHandleOutcome::ok_response(JsonRpcResponse::ok(id, json!({ "prompts": aggregated })))
    }

    async fn handle_prompts_get(
        &self,
        caller: &McpCallerContext,
        id: Value,
        mut params: Value,
    ) -> McpHandleOutcome {
        let Some(namespaced_name) = params
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "prompts/get requires string 'name' parameter",
            ));
        };

        let Some((slug, raw_name)) = split_namespaced_item(&namespaced_name) else {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_INVALID_PARAMS,
                "prompt name must be namespaced as '<server_slug>__<prompt_name>'",
            ));
        };

        let (server, bundles) = match self.find_server_and_bundles_by_slug(slug).await {
            Ok((Some(s), b)) => (s, b),
            Ok((None, _)) => {
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!("unknown MCP upstream server '{slug}'"),
                ));
            }
            Err(_) => {
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to look up MCP upstream server",
                ));
            }
        };

        if !is_server_accessible_with_bundles(&server, &bundles, caller) {
            return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                id,
                JSONRPC_ACCESS_DENIED,
                "MCP server is disabled or not permitted for this caller",
            ));
        }

        if let Some(retry_after) = self.check_user_rate_limit(caller).await {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err_with_data(
                    id,
                    JSONRPC_RATE_LIMITED,
                    "MCP rate limit exceeded",
                    json!({
                        "error": "rate_limited",
                        "retry_after_secs": retry_after,
                    }),
                )),
                http_status: Some(429),
                retry_after_secs: Some(retry_after),
                tool_call_audit: None,
            };
        }

        if let Some(obj) = params.as_object_mut() {
            obj.insert("name".to_owned(), Value::String(raw_name.to_owned()));
        }

        let auth_header = match self.resolve_auth_header(&server, Some(caller)).await {
            Ok(hdr) => hdr,
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "failed to resolve MCP upstream credentials for prompts/get");
                return McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_ACCESS_DENIED,
                    Self::client_safe_error_message(&err),
                ));
            }
        };

        match self
            .client
            .call_method(&server, "prompts/get", params, auth_header)
            .await
        {
            Ok(result) => McpHandleOutcome::ok_response(JsonRpcResponse::ok(id, result)),
            Err(McpGatewayError::UpstreamRpcError { code, message }) => {
                McpHandleOutcome::ok_response(JsonRpcResponse::err(id, code, message))
            }
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "upstream prompts/get failed");
                McpHandleOutcome::ok_response(JsonRpcResponse::err(
                    id,
                    JSONRPC_UPSTREAM_ERROR,
                    Self::client_safe_error_message(&err),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use idwick_core::CoreError;

    use super::*;

    #[test]
    fn client_safe_error_message_sanitizes_internal_storage_and_vault_errors() {
        let storage_err = McpGatewayError::Storage(CoreError::Storage(
            "postgres connection refused at 10.0.0.5:5432".into(),
        ));
        let sanitized_storage = McpGatewayService::client_safe_error_message(&storage_err);
        assert!(!sanitized_storage.contains("postgres"));
        assert!(!sanitized_storage.contains("10.0.0.5"));

        let decrypt_err = McpGatewayError::Credentials(
            "decryption failed: AEAD tag mismatch for kek_version=2".into(),
        );
        let sanitized_decrypt = McpGatewayService::client_safe_error_message(&decrypt_err);
        assert!(!sanitized_decrypt.contains("AEAD"));
        assert!(!sanitized_decrypt.contains("kek_version"));

        let user_oauth_err = McpGatewayError::Credentials(
            "no delegated OAuth connection configured for this MCP server".into(),
        );
        assert_eq!(
            McpGatewayService::client_safe_error_message(&user_oauth_err),
            "credential vault error: no delegated OAuth connection configured for this MCP server"
        );
    }
}
