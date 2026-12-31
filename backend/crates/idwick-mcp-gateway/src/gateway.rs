use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use idwick_core::domain::{
    DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES, DEFAULT_MCP_SERVER_TIMEOUT_SECS, McpAuthType,
    McpServer, McpUpstreamCredentials,
};
use idwick_core::ids::{McpServerId, UserId};
use idwick_core::ports::{CacheStore, KeyCipher, Storage};
use idwick_core::secrets::{ExposeSecret, SecretString};
use serde_json::{Value, json};

use crate::client::UpstreamMcpClient;
use crate::credentials::decrypt_credentials;
use crate::error::McpGatewayError;
use crate::protocol::{
    JSONRPC_ACCESS_DENIED, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_UPSTREAM_ERROR, JSONRPC_VERSION, JsonRpcRequest,
    JsonRpcResponse, MCP_PROTOCOL_VERSION, namespace_item, namespace_resource_uri,
    split_namespaced_item, split_namespaced_resource_uri,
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
}

impl Default for McpGatewayConfig {
    fn default() -> Self {
        Self {
            allow_private_upstreams: false,
            default_timeout_secs: u32::try_from(DEFAULT_MCP_SERVER_TIMEOUT_SECS).unwrap_or(30),
            max_response_bytes: DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES,
            tools_cache_ttl_secs: DEFAULT_TOOLS_CACHE_TTL_SECS,
        }
    }
}

/// Authenticated caller identity passed from `POST /mcp` into `McpGatewayService`.
#[derive(Clone)]
pub struct McpCallerContext {
    pub user_id: UserId,
    pub role: String,
    pub scopes: Vec<String>,
    /// Present only when the caller authenticated with an OAuth 2.1 Bearer JWT and may be
    /// forwarded to upstreams configured with `auth_type = oauth_delegated`.
    pub raw_bearer_token: Option<SecretString>,
}

impl std::fmt::Debug for McpCallerContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpCallerContext")
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .field(
                "raw_bearer_token",
                &self.raw_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Sanitized audit metadata returned after a `tools/call` invocation (never includes secrets/args).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolCallAudit {
    pub server_id: McpServerId,
    pub slug: String,
    pub tool_name: String,
    pub success: bool,
}

/// Result of handling a single JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone)]
pub struct McpHandleOutcome {
    /// `None` for JSON-RPC notifications (no `id` field), which HTTP responds to with `202 Accepted`.
    pub response: Option<JsonRpcResponse>,
    /// Populated when a `tools/call` was routed to a specific upstream server.
    pub tool_call_audit: Option<McpToolCallAudit>,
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

/// Returns `true` when `raw_tool_name` is permitted by `server`'s `allowed_tools` / `denied_tools`.
#[must_use]
pub fn is_tool_allowed(server: &McpServer, raw_tool_name: &str) -> bool {
    if server.denied_tools.iter().any(|d| d == raw_tool_name) {
        return false;
    }
    if !server.allowed_tools.is_empty() && !server.allowed_tools.iter().any(|a| a == raw_tool_name)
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
    config: McpGatewayConfig,
    client: UpstreamMcpClient,
}

impl McpGatewayService {
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        cache: Arc<dyn CacheStore>,
        cipher: Arc<dyn KeyCipher>,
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
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    req.id.unwrap_or(Value::Null),
                    JSONRPC_INVALID_REQUEST,
                    "jsonrpc must be '2.0'",
                )),
                tool_call_audit: None,
            };
        }

        // JSON-RPC notifications (no `id`) receive no JSON-RPC body (HTTP 202 Accepted).
        let Some(id) = req.id else {
            return McpHandleOutcome {
                response: None,
                tool_call_audit: None,
            };
        };

        let params = req.params.unwrap_or_else(|| json!({}));

        match req.method.as_str() {
            "initialize" => McpHandleOutcome {
                response: Some(JsonRpcResponse::ok(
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
                tool_call_audit: None,
            },
            "ping" => McpHandleOutcome {
                response: Some(JsonRpcResponse::ok(id, json!({}))),
                tool_call_audit: None,
            },
            "tools/list" => self.handle_tools_list(caller, id).await,
            "tools/call" => self.handle_tools_call(caller, id, params).await,
            "resources/list" => self.handle_resources_list(caller, id).await,
            "resources/read" => self.handle_resources_read(caller, id, params).await,
            "prompts/list" => self.handle_prompts_list(caller, id).await,
            "prompts/get" => self.handle_prompts_get(caller, id, params).await,
            other => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_METHOD_NOT_FOUND,
                    format!("unsupported MCP method '{other}'"),
                )),
                tool_call_audit: None,
            },
        }
    }

    /// Tests connectivity to a single upstream MCP server by invoking `tools/list` directly.
    pub async fn test_upstream(&self, server: &McpServer) -> McpUpstreamTestResult {
        let started = Instant::now();
        let auth_header = match self.resolve_auth_header(server, None) {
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

    async fn load_accessible_servers(
        &self,
        caller: &McpCallerContext,
    ) -> Result<Vec<McpServer>, McpGatewayError> {
        let mut tx = self.storage.begin().await?;
        let servers = tx.list_mcp_servers().await?;
        tx.commit().await?;
        Ok(servers
            .into_iter()
            .filter(|s| is_server_accessible(s, caller))
            .collect())
    }

    async fn find_server_by_slug(&self, slug: &str) -> Result<Option<McpServer>, McpGatewayError> {
        let mut tx = self.storage.begin().await?;
        let server = tx.find_mcp_server_by_slug(slug).await?;
        tx.commit().await?;
        Ok(server)
    }

    fn resolve_auth_header(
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
                if let Some(token) = caller.and_then(|c| c.raw_bearer_token.as_ref()) {
                    Ok(Some((
                        "Authorization".to_owned(),
                        SecretString::from(format!("Bearer {}", token.expose_secret())),
                    )))
                } else {
                    Ok(None)
                }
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

        let auth_header = self.resolve_auth_header(server, Some(caller))?;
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
        let servers = match self.load_accessible_servers(caller).await {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(error = %err, "failed to load MCP servers for tools/list");
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to load registered MCP servers",
                    )),
                    tool_call_audit: None,
                };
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
                        if !is_tool_allowed(server, &raw_name) {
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

        McpHandleOutcome {
            response: Some(JsonRpcResponse::ok(id, json!({ "tools": aggregated }))),
            tool_call_audit: None,
        }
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
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call requires string 'name' parameter",
                )),
                tool_call_audit: None,
            };
        };

        let Some((slug, raw_tool_name)) = split_namespaced_item(&namespaced_name) else {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tool name must be namespaced as '<server_slug>__<tool_name>'",
                )),
                tool_call_audit: None,
            };
        };

        let server = match self.find_server_by_slug(slug).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("unknown MCP upstream server '{slug}'"),
                    )),
                    tool_call_audit: None,
                };
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to look up MCP server");
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to look up MCP upstream server",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        if !is_server_accessible(&server, caller) || !is_tool_allowed(&server, raw_tool_name) {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_ACCESS_DENIED,
                    "MCP server or tool is disabled or not permitted for this caller",
                )),
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: false,
                }),
            };
        }

        if let Some(obj) = params.as_object_mut() {
            obj.insert("name".to_owned(), Value::String(raw_tool_name.to_owned()));
        }

        let auth_header = match self.resolve_auth_header(&server, Some(caller)) {
            Ok(hdr) => hdr,
            Err(err) => {
                tracing::error!(slug = %server.slug, error = %err, "failed to resolve MCP upstream credentials");
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to resolve upstream server credentials",
                    )),
                    tool_call_audit: Some(McpToolCallAudit {
                        server_id: server.id,
                        slug: server.slug,
                        tool_name: raw_tool_name.to_owned(),
                        success: false,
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
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: true,
                }),
            },
            Err(McpGatewayError::UpstreamRpcError { code, message }) => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(id, code, message)),
                tool_call_audit: Some(McpToolCallAudit {
                    server_id: server.id,
                    slug: server.slug,
                    tool_name: raw_tool_name.to_owned(),
                    success: false,
                }),
            },
            Err(err) => {
                tracing::warn!(slug = %server.slug, error = %err, "upstream tools/call failed");
                McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_UPSTREAM_ERROR,
                        err.to_string(),
                    )),
                    tool_call_audit: Some(McpToolCallAudit {
                        server_id: server.id,
                        slug: server.slug,
                        tool_name: raw_tool_name.to_owned(),
                        success: false,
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
        let servers = match self.load_accessible_servers(caller).await {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(error = %err, "failed to load MCP servers for resources/list");
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to load registered MCP servers",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        let futures = servers.iter().map(|server| async move {
            let auth_header = self.resolve_auth_header(server, Some(caller))?;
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

        McpHandleOutcome {
            response: Some(JsonRpcResponse::ok(id, json!({ "resources": aggregated }))),
            tool_call_audit: None,
        }
    }

    async fn handle_resources_read(
        &self,
        caller: &McpCallerContext,
        id: Value,
        mut params: Value,
    ) -> McpHandleOutcome {
        let Some(namespaced_uri) = params.get("uri").and_then(Value::as_str).map(str::to_owned)
        else {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "resources/read requires string 'uri' parameter",
                )),
                tool_call_audit: None,
            };
        };

        let Some((slug, raw_uri)) = split_namespaced_resource_uri(&namespaced_uri) else {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "resource uri must be namespaced as '<server_slug>::<uri>'",
                )),
                tool_call_audit: None,
            };
        };

        let server = match self.find_server_by_slug(slug).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("unknown MCP upstream server '{slug}'"),
                    )),
                    tool_call_audit: None,
                };
            }
            Err(_) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to look up MCP upstream server",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        if !is_server_accessible(&server, caller) {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_ACCESS_DENIED,
                    "MCP server is disabled or not permitted for this caller",
                )),
                tool_call_audit: None,
            };
        }

        if let Some(obj) = params.as_object_mut() {
            obj.insert("uri".to_owned(), Value::String(raw_uri.to_owned()));
        }

        let auth_header = match self.resolve_auth_header(&server, Some(caller)) {
            Ok(hdr) => hdr,
            Err(_) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to resolve upstream server credentials",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        match self
            .client
            .call_method(&server, "resources/read", params, auth_header)
            .await
        {
            Ok(result) => McpHandleOutcome {
                response: Some(JsonRpcResponse::ok(id, result)),
                tool_call_audit: None,
            },
            Err(McpGatewayError::UpstreamRpcError { code, message }) => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(id, code, message)),
                tool_call_audit: None,
            },
            Err(err) => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_UPSTREAM_ERROR,
                    err.to_string(),
                )),
                tool_call_audit: None,
            },
        }
    }

    async fn handle_prompts_list(&self, caller: &McpCallerContext, id: Value) -> McpHandleOutcome {
        let servers = match self.load_accessible_servers(caller).await {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(error = %err, "failed to load MCP servers for prompts/list");
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to load registered MCP servers",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        let futures = servers.iter().map(|server| async move {
            let auth_header = self.resolve_auth_header(server, Some(caller))?;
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

        McpHandleOutcome {
            response: Some(JsonRpcResponse::ok(id, json!({ "prompts": aggregated }))),
            tool_call_audit: None,
        }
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
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "prompts/get requires string 'name' parameter",
                )),
                tool_call_audit: None,
            };
        };

        let Some((slug, raw_name)) = split_namespaced_item(&namespaced_name) else {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "prompt name must be namespaced as '<server_slug>__<prompt_name>'",
                )),
                tool_call_audit: None,
            };
        };

        let server = match self.find_server_by_slug(slug).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("unknown MCP upstream server '{slug}'"),
                    )),
                    tool_call_audit: None,
                };
            }
            Err(_) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to look up MCP upstream server",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        if !is_server_accessible(&server, caller) {
            return McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_ACCESS_DENIED,
                    "MCP server is disabled or not permitted for this caller",
                )),
                tool_call_audit: None,
            };
        }

        if let Some(obj) = params.as_object_mut() {
            obj.insert("name".to_owned(), Value::String(raw_name.to_owned()));
        }

        let auth_header = match self.resolve_auth_header(&server, Some(caller)) {
            Ok(hdr) => hdr,
            Err(_) => {
                return McpHandleOutcome {
                    response: Some(JsonRpcResponse::err(
                        id,
                        JSONRPC_INTERNAL_ERROR,
                        "failed to resolve upstream server credentials",
                    )),
                    tool_call_audit: None,
                };
            }
        };

        match self
            .client
            .call_method(&server, "prompts/get", params, auth_header)
            .await
        {
            Ok(result) => McpHandleOutcome {
                response: Some(JsonRpcResponse::ok(id, result)),
                tool_call_audit: None,
            },
            Err(McpGatewayError::UpstreamRpcError { code, message }) => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(id, code, message)),
                tool_call_audit: None,
            },
            Err(err) => McpHandleOutcome {
                response: Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_UPSTREAM_ERROR,
                    err.to_string(),
                )),
                tool_call_audit: None,
            },
        }
    }
}
