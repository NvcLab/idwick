use std::time::Duration;

use idwick_core::domain::McpServer;
use idwick_core::secrets::{ExposeSecret, SecretString};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::McpGatewayError;
use crate::protocol::{JSONRPC_VERSION, JsonRpcResponse};
use crate::ssrf::{build_pinned_client, resolve_and_validate_upstream_url};

/// Refreshed OAuth 2.0 token response returned by an upstream token endpoint.
pub struct RefreshedOAuthToken {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub expires_in: Option<i64>,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

/// Streamable HTTP JSON-RPC 2.0 client for calling registered upstream MCP servers.
#[derive(Debug, Clone)]
pub struct UpstreamMcpClient {
    pub allow_private_upstreams: bool,
    pub default_timeout_secs: u32,
    pub max_response_bytes: usize,
}

impl UpstreamMcpClient {
    /// Sends a JSON-RPC 2.0 request over MCP Streamable HTTP (`POST`) to `server.upstream_url`.
    ///
    /// Enforces SSRF validation + DNS pinning, per-upstream timeout, redirect blocking, and
    /// bounded response body size (`max_response_bytes`). Supports both `application/json` and
    /// `text/event-stream` responses.
    pub async fn call_method(
        &self,
        server: &McpServer,
        method: &str,
        params: Value,
        auth_header: Option<(String, SecretString)>,
    ) -> Result<Value, McpGatewayError> {
        let (parsed_url, addrs) =
            resolve_and_validate_upstream_url(&server.upstream_url, self.allow_private_upstreams)
                .await?;
        let host = parsed_url
            .host_str()
            .ok_or_else(|| McpGatewayError::InvalidUrl("upstream_url has no host".into()))?;

        let timeout_secs = u64::try_from(server.timeout_secs)
            .ok()
            .filter(|&s| s > 0)
            .unwrap_or_else(|| u64::from(self.default_timeout_secs.max(1)));
        let timeout = Duration::from_secs(timeout_secs);

        let client = build_pinned_client(host, &addrs, timeout)?;

        let payload = json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": 1,
            "method": method,
            "params": params,
        });

        let mut req = client
            .post(parsed_url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .header(
                ACCEPT,
                HeaderValue::from_static("application/json, text/event-stream"),
            )
            .json(&payload);

        if let Some((header_name, header_value)) = auth_header {
            let name = HeaderName::from_bytes(header_name.as_bytes()).map_err(|_| {
                McpGatewayError::Credentials("invalid upstream auth header name".into())
            })?;
            let mut value = HeaderValue::from_str(header_value.expose_secret()).map_err(|_| {
                McpGatewayError::Credentials("invalid upstream auth header value".into())
            })?;
            value.set_sensitive(true);
            req = req.header(name, value);
        }

        let mut response = req.send().await.map_err(|err| {
            if err.is_timeout() {
                McpGatewayError::UpstreamTimeout(timeout_secs)
            } else {
                McpGatewayError::UpstreamTransport(format!(
                    "request to upstream '{}' failed: {}",
                    server.slug,
                    err.without_url()
                ))
            }
        })?;

        let status = response.status();
        if !status.is_success() {
            return Err(McpGatewayError::UpstreamTransport(format!(
                "upstream '{}' returned HTTP {}",
                server.slug,
                status.as_u16()
            )));
        }

        if let Some(content_len) = response.content_length()
            && usize::try_from(content_len).map_or(true, |len| len > self.max_response_bytes)
        {
            return Err(McpGatewayError::ResponseTooLarge(self.max_response_bytes));
        }

        let is_sse = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            if err.is_timeout() {
                McpGatewayError::UpstreamTimeout(timeout_secs)
            } else {
                McpGatewayError::UpstreamTransport(format!(
                    "failed reading response from upstream '{}'",
                    server.slug
                ))
            }
        })? {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(McpGatewayError::ResponseTooLarge(self.max_response_bytes));
            }
            body.extend_from_slice(&chunk);
        }

        let rpc_response: JsonRpcResponse = if is_sse {
            parse_sse_jsonrpc_response(&body)?
        } else {
            serde_json::from_slice(&body).map_err(|err| {
                McpGatewayError::InvalidUpstreamResponse(format!(
                    "malformed JSON-RPC payload: {err}"
                ))
            })?
        };

        if let Some(rpc_err) = rpc_response.error {
            return Err(McpGatewayError::UpstreamRpcError {
                code: rpc_err.code,
                message: rpc_err.message,
            });
        }

        Ok(rpc_response.result.unwrap_or_else(|| json!({})))
    }

    /// Refreshes a per-user delegated OAuth 2.0 access token via `grant_type=refresh_token`
    /// with full SSRF validation + DNS pinning and bounded response size.
    pub async fn refresh_oauth_token(
        &self,
        token_url: &str,
        refresh_token: &SecretString,
        client_id: Option<&str>,
        client_secret: Option<&SecretString>,
    ) -> Result<RefreshedOAuthToken, McpGatewayError> {
        let (parsed_url, addrs) =
            resolve_and_validate_upstream_url(token_url, self.allow_private_upstreams).await?;
        let host = parsed_url
            .host_str()
            .ok_or_else(|| McpGatewayError::InvalidUrl("token_url has no host".into()))?;

        let timeout_secs = u64::from(self.default_timeout_secs.max(1));
        let client = build_pinned_client(host, &addrs, Duration::from_secs(timeout_secs))?;

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", refresh_token.expose_secret().to_owned()),
        ];
        if let Some(cid) = client_id.filter(|s| !s.is_empty()) {
            form.push(("client_id", cid.to_owned()));
        }
        if let Some(csec) = client_secret {
            form.push(("client_secret", csec.expose_secret().to_owned()));
        }

        let mut response = client
            .post(parsed_url)
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    McpGatewayError::UpstreamTimeout(timeout_secs)
                } else {
                    McpGatewayError::UpstreamTransport(format!(
                        "OAuth token refresh request failed: {}",
                        err.without_url()
                    ))
                }
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(McpGatewayError::Credentials(format!(
                "OAuth token refresh endpoint returned HTTP {}",
                status.as_u16()
            )));
        }

        if let Some(content_len) = response.content_length()
            && usize::try_from(content_len).map_or(true, |len| len > self.max_response_bytes)
        {
            return Err(McpGatewayError::ResponseTooLarge(self.max_response_bytes));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            if err.is_timeout() {
                McpGatewayError::UpstreamTimeout(timeout_secs)
            } else {
                McpGatewayError::UpstreamTransport("failed reading OAuth refresh response".into())
            }
        })? {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(McpGatewayError::ResponseTooLarge(self.max_response_bytes));
            }
            body.extend_from_slice(&chunk);
        }

        let parsed: OAuthTokenResponse = serde_json::from_slice(&body).map_err(|_| {
            McpGatewayError::Credentials("malformed OAuth token refresh response".into())
        })?;
        if parsed.access_token.is_empty() {
            return Err(McpGatewayError::Credentials(
                "OAuth token refresh returned empty access_token".into(),
            ));
        }

        Ok(RefreshedOAuthToken {
            access_token: SecretString::from(parsed.access_token),
            refresh_token: parsed.refresh_token.map(SecretString::from),
            expires_in: parsed.expires_in,
        })
    }
}

/// Extracts the JSON-RPC response object from a Streamable HTTP `text/event-stream` body.
fn parse_sse_jsonrpc_response(body: &[u8]) -> Result<JsonRpcResponse, McpGatewayError> {
    let text = std::str::from_utf8(body).map_err(|_| {
        McpGatewayError::InvalidUpstreamResponse("SSE stream is not valid UTF-8".into())
    })?;

    let mut current_data = Vec::new();
    let mut last_response: Option<JsonRpcResponse> = None;

    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            if !current_data.is_empty() {
                let joined = current_data.join("\n");
                current_data.clear();
                if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse>(&joined) {
                    last_response = Some(parsed);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("data:") {
            current_data.push(rest.trim_start().to_owned());
        }
    }

    if !current_data.is_empty() {
        let joined = current_data.join("\n");
        if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse>(&joined) {
            last_response = Some(parsed);
        }
    }

    last_response.ok_or_else(|| {
        McpGatewayError::InvalidUpstreamResponse(
            "SSE response did not contain a valid JSON-RPC response message".into(),
        )
    })
}
