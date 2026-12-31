use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON-RPC 2.0 protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";
/// MCP Streamable HTTP protocol version advertised on `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub const JSONRPC_PARSE_ERROR: i32 = -32700;
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i32 = -32603;
pub const JSONRPC_ACCESS_DENIED: i32 = -32001;
pub const JSONRPC_UPSTREAM_ERROR: i32 = -32002;
pub const JSONRPC_RATE_LIMITED: i32 = -32003;
pub const JSONRPC_STEP_UP_REQUIRED: i32 = -32004;

/// Inbound JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outbound JSON-RPC 2.0 response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    #[must_use]
    pub fn err_with_data(id: Value, code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: Some(data),
            }),
        }
    }
}

/// Namespaces an upstream tool or prompt name as `<slug>__<name>`.
#[must_use]
pub fn namespace_item(slug: &str, name: &str) -> String {
    format!("{slug}__{name}")
}

/// Splits a namespaced `<slug>__<name>` identifier into `(slug, raw_name)`.
#[must_use]
pub fn split_namespaced_item(namespaced: &str) -> Option<(&str, &str)> {
    let (slug, name) = namespaced.split_once("__")?;
    if slug.is_empty() || name.is_empty() {
        return None;
    }
    Some((slug, name))
}

/// Namespaces an upstream resource URI as `<slug>::<uri>`.
#[must_use]
pub fn namespace_resource_uri(slug: &str, uri: &str) -> String {
    format!("{slug}::{uri}")
}

/// Splits a namespaced `<slug>::<uri>` resource URI into `(slug, raw_uri)`.
#[must_use]
pub fn split_namespaced_resource_uri(namespaced: &str) -> Option<(&str, &str)> {
    let (slug, uri) = namespaced.split_once("::")?;
    if slug.is_empty() || uri.is_empty() {
        return None;
    }
    Some((slug, uri))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespacing_roundtrips_cleanly() {
        let tool = namespace_item("github", "create_issue");
        assert_eq!(tool, "github__create_issue");
        assert_eq!(
            split_namespaced_item(&tool),
            Some(("github", "create_issue"))
        );

        let res = namespace_resource_uri("docs", "file:///README.md");
        assert_eq!(res, "docs::file:///README.md");
        assert_eq!(
            split_namespaced_resource_uri(&res),
            Some(("docs", "file:///README.md"))
        );

        assert_eq!(split_namespaced_item("no_separator"), None);
        assert_eq!(split_namespaced_item("__missing_slug"), None);
        assert_eq!(split_namespaced_item("missing_name__"), None);
    }
}
