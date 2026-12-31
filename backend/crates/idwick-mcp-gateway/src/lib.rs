//! Optional Unified MCP Gateway (Streamable HTTP JSON-RPC 2.0 proxy, upstream registry,
//! AES-256-GCM credential vault, and strict SSRF protection).

pub mod client;
pub mod credentials;
pub mod error;
pub mod gateway;
pub mod policy;
pub mod protocol;
pub mod ssrf;

pub use credentials::{
    decrypt_credentials, decrypt_user_oauth_credentials, encrypt_credentials,
    encrypt_user_oauth_credentials,
};
pub use error::McpGatewayError;
pub use gateway::{
    DEFAULT_TOOLS_CACHE_TTL_SECS, McpCallerContext, McpGatewayConfig, McpGatewayService,
    McpHandleOutcome, McpToolCallAudit, McpToolCallStatus, McpUpstreamErrorReason,
    McpUpstreamTestResult, is_server_accessible, is_tool_allowed,
};
pub use policy::{
    bundle_applies_to_caller, bundle_targets_server, glob_matches,
    is_server_accessible_with_bundles, is_step_up_required, is_tool_allowed_with_bundles,
    pattern_matches_tool,
};
pub use protocol::{
    JSONRPC_ACCESS_DENIED, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_RATE_LIMITED, JSONRPC_STEP_UP_REQUIRED,
    JSONRPC_UPSTREAM_ERROR, JSONRPC_VERSION, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    MCP_PROTOCOL_VERSION, namespace_item, namespace_resource_uri, split_namespaced_item,
    split_namespaced_resource_uri,
};
pub use ssrf::{resolve_and_validate_upstream_url, validate_upstream_url};
