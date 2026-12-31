use idwick_core::CoreError;
use thiserror::Error;

/// Errors produced by the Unified MCP Gateway crate.
#[derive(Debug, Error)]
pub enum McpGatewayError {
    #[error("invalid upstream URL: {0}")]
    InvalidUrl(String),

    #[error("SSRF policy blocked upstream target: {0}")]
    SsrfBlocked(String),

    #[error("credential vault error: {0}")]
    Credentials(String),

    #[error("upstream MCP server request failed: {0}")]
    UpstreamTransport(String),

    #[error("upstream MCP server timed out after {0}s")]
    UpstreamTimeout(u64),

    #[error("upstream MCP server response exceeded maximum size of {0} bytes")]
    ResponseTooLarge(usize),

    #[error("upstream MCP server returned invalid JSON-RPC response: {0}")]
    InvalidUpstreamResponse(String),

    #[error("upstream MCP server returned JSON-RPC error ({code}): {message}")]
    UpstreamRpcError { code: i32, message: String },

    #[error("storage error: {0}")]
    Storage(#[from] CoreError),
}
