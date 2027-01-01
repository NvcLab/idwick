-- Embedded MCP Gateway moved to standalone NvcLab/mcpwick.
-- Drop legacy tables cleanly if present from v0.9.x / v1.0.0 upgrades.
DROP TABLE IF EXISTS user_mcp_connections;
DROP TABLE IF EXISTS mcp_gateway_bundle_assignments;
DROP TABLE IF EXISTS mcp_gateway_bundles;
DROP TABLE IF EXISTS mcp_gateway_servers;
