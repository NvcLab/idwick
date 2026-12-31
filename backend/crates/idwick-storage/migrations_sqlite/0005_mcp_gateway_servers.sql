-- Unified MCP Gateway upstream server registry with KEK-encrypted credentials (SQLite).

CREATE TABLE mcp_gateway_servers (
    id                    TEXT    PRIMARY KEY,
    slug                  TEXT    NOT NULL UNIQUE
        CHECK (length(slug) BETWEEN 1 AND 32 AND instr(slug, '__') = 0),
    name                  TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    upstream_url          TEXT    NOT NULL CHECK (length(upstream_url) BETWEEN 1 AND 2048),
    auth_type             TEXT    NOT NULL
        CHECK (auth_type IN ('none', 'bearer_static', 'header_static', 'oauth_delegated')),
    kek_version           INTEGER,
    encrypted_credentials BLOB,
    enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    timeout_secs          INTEGER NOT NULL DEFAULT 30 CHECK (timeout_secs BETWEEN 1 AND 120),
    allowed_roles         TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_roles)),
    allowed_tools         TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_tools)),
    denied_tools          TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(denied_tools)),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    CHECK (
        (encrypted_credentials IS NULL AND kek_version IS NULL)
        OR (encrypted_credentials IS NOT NULL AND kek_version IS NOT NULL AND kek_version > 0)
    )
);

CREATE INDEX idx_mcp_gateway_servers_enabled_slug
    ON mcp_gateway_servers (enabled, slug);
