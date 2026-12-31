-- Unified MCP Gateway upstream server registry with KEK-encrypted credentials (PostgreSQL 16+ compatible).

CREATE TABLE mcp_gateway_servers (
    id                    UUID        PRIMARY KEY,
    slug                  TEXT        NOT NULL UNIQUE
        CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{0,31}$' AND position('__' IN slug) = 0),
    name                  TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    upstream_url          TEXT        NOT NULL CHECK (length(upstream_url) BETWEEN 1 AND 2048),
    auth_type             TEXT        NOT NULL
        CHECK (auth_type IN ('none', 'bearer_static', 'header_static', 'oauth_delegated')),
    kek_version           SMALLINT,
    encrypted_credentials BYTEA,
    enabled               BOOLEAN     NOT NULL DEFAULT TRUE,
    timeout_secs          INTEGER     NOT NULL DEFAULT 30 CHECK (timeout_secs BETWEEN 1 AND 120),
    allowed_roles         TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    allowed_tools         TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    denied_tools          TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    created_at            TIMESTAMPTZ NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL,
    CHECK (
        (encrypted_credentials IS NULL AND kek_version IS NULL)
        OR (encrypted_credentials IS NOT NULL AND kek_version IS NOT NULL AND kek_version > 0)
    )
);

CREATE INDEX idx_mcp_gateway_servers_enabled_slug
    ON mcp_gateway_servers (enabled, slug);
