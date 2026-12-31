-- Unified MCP Gateway access bundles and per-user delegated OAuth connections (PostgreSQL 16+ compatible).

CREATE TABLE mcp_access_bundles (
    id               UUID        PRIMARY KEY,
    slug             TEXT        NOT NULL UNIQUE
        CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{0,31}$' AND position('__' IN slug) = 0),
    name             TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    description      TEXT        CHECK (description IS NULL OR length(description) <= 512),
    enabled          BOOLEAN     NOT NULL DEFAULT TRUE,
    server_ids       UUID[]      NOT NULL DEFAULT ARRAY[]::UUID[],
    allowed_roles    TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    allowed_user_ids UUID[]      NOT NULL DEFAULT ARRAY[]::UUID[],
    allow_tools      TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    deny_tools       TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    step_up_tools    TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_mcp_access_bundles_enabled_slug
    ON mcp_access_bundles (enabled, slug);

CREATE TABLE user_mcp_connections (
    id                     UUID        PRIMARY KEY,
    user_id                UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mcp_server_id          UUID        NOT NULL REFERENCES mcp_gateway_servers(id) ON DELETE CASCADE,
    kek_version            SMALLINT    NOT NULL CHECK (kek_version > 0),
    encrypted_credentials  BYTEA       NOT NULL,
    external_account_label TEXT        CHECK (external_account_label IS NULL OR length(external_account_label) <= 128),
    expires_at             TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL,
    updated_at             TIMESTAMPTZ NOT NULL,
    UNIQUE (user_id, mcp_server_id)
);

CREATE INDEX idx_user_mcp_connections_user_id
    ON user_mcp_connections (user_id);

CREATE INDEX idx_user_mcp_connections_server_id
    ON user_mcp_connections (mcp_server_id);
