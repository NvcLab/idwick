-- Unified MCP Gateway access bundles and per-user delegated OAuth connections (SQLite).

CREATE TABLE mcp_access_bundles (
    id               TEXT    PRIMARY KEY,
    slug             TEXT    NOT NULL UNIQUE
        CHECK (length(slug) BETWEEN 1 AND 32 AND instr(slug, '__') = 0),
    name             TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    description      TEXT    CHECK (description IS NULL OR length(description) <= 512),
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    server_ids       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(server_ids)),
    allowed_roles    TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_roles)),
    allowed_user_ids TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_user_ids)),
    allow_tools      TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allow_tools)),
    deny_tools       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(deny_tools)),
    step_up_tools    TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(step_up_tools)),
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX idx_mcp_access_bundles_enabled_slug
    ON mcp_access_bundles (enabled, slug);

CREATE TABLE user_mcp_connections (
    id                     TEXT    PRIMARY KEY,
    user_id                TEXT    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mcp_server_id          TEXT    NOT NULL REFERENCES mcp_gateway_servers(id) ON DELETE CASCADE,
    kek_version            INTEGER NOT NULL CHECK (kek_version > 0),
    encrypted_credentials  BLOB    NOT NULL,
    external_account_label TEXT    CHECK (external_account_label IS NULL OR length(external_account_label) <= 128),
    expires_at             INTEGER,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL,
    UNIQUE (user_id, mcp_server_id)
);

CREATE INDEX idx_user_mcp_connections_user_id
    ON user_mcp_connections (user_id);

CREATE INDEX idx_user_mcp_connections_server_id
    ON user_mcp_connections (mcp_server_id);
