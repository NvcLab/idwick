-- MCP OAuth 2.1 support: RFC 8707 Resource Indicators, RFC 7591 Guarded DCR, and Initial Access Tokens (PostgreSQL 16+ compatible).

ALTER TABLE oauth_clients
    ADD COLUMN allowed_resources TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ADD COLUMN dynamically_registered BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN dcr_expires_at TIMESTAMPTZ;

CREATE INDEX idx_oauth_clients_dcr_expires_at
    ON oauth_clients (dcr_expires_at)
    WHERE dynamically_registered = TRUE AND dcr_expires_at IS NOT NULL;

ALTER TABLE refresh_tokens
    ADD COLUMN resource TEXT;

ALTER TABLE governance_settings
    ADD COLUMN mcp_dcr_mode TEXT NOT NULL DEFAULT 'disabled'
        CHECK (mcp_dcr_mode IN ('disabled', 'initial_access_token', 'open')),
    ADD COLUMN mcp_dcr_max_active_clients INTEGER NOT NULL DEFAULT 100
        CHECK (mcp_dcr_max_active_clients BETWEEN 1 AND 10000),
    ADD COLUMN mcp_dcr_idle_ttl_days INTEGER NOT NULL DEFAULT 30
        CHECK (mcp_dcr_idle_ttl_days BETWEEN 1 AND 365),
    ADD COLUMN mcp_dcr_rate_limit_per_hour INTEGER NOT NULL DEFAULT 10
        CHECK (mcp_dcr_rate_limit_per_hour BETWEEN 1 AND 1000),
    ADD COLUMN mcp_protected_resource_metadata_enabled BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE dcr_initial_access_tokens (
    id           UUID        PRIMARY KEY,
    name         TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_prefix TEXT        NOT NULL CHECK (length(token_prefix) BETWEEN 8 AND 32),
    token_hash   TEXT        NOT NULL UNIQUE,
    created_by   UUID        REFERENCES users (id) ON DELETE SET NULL,
    max_uses     INTEGER     CHECK (max_uses IS NULL OR max_uses >= 1),
    uses_count   INTEGER     NOT NULL DEFAULT 0 CHECK (uses_count >= 0),
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX idx_dcr_initial_access_tokens_created_at
    ON dcr_initial_access_tokens (created_at DESC);

CREATE INDEX idx_dcr_initial_access_tokens_expires_at
    ON dcr_initial_access_tokens (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE INDEX idx_dcr_initial_access_tokens_revoked_at
    ON dcr_initial_access_tokens (revoked_at)
    WHERE revoked_at IS NOT NULL;
