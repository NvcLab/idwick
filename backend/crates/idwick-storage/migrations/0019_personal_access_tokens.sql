-- Scoped user Personal Access Tokens (PATs), per-client introspection opt-in, and runtime PAT settings (PostgreSQL 16+ compatible).

ALTER TABLE oauth_clients
    ADD COLUMN allow_pat_introspection BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE governance_settings
    ADD COLUMN pat_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN pat_max_active_per_user INTEGER NOT NULL DEFAULT 50
        CHECK (pat_max_active_per_user BETWEEN 1 AND 500),
    ADD COLUMN pat_max_ttl_days INTEGER NOT NULL DEFAULT 365
        CHECK (pat_max_ttl_days BETWEEN 1 AND 3650),
    ADD COLUMN pat_allow_non_expiring BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN pat_custom_scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

CREATE TABLE personal_access_tokens (
    id           UUID        PRIMARY KEY,
    user_id      UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_prefix TEXT        NOT NULL CHECK (length(token_prefix) BETWEEN 8 AND 32),
    token_hash   TEXT        NOT NULL UNIQUE,
    scopes       TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    last_used_ip TEXT,
    created_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);

CREATE INDEX idx_personal_access_tokens_user_created
    ON personal_access_tokens (user_id, created_at DESC);

CREATE INDEX idx_personal_access_tokens_expires_at
    ON personal_access_tokens (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE INDEX idx_personal_access_tokens_revoked_at
    ON personal_access_tokens (revoked_at)
    WHERE revoked_at IS NOT NULL;
