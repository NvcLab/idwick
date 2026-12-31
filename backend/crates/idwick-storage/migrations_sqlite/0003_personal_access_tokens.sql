-- Scoped user Personal Access Tokens (PATs), per-client introspection opt-in, and runtime PAT settings (SQLite).

ALTER TABLE oauth_clients
    ADD COLUMN allow_pat_introspection INTEGER NOT NULL DEFAULT 0
    CHECK (allow_pat_introspection IN (0, 1));

ALTER TABLE governance_settings
    ADD COLUMN pat_enabled INTEGER NOT NULL DEFAULT 1
    CHECK (pat_enabled IN (0, 1));

ALTER TABLE governance_settings
    ADD COLUMN pat_max_active_per_user INTEGER NOT NULL DEFAULT 50
    CHECK (pat_max_active_per_user BETWEEN 1 AND 500);

ALTER TABLE governance_settings
    ADD COLUMN pat_max_ttl_days INTEGER NOT NULL DEFAULT 365
    CHECK (pat_max_ttl_days BETWEEN 1 AND 3650);

ALTER TABLE governance_settings
    ADD COLUMN pat_allow_non_expiring INTEGER NOT NULL DEFAULT 0
    CHECK (pat_allow_non_expiring IN (0, 1));

ALTER TABLE governance_settings
    ADD COLUMN pat_custom_scopes TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(pat_custom_scopes));

CREATE TABLE personal_access_tokens (
    id           TEXT    PRIMARY KEY,
    user_id      TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    token_prefix TEXT    NOT NULL CHECK (length(token_prefix) BETWEEN 8 AND 32),
    token_hash   TEXT    NOT NULL UNIQUE,
    scopes       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(scopes)),
    expires_at   INTEGER,
    last_used_at INTEGER,
    last_used_ip TEXT,
    created_at   INTEGER NOT NULL,
    revoked_at   INTEGER
);

CREATE INDEX idx_personal_access_tokens_user_created
    ON personal_access_tokens (user_id, created_at DESC);

CREATE INDEX idx_personal_access_tokens_expires_at
    ON personal_access_tokens (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE INDEX idx_personal_access_tokens_revoked_at
    ON personal_access_tokens (revoked_at)
    WHERE revoked_at IS NOT NULL;
