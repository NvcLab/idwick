-- Initial PostgreSQL 16+ schema for idwick.
-- UUIDv7 identifiers are generated in Rust (never relying on PostgreSQL 18-only SQL functions).

CREATE TABLE users (
    id                UUID        PRIMARY KEY,
    username          TEXT        UNIQUE CHECK (username IS NULL OR username !~ '^\s*$'),
    display_name      TEXT,
    avatar_url        TEXT,
    email             TEXT,
    email_verified_at TIMESTAMPTZ,
    role              TEXT        NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    locale            TEXT,
    zoneinfo          TEXT,
    preferences       JSONB       NOT NULL DEFAULT '{}'::jsonb
                                  CHECK (octet_length(preferences::text) <= 4096),
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE user_identities (
    id               UUID        PRIMARY KEY,
    user_id          UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider         TEXT        NOT NULL,
    provider_user_id TEXT        NOT NULL,
    metadata         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    linked_at        TIMESTAMPTZ NOT NULL,
    CONSTRAINT user_identities_provider_user_unique UNIQUE (provider, provider_user_id)
);

CREATE INDEX idx_user_identities_user_id ON user_identities (user_id);

CREATE TABLE user_credentials (
    id           UUID        PRIMARY KEY,
    user_id      UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind         TEXT        NOT NULL,
    secret_data  BYTEA       NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX idx_user_credentials_user_kind ON user_credentials (user_id, kind);

CREATE TABLE oauth_clients (
    client_id              TEXT        PRIMARY KEY CHECK (client_id !~ '^\s*$'),
    name                   TEXT        NOT NULL DEFAULT '',
    client_secret_hash     TEXT,
    redirect_uris          TEXT[]      NOT NULL DEFAULT '{}',
    allowed_scopes         TEXT[]      NOT NULL DEFAULT '{}',
    is_public              BOOLEAN     NOT NULL DEFAULT FALSE,
    backchannel_logout_uri TEXT,
    created_at             TIMESTAMPTZ NOT NULL,
    updated_at             TIMESTAMPTZ NOT NULL,
    CONSTRAINT oauth_clients_public_no_secret CHECK (NOT is_public OR client_secret_hash IS NULL)
);

CREATE TABLE sessions (
    id           UUID        PRIMARY KEY,
    user_id      UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_hash TEXT        NOT NULL UNIQUE,
    user_agent   TEXT,
    ip_address   TEXT,
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX idx_sessions_user_created ON sessions (user_id, created_at DESC);

CREATE TABLE refresh_tokens (
    id         UUID        PRIMARY KEY,
    family_id  UUID        NOT NULL,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id  TEXT        NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    token_hash TEXT        NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_client_id ON refresh_tokens (client_id);

CREATE TABLE signing_keys (
    kid                   TEXT        PRIMARY KEY CHECK (kid !~ '^\s*$'),
    algorithm             TEXT        NOT NULL,
    kek_version           SMALLINT    NOT NULL CHECK (kek_version > 0),
    public_jwk            JSONB       NOT NULL,
    private_key_encrypted BYTEA       NOT NULL,
    status                TEXT        NOT NULL CHECK (status IN ('active', 'verify_only', 'retired')),
    created_at            TIMESTAMPTZ NOT NULL,
    rotated_at            TIMESTAMPTZ
);

CREATE UNIQUE INDEX idx_signing_keys_active_algorithm
    ON signing_keys (algorithm)
    WHERE status = 'active';

CREATE TABLE audit_logs (
    id         UUID        PRIMARY KEY,
    user_id    UUID        REFERENCES users (id) ON DELETE SET NULL,
    event_type TEXT        NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    metadata   JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);
CREATE INDEX idx_audit_logs_user_created ON audit_logs (user_id, created_at DESC);
