-- Transactional PostgreSQL Outbox, encrypted webhook endpoints, and OIDC Back-Channel Logout 1.0 support.
-- Compatible with PostgreSQL 16+ (UUIDv7 generated in Rust).

ALTER TABLE oauth_clients
    ADD COLUMN backchannel_logout_session_required BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE oidc_client_sessions (
    sid UUID PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_oidc_client_sessions_session_active
    ON oidc_client_sessions (session_id)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_oidc_client_sessions_user_active
    ON oidc_client_sessions (user_id)
    WHERE revoked_at IS NULL;

CREATE TABLE outbox_events (
    id UUID PRIMARY KEY,
    topic TEXT NOT NULL CHECK (char_length(topic) BETWEEN 1 AND 128),
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'delivered', 'dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 8 CHECK (max_attempts >= 1),
    next_attempt_at TIMESTAMPTZ NOT NULL,
    last_error TEXT CHECK (last_error IS NULL OR char_length(last_error) <= 1024),
    created_at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ
);

CREATE INDEX idx_outbox_events_due
    ON outbox_events (next_attempt_at ASC, created_at ASC)
    WHERE status = 'pending';

CREATE INDEX idx_outbox_events_status_created
    ON outbox_events (status, created_at DESC);

CREATE INDEX idx_outbox_events_delivered_at
    ON outbox_events (delivered_at)
    WHERE delivered_at IS NOT NULL;

CREATE TABLE webhook_endpoints (
    id UUID PRIMARY KEY,
    url TEXT NOT NULL CHECK (char_length(url) BETWEEN 1 AND 2048),
    events TEXT[] NOT NULL DEFAULT '{}',
    signing_secret_encrypted BYTEA NOT NULL,
    kek_version SMALLINT NOT NULL CHECK (kek_version > 0),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_webhook_endpoints_enabled
    ON webhook_endpoints (enabled)
    WHERE enabled = TRUE;
