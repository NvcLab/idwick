-- Per-client RBAC role assignments, per-client custom claims configuration, and audited admin impersonation columns.
-- Compatible with PostgreSQL 16+.

CREATE TABLE user_client_roles (
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role ~ '^[a-z0-9][a-z0-9_.:-]{0,63}$'),
    granted_by UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, client_id, role)
);

CREATE INDEX idx_user_client_roles_user_client
    ON user_client_roles (user_id, client_id);

CREATE INDEX idx_user_client_roles_client_role
    ON user_client_roles (client_id, role);

ALTER TABLE oauth_clients
    ADD COLUMN custom_claims_config JSONB DEFAULT NULL
    CHECK (custom_claims_config IS NULL OR octet_length(custom_claims_config::text) <= 4096);

ALTER TABLE sessions
    ADD COLUMN impersonated_by UUID REFERENCES users (id) ON DELETE SET NULL,
    ADD COLUMN impersonation_reason TEXT CHECK (impersonation_reason IS NULL OR char_length(impersonation_reason) <= 500),
    ADD CONSTRAINT sessions_no_self_impersonation CHECK (impersonated_by IS NULL OR impersonated_by <> user_id);

CREATE INDEX idx_sessions_user_impersonated_active
    ON sessions (user_id, expires_at DESC)
    WHERE impersonated_by IS NOT NULL AND revoked_at IS NULL;
