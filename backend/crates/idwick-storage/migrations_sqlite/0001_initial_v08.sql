-- Consolidated SQLite WAL baseline schema for idwick v0.8 (equivalent to PostgreSQL 0001-0017).
-- UUIDs are stored as lowercase hyphenated UUIDv7 TEXT strings; timestamps are INTEGER Unix microseconds (UTC);
-- arrays and JSON payloads are stored as JSON TEXT validated via json_valid(); booleans are INTEGER (0/1).

CREATE TABLE users (
    id                      TEXT    PRIMARY KEY,
    username                TEXT    CHECK (username IS NULL OR length(trim(username, ' ' || char(9) || char(10) || char(13))) > 0),
    display_name            TEXT,
    avatar_url              TEXT,
    email                   TEXT,
    email_verified_at       INTEGER,
    role                    TEXT    NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    status                  TEXT    NOT NULL DEFAULT 'active'
                                    CHECK (status IN ('active', 'suspended', 'banned', 'pending_deletion')),
    suspended_until         INTEGER,
    suspended_reason        TEXT    CHECK (suspended_reason IS NULL OR length(suspended_reason) <= 500),
    suspended_reason_public INTEGER NOT NULL DEFAULT 0 CHECK (suspended_reason_public IN (0, 1)),
    suspended_by            TEXT    REFERENCES users (id) ON DELETE SET NULL,
    suspended_at            INTEGER,
    deletion_requested_at   INTEGER,
    scheduled_deletion_at   INTEGER,
    locale                  TEXT,
    zoneinfo                TEXT,
    preferences             TEXT    NOT NULL DEFAULT '{}'
                                    CHECK (json_valid(preferences) AND length(CAST(preferences AS BLOB)) <= 4096),
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    CONSTRAINT users_status_consistency_check CHECK (
        (
            status = 'active'
            AND suspended_until IS NULL
            AND suspended_at IS NULL
            AND suspended_by IS NULL
            AND suspended_reason IS NULL
            AND suspended_reason_public = 0
            AND deletion_requested_at IS NULL
            AND scheduled_deletion_at IS NULL
        )
        OR (
            status = 'suspended'
            AND deletion_requested_at IS NULL
            AND scheduled_deletion_at IS NULL
        )
        OR (
            status = 'banned'
            AND suspended_until IS NULL
            AND deletion_requested_at IS NULL
            AND scheduled_deletion_at IS NULL
        )
        OR (
            status = 'pending_deletion'
            AND suspended_until IS NULL
            AND suspended_at IS NULL
            AND suspended_by IS NULL
            AND suspended_reason IS NULL
            AND suspended_reason_public = 0
            AND deletion_requested_at IS NOT NULL
            AND scheduled_deletion_at IS NOT NULL
            AND scheduled_deletion_at >= deletion_requested_at
        )
    )
);

CREATE UNIQUE INDEX idx_users_username_lower_unique
    ON users (LOWER(username))
    WHERE username IS NOT NULL;
CREATE INDEX idx_users_role ON users (role);
CREATE INDEX idx_users_email_lower ON users (LOWER(email)) WHERE email IS NOT NULL;
CREATE INDEX idx_users_status_suspended_until
    ON users (status, suspended_until)
    WHERE status <> 'active';
CREATE INDEX idx_users_scheduled_deletion
    ON users (scheduled_deletion_at)
    WHERE scheduled_deletion_at IS NOT NULL;

CREATE TABLE user_identities (
    id               TEXT    PRIMARY KEY,
    user_id          TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider         TEXT    NOT NULL,
    provider_user_id TEXT    NOT NULL,
    metadata         TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(metadata)),
    linked_at        INTEGER NOT NULL,
    CONSTRAINT user_identities_provider_user_unique UNIQUE (provider, provider_user_id)
);

CREATE INDEX idx_user_identities_user_id ON user_identities (user_id);

CREATE TABLE user_credentials (
    id              TEXT    PRIMARY KEY,
    user_id         TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind            TEXT    NOT NULL,
    external_id     TEXT,
    label           TEXT,
    transports      TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(transports)),
    backup_eligible INTEGER CHECK (backup_eligible IS NULL OR backup_eligible IN (0, 1)),
    backup_state    INTEGER CHECK (backup_state IS NULL OR backup_state IN (0, 1)),
    secret_data     BLOB    NOT NULL,
    created_at      INTEGER NOT NULL,
    last_used_at    INTEGER
);

CREATE INDEX idx_user_credentials_user_kind ON user_credentials (user_id, kind);
CREATE UNIQUE INDEX idx_user_credentials_kind_external_id
    ON user_credentials (kind, external_id)
    WHERE external_id IS NOT NULL;

CREATE TABLE oauth_clients (
    client_id                           TEXT    PRIMARY KEY
                                                CHECK (length(trim(client_id, ' ' || char(9) || char(10) || char(13))) > 0),
    name                                TEXT    NOT NULL DEFAULT '',
    client_secret_hash                  TEXT,
    redirect_uris                       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(redirect_uris)),
    post_logout_redirect_uris           TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(post_logout_redirect_uris)),
    allowed_scopes                      TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_scopes)),
    allowed_grants                      TEXT    NOT NULL DEFAULT '["authorization_code","refresh_token"]'
                                                CHECK (json_valid(allowed_grants)),
    signing_algorithm                   TEXT    NOT NULL DEFAULT 'EdDSA'
                                                CHECK (signing_algorithm IN ('EdDSA', 'ES256', 'RS256')),
    is_public                           INTEGER NOT NULL DEFAULT 0 CHECK (is_public IN (0, 1)),
    backchannel_logout_uri              TEXT,
    backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0
                                                CHECK (backchannel_logout_session_required IN (0, 1)),
    custom_claims_config                TEXT    DEFAULT NULL
                                                CHECK (
                                                    custom_claims_config IS NULL
                                                    OR (
                                                        json_valid(custom_claims_config)
                                                        AND length(CAST(custom_claims_config AS BLOB)) <= 4096
                                                    )
                                                ),
    default_max_age_secs                INTEGER CHECK (default_max_age_secs IS NULL OR default_max_age_secs >= 0),
    default_acr_values                  TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(default_acr_values)),
    created_at                          INTEGER NOT NULL,
    updated_at                          INTEGER NOT NULL,
    CONSTRAINT oauth_clients_public_no_secret CHECK (is_public = 0 OR client_secret_hash IS NULL)
);

CREATE TABLE sessions (
    id                   TEXT    PRIMARY KEY,
    user_id              TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_hash         TEXT    NOT NULL UNIQUE,
    user_agent           TEXT,
    ip_address           TEXT,
    amr                  TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(amr)),
    auth_time            INTEGER NOT NULL,
    acr                  TEXT    NOT NULL DEFAULT 'urn:idwick:aal:1'
                                 CHECK (acr IN ('urn:idwick:aal:1', 'urn:idwick:aal:2')),
    step_up_at           INTEGER,
    impersonated_by      TEXT    REFERENCES users (id) ON DELETE SET NULL,
    impersonation_reason TEXT    CHECK (impersonation_reason IS NULL OR length(impersonation_reason) <= 500),
    last_seen_at         INTEGER NOT NULL,
    expires_at           INTEGER NOT NULL,
    revoked_at           INTEGER,
    created_at           INTEGER NOT NULL,
    CONSTRAINT sessions_no_self_impersonation CHECK (impersonated_by IS NULL OR impersonated_by <> user_id)
);

CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX idx_sessions_user_created ON sessions (user_id, created_at DESC);
CREATE INDEX idx_sessions_user_impersonated_active
    ON sessions (user_id, expires_at DESC)
    WHERE impersonated_by IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE refresh_tokens (
    id         TEXT    PRIMARY KEY,
    family_id  TEXT    NOT NULL,
    user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id  TEXT    NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    token_hash TEXT    NOT NULL UNIQUE,
    scopes     TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(scopes)),
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_client_id ON refresh_tokens (client_id);

CREATE TABLE signing_keys (
    kid                   TEXT    PRIMARY KEY
                                  CHECK (length(trim(kid, ' ' || char(9) || char(10) || char(13))) > 0),
    algorithm             TEXT    NOT NULL,
    kek_version           INTEGER NOT NULL CHECK (kek_version > 0),
    public_jwk            TEXT    NOT NULL CHECK (json_valid(public_jwk)),
    private_key_encrypted BLOB    NOT NULL,
    status                TEXT    NOT NULL CHECK (status IN ('active', 'verify_only', 'retired')),
    created_at            INTEGER NOT NULL,
    rotated_at            INTEGER
);

CREATE UNIQUE INDEX idx_signing_keys_active_algorithm
    ON signing_keys (algorithm)
    WHERE status = 'active';

CREATE TABLE audit_logs (
    id         TEXT    PRIMARY KEY,
    user_id    TEXT    REFERENCES users (id) ON DELETE SET NULL,
    event_type TEXT    NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    metadata   TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(metadata)),
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);
CREATE INDEX idx_audit_logs_user_created ON audit_logs (user_id, created_at DESC);
CREATE INDEX idx_audit_logs_event_created ON audit_logs (event_type, created_at DESC);

CREATE TABLE telegram_bots (
    bot_id              TEXT    PRIMARY KEY
                                CHECK (length(trim(bot_id, ' ' || char(9) || char(10) || char(13))) > 0),
    bot_username        TEXT    NOT NULL
                                CHECK (length(trim(bot_username, ' ' || char(9) || char(10) || char(13))) > 0),
    kek_version         INTEGER NOT NULL CHECK (kek_version > 0),
    bot_token_encrypted BLOB    NOT NULL,
    enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE INDEX idx_telegram_bots_enabled ON telegram_bots (enabled);

CREATE TABLE email_smtp_config (
    id                 TEXT    PRIMARY KEY CHECK (id = 'default'),
    enabled            INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    host               TEXT    NOT NULL CHECK (length(trim(host, ' ' || char(9) || char(10) || char(13))) > 0),
    port               INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username           TEXT,
    kek_version        INTEGER CHECK (kek_version IS NULL OR kek_version > 0),
    password_encrypted BLOB,
    tls_mode           TEXT    NOT NULL DEFAULT 'starttls'
                               CHECK (tls_mode IN ('starttls', 'smtps', 'none')),
    from_address       TEXT    NOT NULL CHECK (length(trim(from_address, ' ' || char(9) || char(10) || char(13))) > 0),
    from_name          TEXT,
    timeout_secs       INTEGER NOT NULL DEFAULT 10 CHECK (timeout_secs BETWEEN 1 AND 120),
    magic_link_enabled INTEGER NOT NULL DEFAULT 1 CHECK (magic_link_enabled IN (0, 1)),
    otp_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (otp_enabled IN (0, 1)),
    updated_at         INTEGER NOT NULL,
    CONSTRAINT email_smtp_password_kek_pair CHECK (
        (password_encrypted IS NULL AND kek_version IS NULL)
        OR (password_encrypted IS NOT NULL AND kek_version IS NOT NULL)
    )
);

CREATE TABLE user_mfa_settings (
    user_id                   TEXT    PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    totp_enabled              INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    email_otp_enabled         INTEGER NOT NULL DEFAULT 0 CHECK (email_otp_enabled IN (0, 1)),
    webauthn_enabled          INTEGER NOT NULL DEFAULT 0 CHECK (webauthn_enabled IN (0, 1)),
    require_mfa_on_magic_link INTEGER NOT NULL DEFAULT 1 CHECK (require_mfa_on_magic_link IN (0, 1)),
    require_mfa_after_passkey INTEGER NOT NULL DEFAULT 0 CHECK (require_mfa_after_passkey IN (0, 1)),
    totp_last_step            INTEGER,
    updated_at                INTEGER NOT NULL
);

CREATE TABLE user_mfa_backup_codes (
    id         TEXT    PRIMARY KEY,
    user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    used_at    INTEGER,
    created_at INTEGER NOT NULL,
    CONSTRAINT user_mfa_backup_codes_user_hash_unique UNIQUE (user_id, code_hash)
);

CREATE INDEX idx_user_mfa_backup_codes_user_unused
    ON user_mfa_backup_codes (user_id)
    WHERE used_at IS NULL;

CREATE TABLE user_client_roles (
    user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id  TEXT    NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    role       TEXT    NOT NULL CHECK (
                           length(role) BETWEEN 1 AND 64
                           AND substr(role, 1, 1) GLOB '[a-z0-9]'
                           AND role NOT GLOB '*[^a-z0-9_.:-]*'
                       ),
    granted_by TEXT    REFERENCES users (id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id, role)
);

CREATE INDEX idx_user_client_roles_user_client ON user_client_roles (user_id, client_id);
CREATE INDEX idx_user_client_roles_client_role ON user_client_roles (client_id, role);

CREATE TABLE oidc_client_sessions (
    sid        TEXT    PRIMARY KEY,
    session_id TEXT    NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id  TEXT    NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE INDEX idx_oidc_client_sessions_session_active
    ON oidc_client_sessions (session_id)
    WHERE revoked_at IS NULL;
CREATE INDEX idx_oidc_client_sessions_user_active
    ON oidc_client_sessions (user_id)
    WHERE revoked_at IS NULL;

CREATE TABLE outbox_events (
    id              TEXT    PRIMARY KEY,
    topic           TEXT    NOT NULL CHECK (length(topic) BETWEEN 1 AND 128),
    payload         TEXT    NOT NULL CHECK (json_valid(payload)),
    status          TEXT    NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'processing', 'delivered', 'dead_letter')),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    INTEGER NOT NULL DEFAULT 8 CHECK (max_attempts >= 1),
    next_attempt_at INTEGER NOT NULL,
    last_error      TEXT    CHECK (last_error IS NULL OR length(last_error) <= 1024),
    created_at      INTEGER NOT NULL,
    delivered_at    INTEGER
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
    id                       TEXT    PRIMARY KEY,
    url                      TEXT    NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    events                   TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(events)),
    signing_secret_encrypted BLOB    NOT NULL,
    kek_version              INTEGER NOT NULL CHECK (kek_version > 0),
    enabled                  INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at               INTEGER NOT NULL,
    updated_at               INTEGER NOT NULL
);

CREATE INDEX idx_webhook_endpoints_enabled
    ON webhook_endpoints (enabled)
    WHERE enabled = 1;

CREATE TABLE governance_settings (
    id                                   TEXT    PRIMARY KEY CHECK (id = 'default'),
    registration_mode                    TEXT    NOT NULL DEFAULT 'open'
                                                 CHECK (registration_mode IN ('open', 'invite_only', 'closed')),
    allowed_email_domains                TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_email_domains)),
    allow_existing_users_outside_domains INTEGER NOT NULL DEFAULT 1
                                                 CHECK (allow_existing_users_outside_domains IN (0, 1)),
    sensitive_action_max_age_secs        INTEGER NOT NULL DEFAULT 300
                                                 CHECK (sensitive_action_max_age_secs >= 0 AND sensitive_action_max_age_secs <= 86400),
    security_alerts_enabled              INTEGER NOT NULL DEFAULT 1
                                                 CHECK (security_alerts_enabled IN (0, 1)),
    security_alerts_revoke_link_ttl_secs INTEGER NOT NULL DEFAULT 86400
                                                 CHECK (security_alerts_revoke_link_ttl_secs BETWEEN 300 AND 604800),
    security_alerts_cooldown_secs        INTEGER NOT NULL DEFAULT 300
                                                 CHECK (security_alerts_cooldown_secs BETWEEN 0 AND 86400),
    privacy_data_export_enabled          INTEGER NOT NULL DEFAULT 1
                                                 CHECK (privacy_data_export_enabled IN (0, 1)),
    privacy_account_deletion_mode        TEXT    NOT NULL DEFAULT 'disabled'
                                                 CHECK (privacy_account_deletion_mode IN ('disabled', 'grace_period', 'immediate')),
    privacy_deletion_grace_period_days   INTEGER NOT NULL DEFAULT 14
                                                 CHECK (privacy_deletion_grace_period_days BETWEEN 1 AND 90),
    updated_at                           INTEGER NOT NULL
);

CREATE TABLE registration_invites (
    id          TEXT    PRIMARY KEY,
    code_hash   TEXT    NOT NULL UNIQUE,
    code_prefix TEXT    NOT NULL CHECK (length(code_prefix) BETWEEN 4 AND 16),
    bound_email TEXT    CHECK (bound_email IS NULL OR length(bound_email) <= 320),
    max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
    uses_count  INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
    note        TEXT    CHECK (note IS NULL OR length(note) <= 255),
    created_by  TEXT    REFERENCES users (id) ON DELETE SET NULL,
    expires_at  INTEGER,
    revoked_at  INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE INDEX idx_registration_invites_created_at
    ON registration_invites (created_at DESC, id DESC);
CREATE INDEX idx_registration_invites_active
    ON registration_invites (created_at DESC)
    WHERE revoked_at IS NULL;

CREATE TABLE registration_invite_redemptions (
    id          TEXT    PRIMARY KEY,
    invite_id   TEXT    NOT NULL REFERENCES registration_invites (id) ON DELETE CASCADE,
    user_id     TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redeemed_at INTEGER NOT NULL,
    CONSTRAINT registration_invite_redemptions_unique UNIQUE (invite_id, user_id)
);

CREATE INDEX idx_registration_invite_redemptions_invite_redeemed
    ON registration_invite_redemptions (invite_id, redeemed_at DESC);

CREATE TABLE user_known_devices (
    id                      TEXT    PRIMARY KEY,
    user_id                 TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_fingerprint_hash TEXT    NOT NULL CHECK (length(device_fingerprint_hash) BETWEEN 16 AND 128),
    ip_prefix               TEXT    NOT NULL CHECK (length(ip_prefix) BETWEEN 1 AND 64),
    device_summary          TEXT    NOT NULL CHECK (length(device_summary) BETWEEN 1 AND 160),
    first_seen_at           INTEGER NOT NULL,
    last_seen_at            INTEGER NOT NULL,
    CONSTRAINT user_known_devices_unique UNIQUE (user_id, device_fingerprint_hash, ip_prefix)
);

CREATE INDEX idx_user_known_devices_user_last_seen
    ON user_known_devices (user_id, last_seen_at DESC);

CREATE TABLE user_alert_preferences (
    user_id            TEXT    PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    new_login_email    INTEGER NOT NULL DEFAULT 1 CHECK (new_login_email IN (0, 1)),
    new_login_telegram INTEGER NOT NULL DEFAULT 1 CHECK (new_login_telegram IN (0, 1)),
    updated_at         INTEGER NOT NULL
);
