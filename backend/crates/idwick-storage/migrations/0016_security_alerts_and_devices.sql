-- New-device/new-IP tracking, per-user login alert preferences, and runtime security alert settings (PostgreSQL 16+ compatible).

CREATE TABLE user_known_devices (
    id                      UUID        PRIMARY KEY,
    user_id                 UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_fingerprint_hash TEXT        NOT NULL CHECK (char_length(device_fingerprint_hash) BETWEEN 16 AND 128),
    ip_prefix               TEXT        NOT NULL CHECK (char_length(ip_prefix) BETWEEN 1 AND 64),
    device_summary          TEXT        NOT NULL CHECK (char_length(device_summary) BETWEEN 1 AND 160),
    first_seen_at           TIMESTAMPTZ NOT NULL,
    last_seen_at            TIMESTAMPTZ NOT NULL,
    CONSTRAINT user_known_devices_unique UNIQUE (user_id, device_fingerprint_hash, ip_prefix)
);

CREATE INDEX idx_user_known_devices_user_last_seen
    ON user_known_devices (user_id, last_seen_at DESC);

CREATE TABLE user_alert_preferences (
    user_id            UUID        PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    new_login_email    BOOLEAN     NOT NULL DEFAULT TRUE,
    new_login_telegram BOOLEAN     NOT NULL DEFAULT TRUE,
    updated_at         TIMESTAMPTZ NOT NULL
);

ALTER TABLE governance_settings
    ADD COLUMN security_alerts_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN security_alerts_revoke_link_ttl_secs INTEGER NOT NULL DEFAULT 86400
        CHECK (security_alerts_revoke_link_ttl_secs BETWEEN 300 AND 604800),
    ADD COLUMN security_alerts_cooldown_secs INTEGER NOT NULL DEFAULT 300
        CHECK (security_alerts_cooldown_secs BETWEEN 0 AND 86400);
