-- Multi-Factor Authentication (2FA): per-user MFA settings, single-use backup codes,
-- and session AMR (Authentication Methods References) claim tracking (PostgreSQL 16+ compatible).

CREATE TABLE user_mfa_settings (
    user_id                   UUID        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    totp_enabled              BOOLEAN     NOT NULL DEFAULT FALSE,
    email_otp_enabled         BOOLEAN     NOT NULL DEFAULT FALSE,
    webauthn_enabled          BOOLEAN     NOT NULL DEFAULT FALSE,
    require_mfa_on_magic_link BOOLEAN     NOT NULL DEFAULT TRUE,
    require_mfa_after_passkey BOOLEAN     NOT NULL DEFAULT FALSE,
    totp_last_step            BIGINT,
    updated_at                TIMESTAMPTZ NOT NULL
);

CREATE TABLE user_mfa_backup_codes (
    id         UUID        PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  TEXT        NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT user_mfa_backup_codes_user_hash_unique UNIQUE (user_id, code_hash)
);

CREATE INDEX idx_user_mfa_backup_codes_user_unused
    ON user_mfa_backup_codes (user_id)
    WHERE used_at IS NULL;

ALTER TABLE sessions
    ADD COLUMN amr TEXT[] NOT NULL DEFAULT '{}';
