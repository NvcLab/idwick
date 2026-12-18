-- WebAuthn / Passkeys credential metadata and discoverable lookup index (PostgreSQL 16+ compatible).

ALTER TABLE user_credentials
    ADD COLUMN external_id     TEXT,
    ADD COLUMN label           TEXT,
    ADD COLUMN transports      TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN backup_eligible BOOLEAN,
    ADD COLUMN backup_state    BOOLEAN;

CREATE UNIQUE INDEX idx_user_credentials_kind_external_id
    ON user_credentials (kind, external_id)
    WHERE external_id IS NOT NULL;
