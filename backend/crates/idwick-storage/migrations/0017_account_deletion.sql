-- Self-service account deletion with optional grace period and runtime privacy settings (PostgreSQL 16+ compatible).

ALTER TABLE users
    DROP CONSTRAINT IF EXISTS users_status_check,
    DROP CONSTRAINT IF EXISTS users_status_consistency_check;

ALTER TABLE users
    ADD COLUMN deletion_requested_at TIMESTAMPTZ,
    ADD COLUMN scheduled_deletion_at TIMESTAMPTZ;

ALTER TABLE users
    ADD CONSTRAINT users_status_check
        CHECK (status IN ('active', 'suspended', 'banned', 'pending_deletion')),
    ADD CONSTRAINT users_status_consistency_check
        CHECK (
            (
                status = 'active'
                AND suspended_until IS NULL
                AND suspended_at IS NULL
                AND suspended_by IS NULL
                AND suspended_reason IS NULL
                AND suspended_reason_public = FALSE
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
                AND suspended_reason_public = FALSE
                AND deletion_requested_at IS NOT NULL
                AND scheduled_deletion_at IS NOT NULL
                AND scheduled_deletion_at >= deletion_requested_at
            )
        );

CREATE INDEX idx_users_scheduled_deletion
    ON users (scheduled_deletion_at)
    WHERE scheduled_deletion_at IS NOT NULL;

ALTER TABLE governance_settings
    ADD COLUMN privacy_data_export_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN privacy_account_deletion_mode TEXT NOT NULL DEFAULT 'disabled'
        CHECK (privacy_account_deletion_mode IN ('disabled', 'grace_period', 'immediate')),
    ADD COLUMN privacy_deletion_grace_period_days INTEGER NOT NULL DEFAULT 14
        CHECK (privacy_deletion_grace_period_days BETWEEN 1 AND 90);
