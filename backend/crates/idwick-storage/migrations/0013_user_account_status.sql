-- User account moderation status: active, suspended (optional TTL), or banned (permanent).

ALTER TABLE users
    ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'banned')),
    ADD COLUMN suspended_until TIMESTAMPTZ,
    ADD COLUMN suspended_reason TEXT
        CHECK (suspended_reason IS NULL OR char_length(suspended_reason) <= 500),
    ADD COLUMN suspended_reason_public BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN suspended_by UUID REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN suspended_at TIMESTAMPTZ;

ALTER TABLE users
    ADD CONSTRAINT users_status_consistency_check
        CHECK (
            (
                status = 'active'
                AND suspended_until IS NULL
                AND suspended_at IS NULL
                AND suspended_by IS NULL
                AND suspended_reason IS NULL
                AND suspended_reason_public = FALSE
            )
            OR (status = 'suspended')
            OR (status = 'banned' AND suspended_until IS NULL)
        );

CREATE INDEX idx_users_status_suspended_until
    ON users (status, suspended_until)
    WHERE status <> 'active';
