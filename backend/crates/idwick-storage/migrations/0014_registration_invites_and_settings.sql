-- Runtime governance settings singleton override and registration invites (PostgreSQL 16+ compatible).
-- Raw invite codes are NEVER stored; only SHA-256 hex digest (`code_hash`) and short prefix (`code_prefix`).

CREATE TABLE governance_settings (
    id                                   TEXT        PRIMARY KEY CHECK (id = 'default'),
    registration_mode                    TEXT        NOT NULL DEFAULT 'open'
                                                     CHECK (registration_mode IN ('open', 'invite_only', 'closed')),
    allowed_email_domains                TEXT[]      NOT NULL DEFAULT '{}',
    allow_existing_users_outside_domains BOOLEAN     NOT NULL DEFAULT TRUE,
    updated_at                           TIMESTAMPTZ NOT NULL
);

CREATE TABLE registration_invites (
    id          UUID        PRIMARY KEY,
    code_hash   TEXT        NOT NULL UNIQUE,
    code_prefix TEXT        NOT NULL CHECK (char_length(code_prefix) BETWEEN 4 AND 16),
    bound_email TEXT        CHECK (bound_email IS NULL OR char_length(bound_email) <= 320),
    max_uses    INTEGER     NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
    uses_count  INTEGER     NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
    note        TEXT        CHECK (note IS NULL OR char_length(note) <= 255),
    created_by  UUID        REFERENCES users(id) ON DELETE SET NULL,
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_registration_invites_created_at
    ON registration_invites (created_at DESC, id DESC);

CREATE INDEX idx_registration_invites_active
    ON registration_invites (created_at DESC)
    WHERE revoked_at IS NULL;

CREATE TABLE registration_invite_redemptions (
    id          UUID        PRIMARY KEY,
    invite_id   UUID        NOT NULL REFERENCES registration_invites(id) ON DELETE CASCADE,
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redeemed_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT registration_invite_redemptions_unique UNIQUE (invite_id, user_id)
);

CREATE INDEX idx_registration_invite_redemptions_invite_redeemed
    ON registration_invite_redemptions (invite_id, redeemed_at DESC);
