-- Admin-managed SMTP configuration singleton (PostgreSQL 16+ compatible).
-- Optional SMTP password is encrypted at rest using AES-256-GCM under the active KEK.

CREATE TABLE email_smtp_config (
    id                 TEXT        PRIMARY KEY CHECK (id = 'default'),
    enabled            BOOLEAN     NOT NULL DEFAULT FALSE,
    host               TEXT        NOT NULL CHECK (host !~ '^\s*$'),
    port               INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username           TEXT,
    kek_version        SMALLINT    CHECK (kek_version IS NULL OR kek_version > 0),
    password_encrypted BYTEA,
    tls_mode           TEXT        NOT NULL DEFAULT 'starttls'
                                   CHECK (tls_mode IN ('starttls', 'smtps', 'none')),
    from_address       TEXT        NOT NULL CHECK (from_address !~ '^\s*$'),
    from_name          TEXT,
    timeout_secs       INTEGER     NOT NULL DEFAULT 10 CHECK (timeout_secs BETWEEN 1 AND 120),
    magic_link_enabled BOOLEAN     NOT NULL DEFAULT TRUE,
    otp_enabled        BOOLEAN     NOT NULL DEFAULT TRUE,
    updated_at         TIMESTAMPTZ NOT NULL,
    CONSTRAINT email_smtp_password_kek_pair CHECK (
        (password_encrypted IS NULL AND kek_version IS NULL)
        OR (password_encrypted IS NOT NULL AND kek_version IS NOT NULL)
    )
);
