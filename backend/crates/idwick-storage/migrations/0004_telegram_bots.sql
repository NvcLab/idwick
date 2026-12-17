-- Multi-bot encrypted Telegram bot registry (PostgreSQL 16+ compatible).

CREATE TABLE telegram_bots (
    bot_id              TEXT        PRIMARY KEY CHECK (bot_id !~ '^\s*$'),
    bot_username        TEXT        NOT NULL CHECK (bot_username !~ '^\s*$'),
    kek_version         SMALLINT    NOT NULL CHECK (kek_version > 0),
    bot_token_encrypted BYTEA       NOT NULL,
    enabled             BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_telegram_bots_enabled ON telegram_bots (enabled);
