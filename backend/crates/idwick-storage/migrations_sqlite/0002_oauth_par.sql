-- RFC 9126 Pushed Authorization Requests (PAR) per-client enforcement.
ALTER TABLE oauth_clients
    ADD COLUMN require_pushed_authorization_requests INTEGER NOT NULL DEFAULT 0
    CHECK (require_pushed_authorization_requests IN (0, 1));
