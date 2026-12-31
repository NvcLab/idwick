-- RFC 9126 Pushed Authorization Requests (PAR) per-client enforcement.
ALTER TABLE oauth_clients
    ADD COLUMN require_pushed_authorization_requests BOOLEAN NOT NULL DEFAULT FALSE;
