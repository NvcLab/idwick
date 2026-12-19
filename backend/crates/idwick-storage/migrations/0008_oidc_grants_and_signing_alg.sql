-- Add OAuth2/OIDC allowed_grants and per-client signing_algorithm (PostgreSQL 16+ compatible).

ALTER TABLE oauth_clients
    ADD COLUMN allowed_grants TEXT[] NOT NULL DEFAULT ARRAY['authorization_code', 'refresh_token']::TEXT[],
    ADD COLUMN signing_algorithm TEXT NOT NULL DEFAULT 'EdDSA'
        CHECK (signing_algorithm IN ('EdDSA', 'ES256', 'RS256'));
