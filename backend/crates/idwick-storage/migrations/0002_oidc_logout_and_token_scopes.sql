-- Add OIDC RP-Initiated Logout redirect URIs and refresh-token granted scopes.

ALTER TABLE oauth_clients
    ADD COLUMN post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE refresh_tokens
    ADD COLUMN scopes TEXT[] NOT NULL DEFAULT '{}';
