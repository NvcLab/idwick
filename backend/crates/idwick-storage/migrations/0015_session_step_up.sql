-- Step-up authentication assurance tracking on sessions, OIDC client defaults,
-- and runtime sensitive-action re-authentication policy (PostgreSQL 16+ compatible).

ALTER TABLE sessions
    ADD COLUMN auth_time TIMESTAMPTZ,
    ADD COLUMN acr TEXT NOT NULL DEFAULT 'urn:idwick:aal:1'
        CHECK (acr IN ('urn:idwick:aal:1', 'urn:idwick:aal:2')),
    ADD COLUMN step_up_at TIMESTAMPTZ;

UPDATE sessions
SET auth_time = created_at
WHERE auth_time IS NULL;

ALTER TABLE sessions
    ALTER COLUMN auth_time SET NOT NULL;

ALTER TABLE oauth_clients
    ADD COLUMN default_max_age_secs INTEGER
        CHECK (default_max_age_secs IS NULL OR default_max_age_secs >= 0),
    ADD COLUMN default_acr_values TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE governance_settings
    ADD COLUMN sensitive_action_max_age_secs INTEGER NOT NULL DEFAULT 300
        CHECK (sensitive_action_max_age_secs >= 0 AND sensitive_action_max_age_secs <= 86400);
