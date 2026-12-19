-- Track throttled session activity timestamp (last_seen_at) for Active Sessions UI.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

UPDATE sessions
SET last_seen_at = created_at
WHERE last_seen_at IS NULL;

ALTER TABLE sessions
    ALTER COLUMN last_seen_at SET NOT NULL;
