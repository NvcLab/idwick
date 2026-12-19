-- Enforce case-insensitive uniqueness on users.username (PostgreSQL 16+).
-- Any pre-existing case-insensitive duplicates should be resolved before applying
-- this migration in production; standard deployments with unique usernames migrate cleanly.
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower_unique
    ON users (LOWER(username))
    WHERE username IS NOT NULL;
