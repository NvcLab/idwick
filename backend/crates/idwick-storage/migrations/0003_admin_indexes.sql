-- Indexes supporting Admin API filtering, pagination, RBAC checks, and CLI email lookup.

CREATE INDEX idx_users_role ON users (role);
CREATE INDEX idx_users_email_lower ON users (LOWER(email)) WHERE email IS NOT NULL;
CREATE INDEX idx_audit_logs_event_created ON audit_logs (event_type, created_at DESC);
