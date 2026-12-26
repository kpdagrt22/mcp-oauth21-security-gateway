-- 0004_session_approver.up.sql
-- Who approved a session and when, for "mcp-gateway sessions". Sessions from
-- before this migration have no value.

ALTER TABLE oauth_auth_codes ADD COLUMN approved_by TEXT;
ALTER TABLE oauth_refresh_tokens
    ADD COLUMN approved_by TEXT,
    ADD COLUMN approved_at TIMESTAMPTZ;
