-- 0004_session_approver.down.sql

ALTER TABLE oauth_refresh_tokens
    DROP COLUMN approved_at,
    DROP COLUMN approved_by;
ALTER TABLE oauth_auth_codes DROP COLUMN approved_by;
