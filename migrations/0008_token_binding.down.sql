-- 0008_token_binding.down.sql
-- Reverses sender-constrained token binding columns.

ALTER TABLE oauth_refresh_tokens
    DROP COLUMN IF EXISTS cert_thumbprint,
    DROP COLUMN IF EXISTS dpop_jkt;

ALTER TABLE oauth_auth_codes
    DROP COLUMN IF EXISTS dpop_jkt;

ALTER TABLE oauth_clients
    DROP COLUMN IF EXISTS require_dpop;
