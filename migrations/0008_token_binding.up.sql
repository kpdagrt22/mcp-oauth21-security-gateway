-- 0008_token_binding.up.sql
-- Sender-constrained token bindings (RFC 9449 DPoP and RFC 8705 mTLS).

ALTER TABLE oauth_clients
    ADD COLUMN require_dpop BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE oauth_auth_codes
    ADD COLUMN dpop_jkt TEXT CHECK (dpop_jkt IS NULL OR dpop_jkt ~ '^[A-Za-z0-9_-]{43}$');

ALTER TABLE oauth_refresh_tokens
    ADD COLUMN dpop_jkt TEXT CHECK (dpop_jkt IS NULL OR dpop_jkt ~ '^[A-Za-z0-9_-]{43}$'),
    ADD COLUMN cert_thumbprint TEXT CHECK (cert_thumbprint IS NULL OR cert_thumbprint ~ '^[A-Za-z0-9_-]{43}$');
