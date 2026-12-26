-- 0005_listed_clients.up.sql
-- Clients in GATEWAY_CLIENTS have no row in oauth_clients. The gateway checks at
-- every refresh whether the client still exists.

ALTER TABLE oauth_auth_codes DROP CONSTRAINT oauth_auth_codes_client_id_fkey;
ALTER TABLE oauth_refresh_tokens DROP CONSTRAINT oauth_refresh_tokens_client_id_fkey;
