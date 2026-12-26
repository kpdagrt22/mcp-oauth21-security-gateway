-- 0005_listed_clients.down.sql
-- Ends the sessions of clients without a row in oauth_clients.

DELETE FROM oauth_auth_codes code
WHERE NOT EXISTS (SELECT 1 FROM oauth_clients client WHERE client.client_id = code.client_id);
DELETE FROM oauth_refresh_tokens token
WHERE NOT EXISTS (SELECT 1 FROM oauth_clients client WHERE client.client_id = token.client_id);

ALTER TABLE oauth_auth_codes ADD CONSTRAINT oauth_auth_codes_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES oauth_clients (client_id) ON UPDATE CASCADE ON DELETE RESTRICT;
ALTER TABLE oauth_refresh_tokens ADD CONSTRAINT oauth_refresh_tokens_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES oauth_clients (client_id) ON UPDATE CASCADE ON DELETE RESTRICT;
