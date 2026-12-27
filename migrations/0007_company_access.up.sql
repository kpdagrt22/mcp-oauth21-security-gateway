-- 0007_company_access.up.sql
-- For access that the company's identity provider allows, without an approval.

-- Signed statements that somebody used already. Each one works only once, at whichever
-- gateway it arrives.
CREATE TABLE oauth_used_statements (
    statement_hash BYTEA PRIMARY KEY CHECK (octet_length(statement_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_oauth_used_statements_expires_at ON oauth_used_statements (expires_at);

-- A person gets a new statement every few minutes. It continues the session, so that the
-- MCP server does not lose its own.
ALTER TABLE oauth_refresh_tokens ADD COLUMN person_hash BYTEA CHECK (octet_length(person_hash) = 32);

CREATE UNIQUE INDEX uq_oauth_refresh_tokens_person
    ON oauth_refresh_tokens (person_hash, client_id, agent_id, audience)
    WHERE person_hash IS NOT NULL AND revoked_at IS NULL;
