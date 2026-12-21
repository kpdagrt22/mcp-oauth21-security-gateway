-- 0001_initial_schema.up.sql
-- Additive initial schema for OAuth 2.1 state and append-only encrypted audit.

CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY CHECK (length(client_id) BETWEEN 1 AND 128),
    client_name TEXT NOT NULL CHECK (length(client_name) BETWEEN 1 AND 256),
    agent_id TEXT NOT NULL CHECK (agent_id ~ '^[a-z0-9][a-z0-9._-]{2,62}$'),
    redirect_uris TEXT[] NOT NULL CHECK (cardinality(redirect_uris) > 0),
    allowed_audiences TEXT[] NOT NULL CHECK (cardinality(allowed_audiences) > 0),
    allowed_scopes TEXT[] NOT NULL CHECK (cardinality(allowed_scopes) > 0),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (array_position(redirect_uris, '') IS NULL),
    CHECK (array_position(allowed_audiences, '') IS NULL),
    CHECK (array_position(allowed_scopes, '') IS NULL)
);

CREATE TABLE oauth_auth_codes (
    code_hash BYTEA PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    agent_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    audience TEXT NOT NULL,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) > 0),
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    family_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (array_position(scopes, '') IS NULL),
    CHECK (expires_at > created_at),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CHECK (
        (consumed_at IS NULL AND family_id IS NULL)
        OR (consumed_at IS NOT NULL AND family_id IS NOT NULL)
    )
);

CREATE INDEX idx_oauth_auth_codes_expires_at ON oauth_auth_codes (expires_at);

CREATE TABLE oauth_refresh_tokens (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    family_id TEXT NOT NULL CHECK (length(family_id) BETWEEN 16 AND 128),
    client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    agent_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    audience TEXT NOT NULL,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    replaced_by_hash BYTEA CHECK (replaced_by_hash IS NULL OR octet_length(replaced_by_hash) = 32),
    CHECK (array_position(scopes, '') IS NULL),
    CHECK (expires_at > created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX idx_oauth_refresh_tokens_family_id ON oauth_refresh_tokens (family_id);
CREATE INDEX idx_oauth_refresh_tokens_client_id ON oauth_refresh_tokens (client_id);

CREATE TABLE audit_events (
    event_id TEXT PRIMARY KEY CHECK (length(event_id) BETWEEN 16 AND 128),
    agent_id TEXT NOT NULL CHECK (length(agent_id) BETWEEN 1 AND 128),
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 128),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    key_id TEXT NOT NULL CHECK (length(key_id) BETWEEN 1 AND 128),
    wrapped_dek BYTEA NOT NULL CHECK (octet_length(wrapped_dek) > 0),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) > 0)
);

CREATE FUNCTION audit_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

CREATE TRIGGER audit_events_no_update_delete
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

CREATE TRIGGER audit_events_no_truncate
BEFORE TRUNCATE ON audit_events
FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();
