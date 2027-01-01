-- 0009_agent_registry.up.sql
-- Agent registry and workload attestation metadata.

CREATE TABLE agent_registry (
    agent_id TEXT PRIMARY KEY CHECK (agent_id ~ '^[a-z0-9][a-z0-9._-]{2,62}$'),
    owner TEXT NOT NULL CHECK (length(btrim(owner)) > 0),
    team TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT '',
    allowed_connectors TEXT[] NOT NULL DEFAULT '{}',
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    version TEXT NOT NULL DEFAULT '',
    image_digest TEXT NOT NULL DEFAULT '' CHECK (image_digest = '' OR image_digest ~ '^sha256:[0-9a-f]{64}$'),
    workload_identity TEXT NOT NULL DEFAULT '',
    public_key_thumbprint TEXT NOT NULL DEFAULT '' CHECK (public_key_thumbprint = '' OR public_key_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
    client_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'retired')),
    review_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    registered_by TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    CHECK (array_position(allowed_connectors, '') IS NULL),
    CHECK (array_position(allowed_scopes, '') IS NULL)
);
