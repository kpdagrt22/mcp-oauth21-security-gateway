-- 0003_audit_events_chain.up.sql
-- Numbers the records, so that a missing one leaves a gap. The numbers are also
-- in the encrypted content. Records from before this migration have none.

ALTER TABLE audit_events
    ADD COLUMN chain_id TEXT CHECK (length(chain_id) BETWEEN 16 AND 128),
    ADD COLUMN chain_position BIGINT CHECK (chain_position > 0),
    ADD CONSTRAINT audit_events_chain_complete CHECK ((chain_id IS NULL) = (chain_position IS NULL));

CREATE UNIQUE INDEX idx_audit_events_chain ON audit_events (chain_id, chain_position) WHERE chain_id IS NOT NULL;
