-- 0003_audit_events_chain.down.sql

DROP INDEX idx_audit_events_chain;
ALTER TABLE audit_events
    DROP CONSTRAINT audit_events_chain_complete,
    DROP COLUMN chain_position,
    DROP COLUMN chain_id;
