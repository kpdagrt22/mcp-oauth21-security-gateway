-- 0002_audit_events_time_index.up.sql
-- Lets exports read a period without scanning the whole table. A BRIN index is
-- tiny and quick to build, and the rows already arrive in the order of time.

CREATE INDEX idx_audit_events_occurred_at ON audit_events USING brin (occurred_at);
