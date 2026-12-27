-- 0006_rate_limits.up.sql
-- One bucket for each limit in the policy, so there are never many rows. After a crash of
-- the database the table is empty, and the limits start again from zero. In return,
-- PostgreSQL does not have to write every call to its log (UNLOGGED).

CREATE UNLOGGED TABLE rate_limits (
    bucket   TEXT PRIMARY KEY,
    empty_at TIMESTAMPTZ NOT NULL
) WITH (fillfactor = 50);
