-- 0007_company_access.down.sql

DROP INDEX uq_oauth_refresh_tokens_person;
ALTER TABLE oauth_refresh_tokens DROP COLUMN person_hash;
DROP TABLE oauth_used_statements;
