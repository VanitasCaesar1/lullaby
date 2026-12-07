-- An authorization code that is used twice means it leaked (RFC 6749 section 4.1.2). A code now keeps
-- its row after the first exchange, with the session that exchange created and when it happened, so
-- a second exchange can find and revoke that session. Used rows are removed ten minutes after the
-- exchange by the retention job.
--
-- Roll back by hand: ALTER TABLE authorization_codes DROP COLUMN session_id, DROP COLUMN consumed_at;
-- then delete version 9 from _sqlx_migrations.

ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS session_id uuid;
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS consumed_at timestamptz;
