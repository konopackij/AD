ALTER TABLE sessions ADD COLUMN session_ref text;
UPDATE sessions SET session_ref=md5(random()::text || clock_timestamp()::text) WHERE session_ref IS NULL;
ALTER TABLE sessions ALTER COLUMN session_ref SET NOT NULL;
ALTER TABLE sessions ADD CONSTRAINT sessions_session_ref_unique UNIQUE(session_ref);
CREATE INDEX sessions_owner_expiry ON sessions(account_id,expires_at DESC);
CREATE UNIQUE INDEX recovery_codes_active_hash ON recovery_codes(code_hash) WHERE consumed_at IS NULL;
