INSERT INTO identities(account_id,sub)
SELECT a.id, COALESCE(c.sub,replace(gen_random_uuid()::text,'-',''))
FROM accounts a LEFT JOIN id_cards c ON c.account_id=a.id
ON CONFLICT (account_id) DO NOTHING;

INSERT INTO id_cards(account_id,sub,current_version)
SELECT account_id,sub,1 FROM identities
ON CONFLICT (account_id) DO NOTHING;

INSERT INTO id_card_versions(version_id,account_id,version_no,display_name)
SELECT replace(gen_random_uuid()::text,'-',''),c.account_id,1,a.display_name
FROM id_cards c JOIN accounts a ON a.id=c.account_id WHERE c.current_version=1
ON CONFLICT (account_id,version_no) DO NOTHING;

INSERT INTO id_directory(sub,account_id,display_name,country)
SELECT c.sub,c.account_id,v.display_name,v.country FROM id_cards c
JOIN id_card_versions v ON v.account_id=c.account_id AND v.version_no=c.current_version
ON CONFLICT (account_id) DO NOTHING;

ALTER TABLE oauth_pending ADD COLUMN session_hash text;
DELETE FROM oauth_pending WHERE session_hash IS NULL;
ALTER TABLE oauth_pending ALTER COLUMN session_hash SET NOT NULL;
REVOKE ALL ON accounts,sessions,recovery_codes,oauth_pending,oauth_codes,oauth_consents FROM zenit_id_identity;
REVOKE ALL ON id_card_versions FROM zenit_id_auth,zenit_id_identity;
GRANT INSERT,SELECT ON id_card_versions TO zenit_id_auth,zenit_id_identity;
REVOKE ALL ON verification_requests_legacy FROM zenit_id_directory_ro;
CREATE INDEX oauth_codes_actor ON oauth_codes(account_id,client_id) WHERE consumed_at IS NULL;
CREATE INDEX presentations_owner_ref ON presentations(owner_account,presentation_ref);
