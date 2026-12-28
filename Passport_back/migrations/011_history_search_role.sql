DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zenit_id_history') THEN
        CREATE ROLE zenit_id_history NOLOGIN NOINHERIT;
    END IF;
END $$;
ALTER ROLE zenit_id_identity NOINHERIT;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM zenit_id_history;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM zenit_id_history;
GRANT SELECT ON id_cards, id_card_versions TO zenit_id_history;
GRANT zenit_id_history TO zenit_id_identity;
