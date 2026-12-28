GRANT SELECT,INSERT,UPDATE,DELETE ON accounts,identities,sessions,recovery_codes,card_versions,verification_requests,audit_events,id_cards,id_card_versions,id_directory,oauth_pending,oauth_codes,oauth_consents,presentations TO zenit_id_auth;
GRANT SELECT,INSERT,UPDATE,DELETE ON accounts,identities,card_versions,verification_requests,audit_events,id_cards,id_card_versions,id_directory,presentations TO zenit_id_identity;
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO zenit_id_auth,zenit_id_identity;
GRANT SELECT ON id_directory TO zenit_id_directory_ro;
REVOKE ALL ON accounts,identities,sessions,recovery_codes,card_versions,verification_requests,audit_events,id_cards,id_card_versions,oauth_pending,oauth_codes,oauth_consents,presentations FROM zenit_id_directory_ro;
