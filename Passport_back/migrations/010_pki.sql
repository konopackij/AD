CREATE SEQUENCE IF NOT EXISTS pki_crl_number_seq AS bigint MINVALUE 1 START 1;
CREATE TABLE IF NOT EXISTS pki_certificates (
    team_id text NOT NULL,
    account_id text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    serial text NOT NULL,
    idempotency_key text NOT NULL,
    csr_sha256 char(64) NOT NULL,
    certificate_pem text NOT NULL,
    issuer text NOT NULL DEFAULT '',
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason smallint,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(team_id,serial),
    UNIQUE(team_id,account_id,idempotency_key),
    CHECK(serial ~ '^[0-9a-f]{1,40}$'),
    CHECK(not_after > not_before),
    CHECK((revoked_at IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX IF NOT EXISTS pki_certificates_owner_created ON pki_certificates(team_id,account_id,created_at DESC);
CREATE INDEX IF NOT EXISTS pki_certificates_revoked ON pki_certificates(team_id,serial) WHERE revoked_at IS NOT NULL;
GRANT SELECT,INSERT,UPDATE ON pki_certificates TO zenit_id_identity;
GRANT USAGE,SELECT ON SEQUENCE pki_crl_number_seq TO zenit_id_identity;
REVOKE ALL ON pki_certificates,pki_crl_number_seq FROM zenit_id_directory_ro,zenit_id_auth;
