DO $$ BEGIN
  IF to_regclass('public.verification_requests') IS NOT NULL
     AND EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='verification_requests' AND column_name='id')
     AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='verification_requests' AND column_name='requester_account') THEN
    ALTER TABLE verification_requests RENAME TO verification_requests_legacy;
  END IF;
END $$;
CREATE TABLE verification_requests(request_ref text PRIMARY KEY,requester_account text NOT NULL REFERENCES accounts(id),target_account text NOT NULL REFERENCES accounts(id),requested_fields jsonb NOT NULL,purpose text NOT NULL,private_context text NOT NULL DEFAULT '',state text NOT NULL CHECK(state IN('pending','approved','denied','expired')),allowed_fields jsonb,created_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL DEFAULT now()+interval '5 minutes');
CREATE INDEX verification_party_created ON verification_requests(requester_account,created_at DESC);
CREATE INDEX verification_target_created ON verification_requests(target_account,created_at DESC);
CREATE TABLE presentations(presentation_ref text PRIMARY KEY,owner_account text NOT NULL REFERENCES accounts(id),kind text NOT NULL CHECK(kind IN('country_only','public_snapshot','recipient_bound')),status text NOT NULL CHECK(status IN('active','revoked','expired')),version_id text NOT NULL REFERENCES id_card_versions(version_id),version_no integer NOT NULL,snapshot jsonb NOT NULL,allowed_fields jsonb NOT NULL,recipient_sub text,created_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL);
CREATE INDEX presentations_owner ON presentations(owner_account,created_at DESC);
CREATE INDEX presentations_active ON presentations(presentation_ref) WHERE status='active';
GRANT SELECT,INSERT,UPDATE,DELETE ON verification_requests,presentations TO zenit_id_identity;
REVOKE ALL ON verification_requests,presentations FROM zenit_id_directory_ro;
