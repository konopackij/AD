Sequel.migration do
  up do
    alter_table(:h_accounts) { add_column :contact_alias, String }
    alter_table(:h_sso_links) do
      add_column :link_method, String, null: false, default: 'legacy_unverified'
      add_constraint(:sso_link_method, link_method: %w[legacy_unverified issuer_subject])
    end
    alter_table(:h_sso_links) { set_column_default :link_method, nil }
    run <<~SQL
      UPDATE h_accounts a SET contact_alias = l.contact_alias
      FROM h_sso_links l
      WHERE l.account_id = a.id
      AND NOT EXISTS (SELECT 1 FROM h_sso_links other WHERE other.account_id = a.id AND other.id <> l.id)
    SQL

    alter_table(:h_sessions) do
      add_column :session_hash, String, size: 64
      add_column :issuer, String
      add_column :subject, String
      add_column :revoked_at, DateTime
    end
    run <<~SQL
      UPDATE h_sessions
      SET session_hash = encode(sha256(convert_to(id, 'UTF8')), 'hex')
    SQL
    run <<~SQL
      UPDATE h_sessions s SET issuer = l.issuer, subject = l.subject
      FROM h_sso_links l
      WHERE l.account_id = s.account_id
      AND NOT EXISTS (SELECT 1 FROM h_sso_links other WHERE other.account_id = s.account_id AND other.id <> l.id)
    SQL
    alter_table(:h_sessions) do
      drop_column :id
      add_primary_key [:session_hash]
    end
  end
end

