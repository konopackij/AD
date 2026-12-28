Sequel.migration do
  change do
    create_table(:h_accounts) do
      primary_key :id
      String :display_name, null: true
      DateTime :created_at, null: false
    end
    create_table(:h_sso_links) do
      primary_key :id
      foreign_key :account_id, :h_accounts, null: false, on_delete: :cascade
      String :issuer, null: false
      String :subject, null: false
      String :contact_alias
      DateTime :created_at, null: false
      unique [:issuer, :subject]
    end
    create_table(:h_sessions, primary_key: false) do
      String :id, primary_key: true
      foreign_key :account_id, :h_accounts, null: false, on_delete: :cascade
      DateTime :expires_at, null: false
      DateTime :created_at, null: false
      index :expires_at
    end
    create_table(:h_sso_transactions, primary_key: false) do
      String :id, primary_key: true
      String :browser_hash, null: false
      String :nonce, null: false
      String :verifier, null: false
      String :redirect_uri, null: false
      DateTime :expires_at, null: false
      DateTime :consumed_at
      DateTime :created_at, null: false
      index :expires_at
    end
    create_table(:h_patient_entries) do
      primary_key :id
      foreign_key :patient_id, :h_accounts, null: false, on_delete: :cascade
      String :section, null: false
      String :text_value, text: true, null: false
      Integer :version, null: false, default: 1
      Integer :supersedes_id
      DateTime :created_at, null: false
      DateTime :revoked_at
      index [:patient_id, :section, :created_at]
    end
    create_table(:h_emergency_shares) do
      primary_key :id
      foreign_key :patient_id, :h_accounts, null: false, on_delete: :cascade
      String :public_ref, null: false, unique: true
      String :allowed_sections_json, text: true, null: false
      DateTime :expires_at, null: false
      DateTime :revoked_at
      DateTime :created_at, null: false
    end
    create_table(:h_patient_summaries) do
      foreign_key :account_id, :h_accounts, primary_key: true, on_delete: :cascade
      String :display_name
      String :contact_alias
      DateTime :updated_at, null: false
    end
    { h_clinics: [:owner_account_id], h_doctors: [:account_id], h_slots: [:doctor_id], h_appointments: [:patient_id],
      h_consents: [:account_id], h_encounters: [:appointment_id], h_doctor_notes: [:encounter_id],
      h_prescriptions: [:patient_id], h_medicines: [], h_plans: [], h_pharmacies: [:owner_account_id],
      h_inventory: [:pharmacy_id], h_orders: [:patient_id], h_policies: [:account_id], h_invoices: [:owner_account_id],
      h_ledger: [:account_id], h_history: [:account_id], h_consents: [:patient_id] }.each do |table, _|
      create_table?(table) { primary_key :id; DateTime :created_at, null: false }
    end
    alter_table(:h_consents) do
      add_foreign_key :patient_id, :h_accounts, null: false
      add_column :doctor_id, Integer, null: false
      add_column :sections_json, String, text: true, null: false, default: '[]'
      add_column :actions_json, String, text: true, null: false, default: '["read"]'
      add_column :expires_at, DateTime, null: false
      add_column :revoked_at, DateTime
    end
  end
end
