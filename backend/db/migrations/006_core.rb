Sequel.migration do
  up do
    create_table(:h_patient_current) do
      foreign_key :patient_id, :h_accounts, null: false
      String :section, null: false
      foreign_key :entry_id, :h_patient_entries, null: false
      primary_key [:patient_id, :section]
    end
    run <<~SQL
      INSERT INTO h_patient_current (patient_id, section, entry_id)
      SELECT DISTINCT ON (patient_id, section) patient_id, section, id
      FROM h_patient_entries WHERE revoked_at IS NULL
      ORDER BY patient_id, section, version DESC, id DESC
    SQL
    alter_table(:h_clinics) do
      add_column :country, String, null: false, default: 'RU'
      add_column :time_zone, String, null: false, default: 'UTC'
    end
    alter_table(:h_doctors) do
      add_column :specialty, String, null: false, default: 'General practice'
      add_column :languages_json, String, text: true, null: false, default: '["ru"]'
    end
    alter_table(:h_appointments) { add_column :canceled_at, DateTime }
    create_table(:h_idempotency) do
      foreign_key :actor_id, :h_accounts, null: false
      String :operation, null: false
      String :key, null: false
      String :request_hash, null: false
      String :result_json, text: true, null: false
      DateTime :created_at, null: false
      primary_key [:actor_id, :operation, :key]
    end
    alter_table(:h_policies) { add_column :country, String, null: false, default: 'RU' }
    alter_table(:h_invoices) do
      add_foreign_key :policy_id, :h_policies
      add_foreign_key :payer_id, :h_accounts
      add_column :coverage_percent, Integer, null: false, default: 0
      add_index [:source_type, :source_id]
    end
    self[:h_invoices].where(state: 'paid', payer_id: nil).update(payer_id: Sequel[:patient_id])
    run <<~SQL
      CREATE UNIQUE INDEX h_welcome_once ON h_ledger (account_id) WHERE type = 'welcome'
    SQL
    run <<~SQL
      WITH credits AS (
        INSERT INTO h_ledger (account_id, type, amount_minor, idempotency_key, created_at)
        SELECT id, 'welcome', 50000, 'welcome:v1', CURRENT_TIMESTAMP FROM h_accounts
        ON CONFLICT DO NOTHING RETURNING account_id
      )
      INSERT INTO h_wallets (account_id, balance_minor)
      SELECT account_id, 50000 FROM credits
      ON CONFLICT (account_id) DO UPDATE
      SET balance_minor = h_wallets.balance_minor + EXCLUDED.balance_minor
    SQL
    30.times do |index|
      code = format('EDU-%02d', index + 1)
      self[:h_medicines].insert_conflict(target: :code).insert(
        code: code, name: "Учебный препарат #{index + 1}", created_at: Time.now.utc
      )
    end
    %w[RU KZ AM].each do |country|
      owner = self[:h_accounts].insert(display_name: "Учебный каталог #{country}", created_at: Time.now.utc)
      3.times do |index|
        pharmacy = self[:h_pharmacies].insert(owner_account_id: owner, country: country,
          name: "Учебная аптека #{country} #{index + 1}", created_at: Time.now.utc)
        self[:h_medicines].select_map(:id).each do |medicine|
          self[:h_inventory].insert(pharmacy_id: pharmacy, medicine_id: medicine, stock: 10, created_at: Time.now.utc)
        end
      end
    end
  end
end

