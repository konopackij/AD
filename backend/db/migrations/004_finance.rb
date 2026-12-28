Sequel.migration do
  change do
    create_table(:h_wallets) do
      foreign_key :account_id, :h_accounts, primary_key: true, on_delete: :cascade
      Integer :balance_minor, null: false, default: 0
      constraint(:wallet_nonnegative, Sequel.lit('balance_minor >= 0'))
    end
    alter_table(:h_ledger) do
      add_foreign_key :account_id, :h_accounts, null: false
      add_foreign_key :invoice_id, :h_invoices
      add_column :type, String, null: false, default: 'credit'
      add_column :amount_minor, Integer, null: false, default: 0
      add_column :idempotency_key, String, null: false, default: ''
      add_index [:account_id, :idempotency_key], unique: true
      add_index [:account_id, :type]
    end
    alter_table(:h_policies) do
      add_foreign_key :patient_id, :h_accounts, null: false
      add_column :plan_code, String, null: false, default: 'BASIC'
      add_column :plan_snapshot_json, String, text: true, null: false, default: '{}'
      add_column :start_at, DateTime
      add_column :end_at, DateTime
      add_column :coverage_limit, Integer, null: false, default: 0
      add_column :coverage_reserved, Integer, null: false, default: 0
      add_column :coverage_used, Integer, null: false, default: 0
      add_column :state, String, null: false, default: 'pending'
      add_constraint(:policy_coverage_bounds, Sequel.lit('coverage_limit >= coverage_reserved + coverage_used AND coverage_reserved >= 0 AND coverage_used >= 0'))
    end
    alter_table(:h_invoices) do
      add_foreign_key :patient_id, :h_accounts, null: false
      add_column :source_type, String, null: false, default: 'visit'
      add_column :source_id, Integer
      add_column :amount_minor, Integer, null: false, default: 0
      add_column :covered_minor, Integer, null: false, default: 0
      add_column :payable_minor, Integer, null: false, default: 0
      add_column :public_pay_ref, String, null: false, default: ''
      add_column :state, String, null: false, default: 'quoted'
      add_column :quote_version, Integer, null: false, default: 1
      add_column :expires_at, DateTime
      add_column :coverage_state, String, null: false, default: 'none'
      add_column :coverage_expires_at, DateTime
      add_column :idempotency_key, String, null: false, default: ''
      add_column :paid_at, DateTime
      add_column :refunded_at, DateTime
      add_index :public_pay_ref, unique: true
    end
  end
end
