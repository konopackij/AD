Sequel.migration do
  change do
    alter_table(:h_prescriptions) do
      add_foreign_key :patient_id, :h_accounts, null: false
      add_foreign_key :medicine_id, :h_medicines, null: false
      add_foreign_key :encounter_id, :h_encounters
      add_column :quantity, Integer, null: false, default: 1
      add_column :private_note, String, text: true, null: false, default: ''
      add_column :state, String, null: false, default: 'draft'
      add_column :verify_ref, String, null: false, default: ''
      add_column :verify_exp, DateTime
      add_column :quantity_reserved, Integer, null: false, default: 0
      add_column :quantity_dispensed, Integer, null: false, default: 0
      add_column :issued_at, DateTime
      add_column :updated_at, DateTime, null: false, default: Sequel::CURRENT_TIMESTAMP
    end
    alter_table(:h_medicines) do
      add_column :code, String, null: false, default: 'MED'
      add_column :name, String, null: false, default: 'Medicine'
      add_column :description, String, null: false, default: ''
      add_column :active, TrueClass, null: false, default: true
      add_unique_constraint :code
    end
    alter_table(:h_pharmacies) do
      add_foreign_key :owner_account_id, :h_accounts, null: false
      add_column :name, String, null: false, default: 'Pharmacy'
      add_column :country, String, null: false, default: 'ZZ'
      add_column :active, TrueClass, null: false, default: true
    end
    alter_table(:h_inventory) do
      add_foreign_key :pharmacy_id, :h_pharmacies, null: false
      add_foreign_key :medicine_id, :h_medicines, null: false
      add_column :stock, Integer, null: false, default: 0
      add_column :reserved, Integer, null: false, default: 0
      add_unique_constraint [:pharmacy_id, :medicine_id]
      add_constraint(:h_inventory_stock_bounds, Sequel.lit('stock >= reserved AND reserved >= 0'))
    end
    create_table(:h_pharmacy_staff) do
      primary_key :id
      foreign_key :pharmacy_id, :h_pharmacies, null: false, on_delete: :cascade
      foreign_key :account_id, :h_accounts, null: false, on_delete: :cascade
      String :role, null: false, default: 'staff'
      DateTime :created_at, null: false
      unique [:pharmacy_id, :account_id]
    end
    alter_table(:h_orders) do
      add_foreign_key :patient_id, :h_accounts, null: false
      add_foreign_key :prescription_id, :h_prescriptions, null: false
      add_foreign_key :pharmacy_id, :h_pharmacies, null: false
      add_column :quantity, Integer, null: false, default: 1
      add_column :reserved_quantity, Integer, null: false, default: 0
      add_column :dispensed_quantity, Integer, null: false, default: 0
      add_column :reserved_until, DateTime
      add_column :state, String, null: false, default: 'reserved'
      add_column :idempotency_key, String, null: false, default: ''
      add_index [:patient_id, :idempotency_key], unique: true
    end
    create_table(:h_dispenses) do
      primary_key :id
      foreign_key :order_id, :h_orders, null: false
      Integer :quantity, null: false
      DateTime :created_at, null: false
    end
  end
end
