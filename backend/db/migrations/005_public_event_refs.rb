Sequel.migration do
  change do
    alter_table(:h_slot_events) do
      add_column :public_ref, String, null: false, default: ''
      add_foreign_key :appointment_id, :h_appointments
      add_index :public_ref, unique: true
    end
    alter_table(:h_reports) do
      add_column :note_id, Integer
    end
  end
end
