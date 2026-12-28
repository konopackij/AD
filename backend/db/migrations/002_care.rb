Sequel.migration do
  change do
    alter_table(:h_clinics) do
      add_foreign_key :owner_account_id, :h_accounts, null: false
      add_column :name, String, null: false, default: 'Clinic'
    end
    alter_table(:h_doctors) do
      add_foreign_key :account_id, :h_accounts, null: false
      add_foreign_key :clinic_id, :h_clinics
      add_column :display_name, String, null: false, default: 'Doctor'
    end
    alter_table(:h_slots) do
      add_foreign_key :doctor_id, :h_doctors, null: false
      add_column :starts_at, DateTime, null: false, default: Sequel::CURRENT_TIMESTAMP
      add_column :ends_at, DateTime, null: false, default: Sequel::CURRENT_TIMESTAMP
      add_column :timezone, String, null: false, default: 'UTC'
      add_column :state, String, null: false, default: 'open'
      add_constraint(:h_slots_nonempty, Sequel.lit('ends_at > starts_at'))
      add_index [:doctor_id, :starts_at, :ends_at]
    end
    alter_table(:h_appointments) do
      add_foreign_key :patient_id, :h_accounts, null: false
      add_foreign_key :slot_id, :h_slots, null: false
      add_column :state, String, null: false, default: 'booked'
      add_column :intake_private, String, text: true
      add_column :cancel_event_ref, String
      add_column :updated_at, DateTime, null: false, default: Sequel::CURRENT_TIMESTAMP
      add_index [:patient_id, :created_at]
    end
    create_table(:h_slot_events) do
      primary_key :id
      foreign_key :slot_id, :h_slots, null: false
      String :event_type, null: false
      DateTime :occurred_at, null: false
      index [:slot_id, :id]
    end
    alter_table(:h_encounters) do
      add_foreign_key :appointment_id, :h_appointments, null: false
      add_foreign_key :doctor_id, :h_doctors, null: false
      add_column :state, String, null: false, default: 'open'
    end
    alter_table(:h_doctor_notes) do
      add_foreign_key :encounter_id, :h_encounters, null: false
      add_foreign_key :doctor_id, :h_doctors, null: false
      add_column :private_text, String, text: true, null: false, default: ''
      add_column :published_at, DateTime
    end
    create_table(:h_reports) do
      primary_key :id
      foreign_key :encounter_id, :h_encounters, null: false
      foreign_key :author_account_id, :h_accounts, null: false
      String :body, text: true, null: false
      String :note_ids_json, text: true, null: false, default: '[]'
      DateTime :created_at, null: false
    end
  end
end
