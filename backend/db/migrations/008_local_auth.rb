Sequel.migration do
  up do
    alter_table(:h_sessions) do
      add_column :auth_method, String, null: false, default: 'sso'
      add_constraint(:session_auth_method, auth_method: %w[sso local])
    end

    create_table(:h_local_credentials) do
      primary_key :id
      foreign_key :account_id, :h_accounts, null: false, unique: true, on_delete: :cascade
      String :login_id, size: 64, null: false, unique: true
      String :password_hash, size: 256, null: false
      Integer :failed_attempts, null: false, default: 0
      DateTime :locked_until
      DateTime :created_at, null: false
      DateTime :updated_at, null: false
      DateTime :last_login_at
      constraint(:local_login_length, Sequel.lit("length(login_id) BETWEEN 3 AND 64"))
      constraint(:local_failed_attempts, failed_attempts: 0..5)
      index :locked_until
    end
  end

  down do
    drop_table(:h_local_credentials)
    alter_table(:h_sessions) do
      drop_constraint :session_auth_method
      drop_column :auth_method
    end
  end
end
