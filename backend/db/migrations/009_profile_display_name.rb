Sequel.migration do
  change do
    alter_table(:h_accounts) do
      add_column :profile_display_name, String, text: true
    end
  end
end
