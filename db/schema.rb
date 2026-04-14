ActiveRecord::Schema.define(version: 2024_01_01_000000) do

  create_table :users, force: :cascade do |t|
    t.string   :username,      null: false
    t.string   :email,         null: false
    t.string   :password_hash, null: false   # MD5 hash stored
    t.string   :role,          default: 'user'
    t.string   :api_token
    t.string   :reset_token                  # VULNERABILITY-142: Reset token stored in plaintext
    t.datetime :reset_token_expires_at       # No server-side expiry enforced in code
    t.timestamps
  end

  create_table :posts, force: :cascade do |t|
    t.string   :title,     null: false
    t.text     :body                         # HTML stored without sanitization
    t.string   :tags
    t.integer  :author_id
    t.boolean  :published, default: false
    t.timestamps
  end

  create_table :sessions, force: :cascade do |t|
    t.integer  :user_id
    t.string   :token                        # VULNERABILITY-143: Session token stored in plaintext DB
    t.string   :ip_address
    t.string   :user_agent
    t.datetime :created_at
    t.datetime :last_active_at
    # VULNERABILITY-144: No session expiry column enforced at the DB level
  end

  create_table :audit_logs, force: :cascade do |t|
    t.integer  :user_id
    t.string   :action
    t.text     :details                      # VULNERABILITY-145: Sensitive data (passwords?) logged
    t.string   :ip_address
    t.datetime :created_at
  end

end
