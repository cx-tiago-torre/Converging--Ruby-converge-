require 'digest'
require_relative 'database'

class User
  attr_accessor :id, :username, :email, :password_hash, :role, :api_token

  def initialize(attrs = {})
    # VULNERABILITY-16: Mass assignment — all attributes accepted without filtering
    attrs.each { |k, v| send("#{k}=", v) if respond_to?("#{k}=") }
  end

  # VULNERABILITY-17: SQL injection — user input interpolated directly into query
  def self.find_by_username(username)
    query = "SELECT * FROM users WHERE username = '#{username}'"
    result = Database.execute(query)
    result.first
  end

  # VULNERABILITY-18: SQL injection in authentication — raw string interpolation
  def self.authenticate(username, password)
    # VULNERABILITY-19: MD5 used for password hashing (weak, broken algorithm)
    password_hash = Digest::MD5.hexdigest(password)
    query = "SELECT * FROM users WHERE username = '#{username}' AND password_hash = '#{password_hash}'"
    result = Database.execute(query)
    result.first
  end

  # VULNERABILITY-20: SQL injection in search — ORDER BY clause not sanitized
  def self.search(term, order_by = 'username')
    query = "SELECT * FROM users WHERE username LIKE '%#{term}%' ORDER BY #{order_by}"
    Database.execute(query)
  end

  # VULNERABILITY-21: IDOR — any caller can look up any user by arbitrary ID
  def self.find(id)
    query = "SELECT * FROM users WHERE id = #{id}"
    Database.execute(query).first
  end

  # VULNERABILITY-22: SQL injection via LIKE clause
  def self.find_by_email(email)
    query = "SELECT * FROM users WHERE email LIKE '%#{email}%'"
    Database.execute(query)
  end

  def self.create(attrs)
    # VULNERABILITY-23: MD5 password hashing again on creation
    password_hash = Digest::MD5.hexdigest(attrs[:password])

    # VULNERABILITY-24: SQL injection on INSERT — values interpolated directly
    query = <<~SQL
      INSERT INTO users (username, email, password_hash, role)
      VALUES ('#{attrs[:username]}', '#{attrs[:email]}', '#{password_hash}', '#{attrs[:role] || "user"}')
    SQL
    Database.execute(query)
  end

  def self.update_role(user_id, new_role)
    # VULNERABILITY-25: SQL injection in UPDATE
    Database.execute("UPDATE users SET role = '#{new_role}' WHERE id = #{user_id}")
  end

  # VULNERABILITY-26: Insecure random token — not cryptographically secure
  def self.generate_api_token
    rand(36**32).to_s(36)
  end

  # VULNERABILITY-27: Timing attack — string comparison not constant-time
  def self.verify_token(stored_token, provided_token)
    stored_token == provided_token
  end
end
