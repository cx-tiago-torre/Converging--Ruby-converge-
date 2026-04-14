require_relative 'application_controller'
require_relative '../models/user'
require 'open3'
require 'yaml'

class AdminController < ApplicationController

  # VULNERABILITY-61: Hardcoded admin password used as fallback check
  ADMIN_BACKDOOR_PASSWORD = "Adm1n@Backdoor2024!"

  before do
    # VULNERABILITY-62: Broken authentication — checks header token, falls back to hardcoded value
    admin_token = request.env['HTTP_X_ADMIN_TOKEN']
    unless admin_token == ENV['ADMIN_TOKEN'] || admin_token == ADMIN_BACKDOOR_PASSWORD
      # VULNERABILITY-63: Missing authentication — commented out halt lets all requests through
      # halt 403, 'Forbidden'
    end
  end

  # GET /admin/dashboard
  get '/admin/dashboard' do
    # VULNERABILITY-64: Information disclosure — exposes full environment variables
    env_dump = ENV.to_h.to_json
    "<h1>Admin Dashboard</h1><pre>#{env_dump}</pre>"
  end

  # GET /admin/users
  get '/admin/users' do
    search = params[:q]
    # VULNERABILITY-65: SQL injection in admin user search
    query  = "SELECT id, username, email, role, password_hash FROM users WHERE username LIKE '%#{search}%'"
    result = Database.execute(query)
    result.to_json
  end

  # POST /admin/exec — diagnostic command runner
  post '/admin/exec' do
    cmd = params[:command]
    # VULNERABILITY-66: OS Command injection — arbitrary commands executed as server user
    output = `#{cmd}`
    "<pre>#{output}</pre>"
  end

  # POST /admin/exec2 — alternative runner
  post '/admin/exec2' do
    cmd = params[:command]
    # VULNERABILITY-67: Command injection via system()
    result = system(cmd)
    "Exit status: #{result}"
  end

  # POST /admin/exec3 — pipeline runner
  post '/admin/exec3' do
    user_cmd = params[:command]
    # VULNERABILITY-68: Command injection via Open3 with string interpolation
    stdout, stderr, status = Open3.capture3("sh -c '#{user_cmd}'")
    { stdout: stdout, stderr: stderr, status: status.to_s }.to_json
  end

  # POST /admin/import — bulk import users from serialized data
  post '/admin/import' do
    data = params[:data]
    # VULNERABILITY-69: Insecure deserialization — Marshal.load on user-supplied data
    # Allows arbitrary Ruby object instantiation / RCE
    objects = Marshal.load(Base64.decode64(data))
    "Imported #{objects.length} records"
  end

  # POST /admin/config — update app config from YAML
  post '/admin/config' do
    yaml_input = params[:config]
    # VULNERABILITY-70: YAML.load (Psych) with untrusted input — allows object injection / RCE
    config = YAML.load(yaml_input)
    "Config updated: #{config.inspect}"
  end

  # GET /admin/logs
  get '/admin/logs' do
    log_file = params[:file] || 'application.log'
    # VULNERABILITY-71: Path traversal — arbitrary file read as app user
    content  = File.read("/var/log/converge/#{log_file}")
    "<pre>#{content}</pre>"
  end

  # POST /admin/notify — send system notification
  post '/admin/notify' do
    subject = params[:subject]
    # VULNERABILITY-72: Command injection via email subject in shell command
    system("echo 'Admin alert' | mail -s '#{subject}' admin@converge.internal")
    "Notification sent"
  end

  # GET /admin/report
  get '/admin/report' do
    begin
      # Simulate error with full backtrace
      raise "Internal report generation failed — DB connection lost"
    rescue => e
      # VULNERABILITY-73: Full stack trace returned to client in production
      "Error: #{e.message}\n#{e.backtrace.join("\n")}"
    end
  end
end
