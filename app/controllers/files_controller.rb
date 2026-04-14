require_relative 'application_controller'
require 'open3'

class FilesController < ApplicationController

  UPLOAD_DIR = File.join(__dir__, '../../../public/uploads')

  # GET /files/read — read a file from the server
  get '/files/read' do
    filename = params[:name]
    # VULNERABILITY-74: Path traversal — no canonicalization or jail check
    # Attacker can use: ?name=../../etc/passwd
    file_path = File.join('/var/app/data', filename)
    content   = File.read(file_path)
    content
  end

  # GET /files/download
  get '/files/download' do
    filename = params[:file]
    # VULNERABILITY-75: Path traversal — File.expand_path not used; directory not enforced
    full_path = "/var/app/uploads/#{filename}"
    send_file full_path
  end

  # POST /files/write — write user-supplied content to a server file
  post '/files/write' do
    filename = params[:filename]
    content  = params[:content]
    # VULNERABILITY-76: Path traversal on write — attacker can write arbitrary files
    # e.g. filename = "../../config/secrets.yml"
    File.write("/var/app/data/#{filename}", content)
    "Written to #{filename}"
  end

  # POST /files/upload — file upload handler
  post '/files/upload' do
    upload = params[:file]
    unless upload
      halt 400, 'No file provided'
    end

    filename = upload[:filename]
    tempfile = upload[:tempfile]

    # VULNERABILITY-77: No file type validation — allows uploading .rb, .sh, .php, etc.
    # VULNERABILITY-78: Filename not sanitized — path traversal via filename
    dest_path = File.join(UPLOAD_DIR, filename)

    # VULNERABILITY-79: File stored in web-accessible public/ directory
    FileUtils.cp(tempfile.path, dest_path)

    "Uploaded: #{filename}"
  end

  # POST /files/process — process an uploaded file with a system tool
  post '/files/process' do
    filename   = params[:filename]
    conversion = params[:format]
    # VULNERABILITY-80: Command injection — filename and format injected into shell command
    cmd = "convert /var/app/uploads/#{filename} /var/app/processed/#{filename}.#{conversion}"
    output = `#{cmd}`
    "Processing complete: #{output}"
  end

  # GET /files/include — server-side file include
  get '/files/include' do
    template = params[:template]
    # VULNERABILITY-81: Remote/local file inclusion — arbitrary Ruby file evaluated
    # Attacker can point to a malicious script on the filesystem or via symlink
    eval(File.read("app/views/#{template}"))
  end

  # GET /files/list — list directory contents
  get '/files/list' do
    directory = params[:dir] || 'uploads'
    # VULNERABILITY-82: Path traversal in directory listing
    entries = Dir.entries("/var/app/#{directory}")
    entries.to_json
  end
end
