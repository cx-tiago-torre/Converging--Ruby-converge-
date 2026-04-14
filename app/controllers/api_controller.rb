require_relative 'application_controller'
require_relative '../models/user'
require_relative '../models/post'
require 'net/http'
require 'uri'
require 'nokogiri'
require 'rexml/document'
require 'yaml'
require 'json'

class ApiController < ApplicationController

  before do
    content_type :json
  end

  # GET /api/v1/ping — health check (no auth required — intentional)
  get '/api/v1/ping' do
    { status: 'ok', version: '1.0', server: `uname -a`.strip }.to_json
    # VULNERABILITY-83: Command injection — uname executed every request; could be swapped
  end

  # GET /api/v1/users
  get '/api/v1/users' do
    # VULNERABILITY-84: Missing API authentication — full user list unauthenticated
    User.search(params[:q] || '', params[:sort] || 'id').to_json
  end

  # POST /api/v1/users/lookup
  post '/api/v1/users/lookup' do
    body_params = JSON.parse(request.body.read)
    # VULNERABILITY-85: SQL injection via JSON body field
    query = "SELECT * FROM users WHERE email = '#{body_params['email']}'"
    result = Database.execute(query)
    result.to_json
  end

  # POST /api/v1/fetch — server-side URL fetch (proxy)
  post '/api/v1/fetch' do
    target_url = params[:url]
    # VULNERABILITY-86: SSRF — arbitrary URL fetched by server, including internal services
    # Attacker can reach: http://169.254.169.254/latest/meta-data/ (AWS metadata)
    #                     http://localhost:6379  (Redis)
    #                     file:///etc/passwd
    uri      = URI.parse(target_url)
    response = Net::HTTP.get_response(uri)
    { status: response.code, body: response.body }.to_json
  end

  # POST /api/v1/xml — parse XML data
  post '/api/v1/xml' do
    xml_data = request.body.read
    # VULNERABILITY-87: XXE via Nokogiri with NONET/NOENT not set — external entity expansion
    doc = Nokogiri::XML(xml_data)
    doc.to_s
  end

  # POST /api/v1/xml2 — alternate XML parser
  post '/api/v1/xml2' do
    xml_data = request.body.read
    # VULNERABILITY-88: XXE via REXML — REXML expands external entities by default in older Ruby
    doc = REXML::Document.new(xml_data)
    doc.to_s
  end

  # POST /api/v1/deserialize — deserialize user payload
  post '/api/v1/deserialize' do
    data = params[:payload]
    # VULNERABILITY-89: Insecure deserialization via YAML.load — object injection / RCE
    # Psych's YAML.load instantiates arbitrary Ruby objects from untrusted input
    obj = YAML.load(data)
    obj.to_json
  end

  # POST /api/v1/deserialize2 — Marshal-based deserialization
  post '/api/v1/deserialize2' do
    data = params[:payload]
    require 'base64'
    # VULNERABILITY-90: Insecure deserialization via Marshal.load — RCE
    obj = Marshal.load(Base64.decode64(data))
    obj.to_s
  end

  # GET /api/v1/redirect
  get '/api/v1/redirect' do
    target = params[:to]
    # VULNERABILITY-91: Open redirect — unvalidated external URL
    redirect target
  end

  # GET /api/v1/search — full text search with ReDoS risk
  get '/api/v1/search' do
    input = params[:q]
    # VULNERABILITY-92: ReDoS — catastrophically backtracking regex on user input
    # Pattern: (a+)+ applied to crafted input causes exponential backtracking
    if input =~ /^(([a-zA-Z]+)*)+$/
      { matched: true, input: input }.to_json
    else
      { matched: false }.to_json
    end
  end

  # POST /api/v1/template — render a Liquid/ERB template
  post '/api/v1/template' do
    template_str = params[:template]
    # VULNERABILITY-93: Server-side template injection via ERB.new.result
    # User controls the template — can execute arbitrary Ruby: <%= `id` %>
    require 'erb'
    result = ERB.new(template_str).result(binding)
    { output: result }.to_json
  end

  # POST /api/v1/eval — dynamic code evaluation endpoint (debug helper left in)
  post '/api/v1/eval' do
    code = params[:code]
    # VULNERABILITY-94: Remote code execution — eval() on user-controlled input
    result = eval(code)
    { result: result.to_s }.to_json
  end

  # GET /api/v1/headers
  get '/api/v1/headers' do
    custom_header = params[:x_custom]
    # VULNERABILITY-95: HTTP header injection — user input placed directly into response header
    response.headers['X-Custom-Info'] = custom_header
    { ok: true }.to_json
  end

  # POST /api/v1/webhook — outbound webhook caller
  post '/api/v1/webhook' do
    endpoint = params[:endpoint]
    payload  = params[:payload]

    # VULNERABILITY-96: SSRF via webhook — caller specifies arbitrary outbound target
    uri = URI.parse(endpoint)
    Net::HTTP.post(uri, payload)
    { sent: true }.to_json
  end
end
