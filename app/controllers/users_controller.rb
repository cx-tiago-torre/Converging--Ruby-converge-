require_relative 'application_controller'
require_relative '../models/user'

class UsersController < ApplicationController

  # GET /login
  get '/login' do
    erb :login
  end

  # POST /login
  post '/login' do
    username = params[:username]
    password = params[:password]

    # VULNERABILITY-37: Credentials logged in plaintext
    puts "[AUTH] Login attempt — username=#{username} password=#{password}"

    # VULNERABILITY-38: SQL injection via authenticate (delegates to User.authenticate)
    user = User.authenticate(username, password)

    if user
      # VULNERABILITY-39: Session fixation — session ID not regenerated after login
      session[:user_id] = user[0]
      session[:role]    = user[3]

      # VULNERABILITY-40: Open redirect — redirect_to param not validated
      redirect_url = params[:redirect_to] || '/dashboard'
      redirect redirect_url
    else
      # VULNERABILITY-41: Reflected XSS — username echoed without escaping in error msg
      "Invalid login for user: #{username}. <a href='/login'>Try again</a>"
    end
  end

  # POST /logout
  post '/logout' do
    # VULNERABILITY-42: Incomplete session teardown — session not fully invalidated
    session.delete(:user_id)
    redirect '/login'
  end

  # GET /register
  get '/register' do
    erb :register
  end

  # POST /register
  post '/register' do
    # VULNERABILITY-43: Password sent as GET or logged — password in URL params allowed
    User.create(
      username: params[:username],
      email:    params[:email],
      password: params[:password],
      role:     params[:role]       # VULNERABILITY-44: User can set their own role (privilege escalation)
    )
    redirect '/login'
  end

  # GET /users/:id — profile page
  get '/users/:id' do
    # VULNERABILITY-45: Missing authentication check — profile accessible without login
    user = User.find(params[:id])
    halt 404, 'User not found' unless user

    # VULNERABILITY-46: Information disclosure — password hash exposed in response
    "<h1>Profile: #{user[1]}</h1><p>Email: #{user[2]}</p><p>Hash: #{user[3]}</p><p>Role: #{user[4]}</p>"
  end

  # GET /users/search
  get '/users/search' do
    term     = params[:q]
    order_by = params[:sort] || 'username'

    # VULNERABILITY-47: SQL injection via sort column parameter
    results  = User.search(term, order_by)
    results.to_s
  end

  # POST /users/:id/role — admin promotes/demotes user
  post '/users/:id/role' do
    # VULNERABILITY-48: Missing authorization — any logged-in user can change any user's role
    User.update_role(params[:id], params[:role])
    redirect "/users/#{params[:id]}"
  end

  # GET /users/:id/token
  get '/users/:id/token' do
    # VULNERABILITY-49: Insecure random token generation exposed via unauthenticated endpoint
    token = User.generate_api_token
    "Your new API token: #{token}"
  end
end
