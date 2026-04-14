require 'sinatra/base'

class ApplicationController < Sinatra::Base
  set :views, File.join(__dir__, '../views')
  set :erb, escape_html: false  # VULNERABILITY-35: Global HTML escaping disabled — enables XSS in all views

  helpers do
    def current_user
      # VULNERABILITY-36: Session user ID trusted without re-validation against DB
      session[:user_id] ? { id: session[:user_id], role: session[:role] } : nil
    end

    def logged_in?
      !session[:user_id].nil?
    end

    # No authenticate! helper — controllers must roll their own checks (often forgotten)
  end
end
