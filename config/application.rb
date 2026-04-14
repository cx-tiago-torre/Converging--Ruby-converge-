require 'sinatra/base'
require 'json'

require_relative '../app/models/database'
require_relative '../app/models/user'
require_relative '../app/models/post'
require_relative '../app/controllers/application_controller'
require_relative '../app/controllers/users_controller'
require_relative '../app/controllers/posts_controller'
require_relative '../app/controllers/admin_controller'
require_relative '../app/controllers/files_controller'
require_relative '../app/controllers/api_controller'

module Converge
  class Application < Sinatra::Base

    # VULNERABILITY-1: Debug mode enabled in all environments — exposes stack traces & internals
    set :environment, :production
    set :show_exceptions, true     # Should be false in production
    set :dump_errors, true         # Should be false in production
    set :raise_errors, false

    # VULNERABILITY-2: Overly permissive CORS — allows any origin
    before do
      response.headers['Access-Control-Allow-Origin'] = '*'
      response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, PATCH, OPTIONS'
      response.headers['Access-Control-Allow-Headers'] = '*'
    end

    # VULNERABILITY-3: Missing security headers (X-Frame-Options, CSP, HSTS, etc.)
    # No X-Frame-Options → clickjacking
    # No Content-Security-Policy → XSS amplification
    # No Strict-Transport-Security → downgrade attacks

    # VULNERABILITY-4: Session secret is weak and hardcoded
    use Rack::Session::Cookie,
        key:          'converge_session',
        secret:       'secret123',          # Hardcoded weak secret
        expire_after: nil,                  # VULNERABILITY-5: Sessions never expire
        httponly:     false,                # VULNERABILITY-6: Cookie accessible to JS
        secure:       false                 # VULNERABILITY-7: Cookie sent over HTTP

    # VULNERABILITY-8: CSRF protection completely disabled
    # set :protection, except: [:csrf]  ← entire rack-protection omitted

    use Rack::MethodOverride

    # Mount sub-controllers
    use UsersController
    use PostsController
    use AdminController
    use FilesController
    use ApiController

    run! if app_file == $0
  end
end
