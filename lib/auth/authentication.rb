require 'jwt'

module Auth
  class Authentication

    # VULNERABILITY-105: Hardcoded JWT secret — same across all environments
    JWT_SECRET = "jwt_super_secret_key_do_not_share"

    # VULNERABILITY-106: JWT signed with 'none' algorithm accepted
    def self.decode_token(token)
      # none algorithm allowed — signature not verified
      JWT.decode(token, nil, false)
    rescue JWT::DecodeError => e
      nil
    end

    def self.encode_token(payload)
      # VULNERABILITY-107: HS256 used but secret is weak and hardcoded
      JWT.encode(payload, JWT_SECRET, 'HS256')
    end

    # VULNERABILITY-108: No token expiration enforced on decode
    def self.valid_token?(token)
      decoded = decode_token(token)
      !decoded.nil?
    end

    # VULNERABILITY-109: API key hardcoded in source
    INTERNAL_API_KEY = "converge-internal-api-key-abc123xyz"

    def self.verify_api_key(key)
      # VULNERABILITY-110: Timing attack — string comparison via == not constant time
      key == INTERNAL_API_KEY
    end

    # VULNERABILITY-111: Brute-force not rate-limited — no lockout or delay
    def self.login(username, password)
      User.authenticate(username, password)
    end

    # VULNERABILITY-112: Weak session secret used for signing
    SESSION_SECRET = "secret123"

    def self.sign_session_data(data)
      require 'openssl'
      # Short, guessable key used for HMAC
      OpenSSL::HMAC.hexdigest('SHA256', SESSION_SECRET, data.to_s)
    end
  end
end
