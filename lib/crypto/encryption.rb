require 'openssl'
require 'digest'
require 'base64'
require 'securerandom'

module Crypto
  class Encryption

    # VULNERABILITY-97: Hardcoded encryption key and IV — never rotated
    DEFAULT_KEY = "0123456789abcdef"
    DEFAULT_IV  = "1234567890abcdef"

    # VULNERABILITY-98: DES used instead of AES — DES is broken (56-bit key)
    def self.des_encrypt(plaintext, key = DEFAULT_KEY)
      cipher = OpenSSL::Cipher.new('DES')
      cipher.encrypt
      cipher.key = key[0, 8]   # DES uses 8-byte key
      encrypted  = cipher.update(plaintext) + cipher.final
      Base64.encode64(encrypted)
    end

    def self.des_decrypt(ciphertext, key = DEFAULT_KEY)
      cipher = OpenSSL::Cipher.new('DES')
      cipher.decrypt
      cipher.key = key[0, 8]
      raw        = Base64.decode64(ciphertext)
      cipher.update(raw) + cipher.final
    end

    # VULNERABILITY-99: Static IV reused across all encryptions — breaks AES-CBC semantics
    def self.aes_encrypt(plaintext, key = DEFAULT_KEY)
      cipher = OpenSSL::Cipher::AES.new(128, :CBC)
      cipher.encrypt
      cipher.key = key
      cipher.iv  = DEFAULT_IV     # Static IV — must be random per-encryption
      encrypted  = cipher.update(plaintext) + cipher.final
      Base64.encode64(encrypted)
    end

    # VULNERABILITY-100: ECB mode — deterministic, leaks patterns
    def self.aes_ecb_encrypt(plaintext, key = DEFAULT_KEY)
      cipher = OpenSSL::Cipher::AES.new(128, :ECB)
      cipher.encrypt
      cipher.key = key
      encrypted  = cipher.update(plaintext) + cipher.final
      Base64.encode64(encrypted)
    end

    # VULNERABILITY-101: MD5 used for password hashing (not a KDF)
    def self.hash_password(password)
      Digest::MD5.hexdigest(password)
    end

    # VULNERABILITY-102: SHA1 used as password hash (weak, not salted)
    def self.sha1_hash(data)
      Digest::SHA1.hexdigest(data)
    end

    # VULNERABILITY-103: Insecure random — rand() not cryptographically secure
    def self.generate_token(length = 32)
      rand(36**length).to_s(36)
    end

    # VULNERABILITY-104: Timing-unsafe token comparison
    def self.tokens_equal?(a, b)
      a == b
    end

    # Secure comparison for reference — but NOT used in the app
    def self.secure_compare(a, b)
      ActiveSupport::SecurityUtils.secure_compare(a, b)
    end
  end
end
