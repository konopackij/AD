require 'base64'
require 'openssl'
require 'securerandom'

module Health
  module LocalAuth
    N = 16_384
    R = 8
    P = 1
    KEY_LENGTH = 32
    MAX_FAILURES = 5
    LOCK_SECONDS = 60
    DUMMY_SALT = 'zenit-health-local-auth-dummy-v1'.b

    module_function

    def normalize_login(value)
      return unless value.is_a?(String) && value.bytesize.between?(3, 64)
      login = value.strip.downcase
      login if login.match?(/\A[a-z0-9][a-z0-9._-]{2,63}\z/)
    end

    def valid_password?(value)
      value.is_a?(String) && value.bytesize.between?(12, 128)
    end

    def password_hash(password)
      salt = SecureRandom.random_bytes(16)
      digest = OpenSSL::KDF.scrypt(password, salt: salt, N: N, r: R, p: P, length: KEY_LENGTH)
      "scrypt$#{N}$#{R}$#{P}$#{b64(salt)}$#{b64(digest)}"
    end

    def verify_password(password, encoded)
      algo, n, r, p, salt64, digest64, extra = encoded.to_s.split('$', -1)
      return false unless algo == 'scrypt' && extra.nil? && n == N.to_s && r == R.to_s && p == P.to_s
      salt = unb64(salt64)
      expected = unb64(digest64)
      return false unless salt.bytesize == 16 && expected.bytesize == KEY_LENGTH
      actual = OpenSSL::KDF.scrypt(password, salt: salt, N: N, r: R, p: P, length: KEY_LENGTH)
      OpenSSL.fixed_length_secure_compare(actual, expected)
    rescue ArgumentError, OpenSSL::OpenSSLError
      false
    end

    def burn_password_check(password)
      salt = DUMMY_SALT
      expected = OpenSSL::KDF.scrypt('dummy-password-never-valid', salt: salt, N: N, r: R, p: P, length: KEY_LENGTH)
      actual = OpenSSL::KDF.scrypt(password, salt: salt, N: N, r: R, p: P, length: KEY_LENGTH)
      OpenSSL.fixed_length_secure_compare(actual, expected)
      false
    end

    
    
    
    def burn_registration_cost(password)
      OpenSSL::KDF.scrypt(password, salt: DUMMY_SALT, N: N, r: R, p: P, length: KEY_LENGTH)
      false
    end

    def b64(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

    def unb64(value)
      raise ArgumentError unless value.is_a?(String) && value.match?(/\A[A-Za-z0-9_-]+\z/)
      Base64.urlsafe_decode64(value + ('=' * ((4 - value.length % 4) % 4)))
    end
    private_class_method :unb64
  end
end
