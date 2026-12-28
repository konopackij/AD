require 'uri'
require 'net/http'
require 'openssl'
require 'base64'
require 'digest'
require 'json'
require 'securerandom'
require 'timeout'
require 'time'

module Health
  SECTIONS = %w[allergies medications diagnoses private_note emergency_contact].freeze
  EMERGENCY_SECTIONS = %w[allergies emergency_contact].freeze
  def self.session_hash(token) = Digest::SHA256.hexdigest(token)

  def self.profile_display_name(value)
    return unless value.is_a?(String) && value.valid_encoding? && !value.match?(/\p{Cc}/)

    name = value.gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
    name unless name.empty?
  end

  class EmergencyShareScope
    def initialize(sections)
      @sections = Array(sections).map(&:to_s).uniq & Health::EMERGENCY_SECTIONS
    end

    def visible_sections(requested_sections = nil)
      requested = requested_sections.nil? ? nil : Array(requested_sections).map(&:to_s).uniq
      requested ? (requested & Health::SECTIONS) : @sections.dup
    end
  end

  def self.origin_key(uri)
    [uri.scheme.downcase, uri.host.downcase, uri.port]
  end

  def self.validate_manifest!(env, mode)
    fixture = env['HEALTH_LOCAL_FIXTURE'] == '1'
    origin = manifest_url(env.fetch('HEALTH_ORIGIN'), fixture)
    raise ArgumentError, 'Invalid Health origin' unless origin.path.empty?
    return unless mode == 'auth'

    issuer = manifest_url(env.fetch('ID_ISSUER'), fixture)
    callback = env.fetch('HEALTH_CALLBACK')
    raise ArgumentError, 'Invalid issuer' unless issuer.path.empty? && (fixture || origin_key(issuer) != origin_key(origin))
    raise ArgumentError, 'Invalid callback' unless callback == "#{origin}/auth/callback"
    %w[ID_TOKEN_URL ID_JWKS_URL].each { |key| manifest_url(env.fetch(key), fixture) }
    client_id = env.fetch('SSO_CLIENT_ID', 'zenit-health')
    client_secret = env.fetch('SSO_CLIENT_SECRET') { env.fetch('ID_CLIENT_SECRET', '') }
    raise ArgumentError, 'Missing SSO client id' if client_id.empty?
    raise ArgumentError, 'Missing SSO client secret' if client_secret.empty?
  end

  def self.manifest_url(value, fixture)
    uri = URI(value)
    unless uri.host && (uri.scheme == 'https' || fixture && uri.scheme == 'http') &&
        !uri.userinfo && !uri.query && !uri.fragment
      raise ArgumentError, 'Invalid server manifest URL'
    end
    uri
  end

  class ExternalIdentityResolver
    def initialize(db)
      @db = db
    end

    def existing_link(identity, contact_alias)
      identity_link(identity) || alias_link(contact_alias)
    end

    def create_account(claims, identity)
      created_at = Time.now.utc
      account_id = @db[:h_accounts].insert(display_name: claims['display_name'], contact_alias: claims['contact_alias'],
        profile_display_name: Health.profile_display_name(claims['display_name']), created_at: created_at)
      @db[:h_sso_links].insert(account_id: account_id, issuer: identity.fetch('iss'), subject: identity.fetch('sub'),
        contact_alias: claims['contact_alias'], link_method: 'issuer_subject', created_at: created_at)
      @db[:h_wallets].insert(account_id: account_id, balance_minor: 50_000)
      @db[:h_ledger].insert(account_id: account_id, type: 'welcome', amount_minor: 50_000,
        idempotency_key: 'welcome:v1', created_at: created_at)
      account_id
    end

    private

    def identity_link(identity)
      @db[:h_sso_links].where(issuer: identity.fetch('iss'), subject: identity.fetch('sub')).first
    end

    def alias_link(contact_alias)
      return if contact_alias.nil? || contact_alias.empty?
      @db[:h_sso_links].where(contact_alias: contact_alias).first
    end
  end

  class SSO
    Rejected = Class.new(RuntimeError)
    ProviderUnavailable = Class.new(RuntimeError)

    def initialize(db, env)
      @db, @env = db, env
      @origin = env.fetch('HEALTH_ORIGIN', nil)
      @issuer = env.fetch('ID_ISSUER', nil)
      @client_id = env.fetch('SSO_CLIENT_ID', 'zenit-health')
      @client_secret = env.fetch('SSO_CLIENT_SECRET') { env.fetch('ID_CLIENT_SECRET', '') }
      @redirect_uri = env.fetch('HEALTH_CALLBACK') { @origin && "#{@origin}/auth/callback" }
      @token_uri = URI(env.fetch('ID_TOKEN_URL') { "#{@issuer}/oauth/token" })
      @jwks_uri = URI(env.fetch('ID_JWKS_URL') { "#{@issuer}/.well-known/jwks.json" })
      @identity_resolver = ExternalIdentityResolver.new(db)
    end

    def start(request, response)
      browser = SecureRandom.urlsafe_base64(32)
      state = SecureRandom.urlsafe_base64(32)
      nonce = SecureRandom.urlsafe_base64(32)
      verifier = SecureRandom.urlsafe_base64(64)
      redirect_uri = @redirect_uri
      @db[:h_sso_transactions].insert(id: state, browser_hash: Digest::SHA256.hexdigest(browser), nonce: nonce,
        verifier: verifier, redirect_uri: redirect_uri, expires_at: Time.now.utc + 300, created_at: Time.now.utc)
      response.set_cookie(cookie_name, value: browser, path: '/', secure: secure_cookies?, httponly: true, same_site: :lax)
      query = URI.encode_www_form(response_type: 'code', client_id: @client_id, redirect_uri: redirect_uri,
        scope: 'openid profile', state: state, nonce: nonce, code_challenge: b64(Digest::SHA256.digest(verifier)), code_challenge_method: 'S256')
      "#{@issuer}/oauth/authorize?#{query}"
    end

    def callback(request, response)
      state, code = request.params.values_at('state', 'code')
      browser = request.cookies[cookie_name]
      raise Rejected, 'invalid state' unless state && code && browser
      txn = @db[:h_sso_transactions].where(id: state, consumed_at: nil).where(Sequel[:expires_at] > Time.now.utc).first
      raise Rejected, 'invalid transaction' unless txn && txn[:redirect_uri] == @redirect_uri &&
        secure?(Digest::SHA256.hexdigest(browser), txn[:browser_hash])
      token = Timeout.timeout(6) { exchange(code, txn) }
      claims = verify(token, txn[:nonce])
      sid = SecureRandom.urlsafe_base64(32)
      @db.transaction do
        updated = @db[:h_sso_transactions].where(id: state, consumed_at: nil).update(consumed_at: Time.now.utc)
        raise Rejected, 'replayed transaction' unless updated == 1
        identity = { 'iss' => claims.fetch('iss'), 'sub' => claims.fetch('sub') }
        lock = Digest::SHA256.digest(JSON.generate(identity.values_at('iss', 'sub'))).unpack1('q>')
        @db.fetch('SELECT pg_advisory_xact_lock(?)', lock).first
        link = @identity_resolver.existing_link(identity, claims['contact_alias'])
        unless link
          account_id = @identity_resolver.create_account(claims, identity)
        else
          account_id = link[:account_id]
          updates = {}
          updates[:contact_alias] = claims['contact_alias'] if claims.key?('contact_alias')
          name = Health.profile_display_name(claims['display_name'])
          updates[:profile_display_name] = name if name
          @db[:h_accounts].where(id: account_id).update(updates) unless updates.empty?
        end
        @db[:h_sessions].insert(session_hash: Health.session_hash(sid), account_id: account_id,
          issuer: identity.fetch('iss'), subject: identity.fetch('sub'), auth_method: 'sso',
          expires_at: Time.now.utc + 28_800, created_at: Time.now.utc)
      end
      sid
    rescue Timeout::Error, SocketError, SystemCallError, EOFError, Net::HTTPBadResponse, OpenSSL::SSL::SSLError
      raise ProviderUnavailable, 'provider unavailable'
    rescue KeyError, ArgumentError, JSON::ParserError, OpenSSL::OpenSSLError
      raise Rejected, 'invalid provider response'
    ensure
      response.delete_cookie(cookie_name, path: '/', secure: secure_cookies?, httponly: true, same_site: :lax)
    end

    private
    def secure_cookies? = @origin.start_with?('https://')
    def cookie_name = secure_cookies? ? '__Host-zenit_health_sso' : 'zenit_health_sso_http'
    def exchange(code, txn)
      uri = @token_uri
      req = Net::HTTP::Post.new(uri); req.basic_auth(@client_id, @client_secret)
      req.set_form_data(grant_type: 'authorization_code', code: code, redirect_uri: txn[:redirect_uri], code_verifier: txn[:verifier])
      res = send_http(uri, req)
      raise ProviderUnavailable, 'token endpoint unavailable' if res.code.to_i >= 500
      raise Rejected, 'token exchange failed' unless res.code == '200'
      JSON.parse(res.body).fetch('id_token')
    end
    def verify(jwt, nonce)
      parts = jwt.is_a?(String) ? jwt.split('.', -1) : []
      raise Rejected, 'bad JWT' unless parts.length == 3 && parts.all? { |part| /\A[A-Za-z0-9_-]+\z/.match?(part) }
      h, p, sig = parts
      header, claims = JSON.parse(Base64.urlsafe_decode64(pad(h))), JSON.parse(Base64.urlsafe_decode64(pad(p)))
      raise Rejected, 'algorithm rejected' unless header.is_a?(Hash) && header['alg'] == 'RS256' && header['kid'].is_a?(String) && !header['kid'].empty?
      raise Rejected, 'critical JWT headers are unsupported' if header.key?('crit') || header['b64'] == false
      key = jwk(header['kid'])
      rsa = rsa_public_key(key)
      signature = Base64.urlsafe_decode64(pad(sig))
      raise Rejected, 'signature rejected' unless rsa.verify(OpenSSL::Digest::SHA256.new, signature, "#{h}.#{p}")
      now = Time.now.to_i
      raise Rejected, 'claims rejected' unless claims.is_a?(Hash) && claims['iss'] == @issuer &&
        ['zenit-health', ['zenit-health']].include?(claims['aud']) && claims['nonce'] == nonce &&
        claims['sub'].is_a?(String) && !claims['sub'].empty? &&
        claims['exp'].is_a?(Integer) && claims['iat'].is_a?(Integer) && claims['exp'] > now &&
        claims['iat'].between?(now - 330, now + 30) && (claims['exp'] - claims['iat']).between?(1, 300)
      claims
    end
    def jwk(kid)
      cache = (@cache ||= {})
      return cache[:keys][kid] if cache[:keys]&.key?(kid) && cache[:at] > Time.now.to_i - 60
      raise Rejected, 'JWKS refresh rate limited' if cache[:last] && cache[:last] > Time.now.to_i - 5
      res = Timeout.timeout(4) { send_http(@jwks_uri, Net::HTTP::Get.new(@jwks_uri)) }
      raise ProviderUnavailable, 'JWKS unavailable' unless res.code == '200'
      keys = JSON.parse(res.body).fetch('keys').select do |k|
        k.is_a?(Hash) && k['kty'] == 'RSA' && k['use'] == 'sig' && (!k['alg'] || k['alg'] == 'RS256') && k['kid'].is_a?(String) && !k['kid'].empty? && k['n'].is_a?(String) && k['e'].is_a?(String)
      end.to_h { |k| [k['kid'], k] }
      cache.merge!(keys: keys, at: Time.now.to_i, last: Time.now.to_i)
      keys.fetch(kid)
    end
    def send_http(uri, request)
      http = Net::HTTP.new(uri.host, uri.port, nil)
      http.use_ssl = uri.scheme == 'https'
      http.ca_file = @env['ID_CA_FILE'] if http.use_ssl? && @env['ID_CA_FILE']
      http.open_timeout = http.read_timeout = 4
      http.max_retries = 0
      http.start { |connection| connection.request(request) }
    end
    def b64(s) = Base64.urlsafe_encode64(s, padding: false)
    def pad(s) = s + ('=' * ((4 - s.length % 4) % 4))
    def secure?(a, b) = a.bytesize == b.to_s.bytesize && OpenSSL.fixed_length_secure_compare(a, b.to_s)
    def rsa_public_key(jwk)
      n = OpenSSL::ASN1::Integer.new(unsigned_b64url_bn(jwk.fetch('n')))
      e = OpenSSL::ASN1::Integer.new(unsigned_b64url_bn(jwk.fetch('e')))
      rsa_sequence = OpenSSL::ASN1::Sequence.new([n, e]).to_der
      algorithm = OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::ObjectId.new('rsaEncryption'),
        OpenSSL::ASN1::Null.new(nil)
      ])
      spki = OpenSSL::ASN1::Sequence.new([algorithm, OpenSSL::ASN1::BitString.new(rsa_sequence)]).to_der
      OpenSSL::PKey.read(spki)
    end
    def unsigned_b64url_bn(value)
      raise Rejected, 'invalid JWK integer' unless value.match?(/\A[A-Za-z0-9_-]+\z/)
      bytes = Base64.urlsafe_decode64(pad(value))
      raise Rejected, 'non-canonical JWK integer' if bytes.empty? || bytes.getbyte(0).zero?
      OpenSSL::BN.new(bytes.unpack1('H*'), 16)
    end
  end
end
