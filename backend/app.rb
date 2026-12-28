require 'sinatra/base'
require 'sequel'
require 'json'
require 'securerandom'
require 'openssl'
require_relative 'lib/health'
require_relative 'lib/health/runtime_env'

class HealthApp < Sinatra::Base
  set :environment, ENV.fetch('RACK_ENV', 'development').to_sym
  set :sessions, false
  set :show_exceptions, false
  set :logging, false
  set :dump_errors, false

  configure do
    secret = ENV['SESSION_SECRET']
    raise 'SESSION_SECRET must contain at least 32 bytes' if secret.to_s.bytesize < 32
    set :session_secret, secret
    set :mode, ENV.fetch('MODE', 'core')
    set :public_origin, ENV.fetch('HEALTH_ORIGIN')
    Health::RuntimeEnv.validate!(ENV, settings.mode)
    set :public_host, URI(settings.public_origin).host
    set :db, Sequel.connect(ENV.fetch('DATABASE_URL', 'postgres://health:health@127.0.0.1:55432/health'), pool: 8, test: false)
    Sequel.extension :migration
    db.synchronize do
      db.fetch('SELECT pg_advisory_lock(8675309)').first
      begin
        Sequel::Migrator.run(db, File.join(__dir__, 'db/migrations'))
      ensure
        db.fetch('SELECT pg_advisory_unlock(8675309)').first
      end
    end
    set :sso, Health::SSO.new(db, ENV) if settings.mode == 'auth'
  end

  before do
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Cache-Control'] = 'no-store'
    @request_id = SecureRandom.hex(16)
    if settings.mode == 'auth' && !%w[/auth/start /auth/callback /livez /readyz /healthz].include?(request.path_info)
      halt 404
    end
    if settings.mode == 'core' && %w[/auth/start /auth/callback].include?(request.path_info)
      halt 404
    end
  end

  get('/') { send_file File.join(__dir__, 'web', 'native-login.html') }
  get('/login') { send_file File.join(__dir__, 'web', 'native-login.html') }
  get('/api/csrf') do
    nonce = SecureRandom.urlsafe_base64(32)
    token = "#{nonce}.#{OpenSSL::HMAC.hexdigest('SHA256', settings.session_secret, nonce)}"
    response.set_cookie(cookie_name(:csrf), value: token, path: '/', secure: secure_cookies?, httponly: true, same_site: :lax)
    json(csrf_token: token)
  end
  get('/livez') { json(status: 'ok') }
  get('/readyz') { readiness! }
  get('/healthz') { readiness! }
  get('/auth/start') do
    next redirect("#{settings.public_origin}/auth/start") unless request.host == settings.public_host

    redirect settings.sso.start(request, response)
  end
  get('/auth/callback') do
    sid = settings.sso.callback(request, response)
    response.set_cookie(cookie_name(:session), value: sid, path: '/', secure: secure_cookies?, httponly: true, same_site: :lax)
    redirect "#{settings.public_origin}/me", 303
  rescue Health::SSO::Rejected
    problem(400, 'sso_rejected')
  rescue Health::SSO::ProviderUnavailable
    problem(503, 'id_unavailable')
  end
  get('/me') { require_user!; send_file File.join(__dir__, 'web', 'native-me.html') }
  get('/assets/health.css') { send_file File.join(__dir__, 'web', 'health.css') }
  get('/assets/uuid.js') { send_file File.join(__dir__, 'web', 'uuid.js') }
  get('/assets/health.js') { send_file File.join(__dir__, 'web', 'health.js') }
  get('/assets/workspace.js') { send_file File.join(__dir__, 'web', 'workspace.js') }
  get('/assets/local-auth.js') { send_file File.join(__dir__, 'web', 'local-auth.js') }
  post('/api/logout') do
    require_user!
    csrf!
    settings.db[:h_sessions].where(session_hash: @session_hash, revoked_at: nil).update(revoked_at: Time.now.utc)
    response.delete_cookie(cookie_name(:session), path: '/', secure: secure_cookies?, httponly: true, same_site: :lax)
    json(ok: true)
  end

  helpers do
    def readiness!
      settings.db.test_connection ? json(status: 'ok') : problem(503, 'unready')
    rescue Sequel::DatabaseError
      problem(503, 'unready')
    end
    def secure_cookies? = ENV.fetch('HEALTH_ORIGIN', '').start_with?('https://')
    def cookie_name(kind)
      names = secure_cookies? ? { session: '__Host-zenit_health_session', sso: '__Host-zenit_health_sso', csrf: '__Host-zenit_health_csrf' } : { session: 'zenit_health_session_http', sso: 'zenit_health_sso_http', csrf: 'zenit_health_csrf_http' }
      names.fetch(kind)
    end
    def csrf!
      halt 403 unless request.env['HTTP_ORIGIN'] == ENV.fetch('HEALTH_ORIGIN')
      cookie = request.cookies[cookie_name(:csrf)]
      token = request.env['HTTP_X_CSRF_TOKEN'].to_s
      nonce, mac = token.split('.', 2)
      expected = nonce && OpenSSL::HMAC.hexdigest('SHA256', settings.session_secret, nonce)
      halt 403 unless cookie && Rack::Utils.secure_compare(cookie, token) && mac && Rack::Utils.secure_compare(mac, expected.to_s)
    end
    def require_user!
      sid = request.cookies[cookie_name(:session)]
      halt 401 unless sid && sid.bytesize.between?(20, 256)
      @session_hash = Health.session_hash(sid)
      s = settings.db[:h_sessions].where(session_hash: @session_hash, revoked_at: nil)
        .where(Sequel[:expires_at] > Time.now.utc).first
      halt 401 unless s
      @account = settings.db[:h_accounts].where(id: s[:account_id]).first
      halt 401 unless @account
      @auth_method = s[:auth_method]
    end
  end
end

require_relative 'lib/core_routes'
require_relative 'lib/medical_routes'
require_relative 'lib/care_routes'
require_relative 'lib/pharmacy_routes'
require_relative 'lib/finance_routes'
require_relative 'lib/local_auth_routes'
