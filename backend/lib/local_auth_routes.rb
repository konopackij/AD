require_relative 'local_auth'

class HealthApp
  helpers do
    def local_session!(account_id)
      token = SecureRandom.urlsafe_base64(32)
      now = Time.now.utc
      settings.db[:h_sessions].insert(session_hash: Health.session_hash(token), account_id: account_id,
        issuer: nil, subject: nil, auth_method: 'local', expires_at: now + 28_800, created_at: now)
      response.set_cookie(cookie_name(:session), value: token, path: '/', secure: secure_cookies?,
        httponly: true, same_site: :lax)
    end

    def local_login_id!(data)
      id = Health::LocalAuth.normalize_login(data['login_id'])
      halt 422 unless id
      password = data['password']
      halt 422 unless Health::LocalAuth.valid_password?(password)
      [id, password]
    end

    def local_display_name!(value)
      name = Health.profile_display_name(value)
      halt 422 unless name && name.length <= 120
      name
    end

    def record_local_login_failure!(credential, password, now)
      if credential
        locked = credential[:locked_until] && credential[:locked_until] > now
        Health::LocalAuth.burn_password_check(password) if locked
        unless locked
          failures = [credential[:failed_attempts].to_i + 1, Health::LocalAuth::MAX_FAILURES].min
          settings.db[:h_local_credentials].where(id: credential[:id]).update(
            failed_attempts: failures,
            locked_until: failures >= Health::LocalAuth::MAX_FAILURES ? now + Health::LocalAuth::LOCK_SECONDS : nil,
            updated_at: now
          )
        end
      else
        Health::LocalAuth.burn_password_check(password)
      end
      { failure: true }
    end
  end

  post('/api/auth/local/register') do
    csrf!
    data = input
    login_id, password = local_login_id!(data)
    display_name = local_display_name!(data['display_name']) if data.key?('display_name')
    now = Time.now.utc
    lock_id = Digest::SHA256.digest("health-local-login\0#{login_id}").unpack1('q>')
    settings.db.transaction do
      settings.db.fetch('SELECT pg_advisory_xact_lock(?)', lock_id).first
      credential_id = settings.db[:h_local_credentials].where(login_id: login_id).get(:id)
      if credential_id
        
        
        Health::LocalAuth.burn_registration_cost(password)
      else
        hash = Health::LocalAuth.password_hash(password)
        account = settings.db[:h_accounts].insert(display_name: 'Local patient', profile_display_name: display_name, created_at: now)
        settings.db[:h_wallets].insert(account_id: account, balance_minor: 50_000)
        settings.db[:h_ledger].insert(account_id: account, type: 'welcome', amount_minor: 50_000,
          idempotency_key: 'welcome:v1', created_at: now)
        settings.db[:h_local_credentials].insert(account_id: account, login_id: login_id,
          password_hash: hash, failed_attempts: 0, created_at: now, updated_at: now)
      end
    end
    
    
    status 202
    json(ok: true, auth_method: 'local', next: 'login')
  end

  post('/api/auth/local/login') do
    csrf!
    login_id, password = local_login_id!(input)
    now = Time.now.utc
    token = nil
    result = settings.db.transaction do
      credential = settings.db[:h_local_credentials].where(login_id: login_id).for_update.first
      if !credential || (credential[:locked_until] && credential[:locked_until] > now)
        record_local_login_failure!(credential, password, now)
      elsif !Health::LocalAuth.verify_password(password, credential[:password_hash])
        record_local_login_failure!(credential, password, now)
      else
        settings.db[:h_local_credentials].where(id: credential[:id]).update(
          failed_attempts: 0, locked_until: nil, last_login_at: now, updated_at: now
        )
        { account_id: credential[:account_id] }
      end
    end
    problem(401, 'local_auth_failed') if result[:failure]
    local_session!(result[:account_id])
    json(ok: true, auth_method: 'local')
  end

  patch('/api/me/profile') do
    signed!
    halt 403 unless @auth_method == 'local'

    display_name = local_display_name!(input['display_name'])
    db[:h_accounts].where(id: actor).update(profile_display_name: display_name)
    json(display_name: display_name)
  end
end
