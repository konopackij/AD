class HealthApp
  TransactionHalt = Class.new(StandardError) do
    attr_reader :response
    def initialize(response)
      @response = response
    end
  end
  error(JSON::ParserError, KeyError, ArgumentError, TypeError) { problem(422, 'invalid_input') }
  error(Sequel::ConstraintViolation) { problem(409, 'conflict') }
  [400, 401, 403, 404, 409, 422, 503].each do |code|
    error(code) { json(error: { code: "http_#{code}", message: Rack::Utils::HTTP_STATUS_CODES.fetch(code), request_id: @request_id }) }
  end

  get('/api/me/workspace') do
    require_user!
    doctor = current_doctor
    own_slots = db[:h_slots].where(doctor_id: doctor&.dig(:id)).select(:id)
    appointments = db[:h_appointments].where(Sequel.|({ patient_id: actor }, { slot_id: own_slots }))
    encounters = db[:h_encounters].where(appointment_id: appointments.select(:id)).order(:id).limit(50)
    pharmacies = db[:h_pharmacies].where(Sequel.|({ owner_account_id: actor },
      { id: db[:h_pharmacy_staff].where(account_id: actor).select(:pharmacy_id) }))
    display_name = @account[:profile_display_name]
    display_name ||= Health.profile_display_name(@account[:display_name]) if @auth_method == 'sso'
    local_session = @auth_method == 'local'
    login_id = db[:h_local_credentials].where(account_id: actor).get(:login_id) if local_session
    json(
      display_name: display_name,
      login_id: login_id,
      can_edit_display_name: local_session,
      clinics: db[:h_clinics].where(owner_account_id: actor).order(:id).limit(50).map { |r| { clinic_ref: r[:id].to_s, name: r[:name] } },
      doctor: doctor && doctor_view(doctor),
      encounters: encounters.map do |row|
        appointment = appointments[id: row[:appointment_id]]
        slot = db[:h_slots][id: appointment[:slot_id]]
        encounter_view(row, appointment).merge(starts_at: stamp(slot[:starts_at]))
      end,
      pharmacies: pharmacies.order(:id).limit(50).map do |row|
        pharmacy_view(row).merge(can_manage_staff: row[:owner_account_id] == actor)
      end
    )
  end

  helpers do
    def db = settings.db
    def actor = @account.fetch(:id)
    def now = Time.now.utc
    def stamp(time) = time&.utc&.iso8601
    def json(value)
      content_type :json, charset: 'utf-8'
      JSON.generate(public_refs(value))
    end

    def problem(code, name)
      halt code, { 'content-type' => 'application/json; charset=utf-8' },
        JSON.generate(error: { code: name, message: name.tr('_', ' '), request_id: @request_id })
    end

    def signed!
      require_user!
      csrf!
    end

    def input
      raw = request.body.read(65_537)
      halt 422 if raw.bytesize > 65_536
      parsed = raw.empty? ? {} : JSON.parse(raw)
      halt 422 unless parsed.is_a?(Hash)
      parsed
    end

    def ref(value)
      if value.is_a?(String) && /\Ar_[0-9a-f]{32}\z/.match?(value)
        cipher = ref_cipher(:decrypt)
        plain = cipher.update([value.delete_prefix('r_')].pack('H*')) + cipher.final
        halt 422 unless plain.byteslice(0, 12) == 'zenit-ref-v1'
        value = plain.byteslice(12, 4).unpack1('N').to_s
      end
      halt 422 unless numeric_ref?(value)
      value.to_i
    end

    def numeric_ref?(value)
      value.is_a?(String) && /\A[1-9][0-9]{0,9}\z/.match?(value) && value.to_i <= 2_147_483_647
    end

    def ref_cipher(direction)
      cipher = OpenSSL::Cipher.new('aes-256-ecb')
      cipher.public_send(direction)
      cipher.padding = 0
      cipher.key = OpenSSL::HMAC.digest('SHA256', settings.session_secret, 'zenit-health-reference/v1')
      cipher
    end

    
    def public_refs(value, key = '')
      case value
      when Hash
        value.to_h { |name, item| [name, public_refs(item, name.to_s)] }
      when Array
        value.map { |item| public_refs(item) }
      else
        return value unless (key.end_with?('_ref') || %w[ref next_cursor].include?(key)) && numeric_ref?(value)
        cipher = ref_cipher(:encrypt)
        "r_#{(cipher.update('zenit-ref-v1' + [value.to_i].pack('N')) + cipher.final).unpack1('H*')}"
      end
    end

    def text_value(value, max = 4096, empty: true)
      halt 422 unless value.is_a?(String) && value.length <= max && (empty || !value.strip.empty?)
      value
    end

    def integer(value, bounds)
      halt 422 unless value.is_a?(Integer) && bounds.cover?(value)
      value
    end

    def subset(values, allowed, empty: false)
      halt 422 unless values.is_a?(Array) && values.length <= 50 &&
                      (empty || !values.empty?) && (values - allowed).empty?
      values.uniq
    end

    def country(value)
      halt 422 unless value.is_a?(String) && /\A[A-Z]{2}\z/.match?(value)
      value
    end

    def page(dataset, &serialize)
      limit = params['limit'] ? integer(Integer(params['limit'], 10), 1..50) : 25
      dataset = dataset.where(Sequel[:id] > ref(params['cursor'])) if params['cursor']
      rows = dataset.order(:id).limit(limit + 1).all
      json(items: rows.take(limit).map(&serialize), next_cursor: rows.length > limit ? rows[limit - 1][:id].to_s : nil)
    end

    def transaction_lock(namespace, key = 0)
      db.fetch('SELECT pg_advisory_xact_lock(?, ?)', namespace, key).first
    end

    def atomic
      db.transaction do
        completed = false
        result = catch(:halt) do
          value = yield
          completed = true
          value
        end
        raise TransactionHalt.new(result) unless completed
        result
      end
    rescue TransactionHalt => failure
      throw :halt, failure.response
    end

    def idempotent(operation, payload)
      key = request.env['HTTP_IDEMPOTENCY_KEY']
      halt 400 unless key.is_a?(String) && key.bytesize.between?(16, 128)
      digest = Digest::SHA256.hexdigest(JSON.generate(payload))
      atomic do
        transaction_lock(30, actor)
        records = db[:h_idempotency].where(actor_id: actor, operation: operation, key: key)
        prior = records.first
        if prior
          halt 409 unless prior[:request_hash] == digest
          JSON.parse(prior[:result_json], symbolize_names: true)
        else
          result = yield
          records.insert(actor_id: actor, operation: operation, key: key, request_hash: digest,
                         result_json: JSON.generate(result), created_at: now)
          result
        end
      end
    end

    def current_doctor
      db[:h_doctors].where(account_id: actor).order(:id).first
    end

    def active_consent(patient_id, doctor_id, action)
      db[:h_consents].where(patient_id: patient_id, doctor_id: doctor_id, revoked_at: nil)
        .where { expires_at > Time.now.utc }.order(:id).all.select { |row| JSON.parse(row[:actions_json]).include?(action) }
    end
  end
end
