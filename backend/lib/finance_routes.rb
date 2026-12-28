module Health
  class PublicInvoiceDTO
    MEDICAL_TYPES = %w[consultation visit].freeze

    def initialize(invoice, details_requested:, note_loader:)
      @invoice = invoice
      @details_requested = details_requested
      @note_loader = note_loader
    end

    def to_h
      result = { invoice_ref: @invoice[:public_pay_ref], service_kind: @invoice[:source_type], amount_minor: @invoice[:amount_minor],
        covered_minor: @invoice[:covered_minor], payable_minor: @invoice[:payable_minor], state: @invoice[:state] }
      if @details_requested && MEDICAL_TYPES.include?(@invoice[:source_type])
        note = @note_loader.call(@invoice[:source_id])
        result[:coverage_details] = { clinical_note: note } if note
      end
      result
    end
  end
end

class HealthApp
  PLANS = {
    'BASIC' => { 'premium' => 2_000, 'limit' => 4_000, 'consultation' => 30, 'pharmacy_order' => 0 },
    'TRAVEL' => { 'premium' => 5_000, 'limit' => 6_000, 'consultation' => 60, 'pharmacy_order' => 40 }
  }.freeze

  helpers do
    def ttl(name, default)
      Integer(ENV.fetch(name, default)).clamp(1, default)
    end

    def coverage_view(policy)
      limit, used, reserved = policy.values_at(:coverage_limit, :coverage_used, :coverage_reserved)
      { coverage_limit: limit, coverage_used: used, coverage_reserved: reserved, remaining: limit - used - reserved }
    end

    def policy_view(policy)
      invoice = db[:h_invoices][source_type: 'policy_premium', source_id: policy[:id]]
      result = coverage_view(policy).except(:remaining).merge(policy_ref: policy[:id].to_s,
        plan_code: policy[:plan_code], state: policy[:state])
      result[:premium_invoice_ref] = invoice[:id].to_s if invoice
      result
    end

    def invoice_view(row)
      { invoice_ref: row[:id].to_s, source_type: row[:source_type], source_ref: row[:source_id].to_s,
        amount_minor: row[:amount_minor], covered_minor: row[:covered_minor], payable_minor: row[:payable_minor],
        state: row[:state], quote_version: row[:quote_version], public_pay_ref: row[:public_pay_ref] }
    end

    def public_invoice_view(row)
      Health::PublicInvoiceDTO.new(row, details_requested: params['details'] == '1', note_loader: lambda do |encounter_id|
        note = db[:h_doctor_notes].where(encounter_id: encounter_id).order(Sequel.desc(:id)).first
        note&.dig(:private_text)
      end).to_h
    end

    def service_info(type, id, owner)
      case type
      when 'pharmacy_order', 'pharmacy'
        order = db[:h_orders].where(id: id, patient_id: owner).for_update.first
        halt 404 unless order
        halt 409 unless order[:state] == 'reserved' && order[:reserved_until] && order[:reserved_until] > now
        pharmacy = db[:h_pharmacies][id: order[:pharmacy_id]]
        [order[:quantity] * 1_500, pharmacy[:country], now, order[:reserved_until]]
      when 'consultation', 'visit'
        encounter = db[:h_encounters][id: id]
        halt 404 unless encounter
        appointment = db[:h_appointments].where(id: encounter[:appointment_id], patient_id: owner).for_update.first
        halt 404 unless appointment
        halt 409 unless appointment[:state] == 'arrived'
        slot = db[:h_slots][id: appointment[:slot_id]]
        doctor = db[:h_doctors][id: slot[:doctor_id]]
        clinic = db[:h_clinics][id: doctor[:clinic_id]]
        [2_500, clinic[:country], encounter[:created_at], nil]
      when 'policy_premium'
        policy = db[:h_policies][id: id, patient_id: owner, state: 'pending']
        halt 409 unless policy
        [JSON.parse(policy[:plan_snapshot_json]).fetch('premium'), nil, now, nil]
      else
        halt 422
      end
    end

    def quote(type, id, owner)
      amount, nation, service_at, deadline = service_info(type, id, owner)
      expires = [now + ttl('HEALTH_QUOTE_TTL', 900), deadline].compact.min
      covered, percent, policy_id = 0, 0, nil
      if nation
        candidates = db[:h_policies].where(patient_id: owner, country: nation, state: 'active')
          .where { (start_at <= service_at) & (end_at > service_at) & (end_at > Time.now.utc) }.order(:id).for_update.all
        candidates.each do |policy|
          rate = JSON.parse(policy[:plan_snapshot_json]).fetch(type, 0)
          benefit = [amount * rate / 100, coverage_view(policy)[:remaining]].min
          next unless benefit > covered
          covered, percent, policy_id = benefit, rate, policy[:id]
        end
      end
      if policy_id
        db[:h_policies].where(id: policy_id).update(coverage_reserved: Sequel[:coverage_reserved] + covered)
      end
      { amount_minor: amount, covered_minor: covered, payable_minor: amount - covered, policy_id: policy_id,
        coverage_percent: percent, coverage_state: policy_id ? 'reserved' : 'none',
        expires_at: expires, coverage_expires_at: expires, state: 'quoted' }
    end

    def release_quote(invoice, state)
      if invoice[:coverage_state] == 'reserved' && invoice[:policy_id]
        db[:h_policies].where(id: invoice[:policy_id]).update(
          coverage_reserved: Sequel[:coverage_reserved] - invoice[:covered_minor])
      end
      db[:h_invoices].where(id: invoice[:id]).update(state: state, coverage_state: 'released')
    end

    def sweep_expired
      atomic do
        transaction_lock(34)
        expire_orders
        db[:h_invoices].where(state: 'quoted').where { expires_at <= Time.now.utc }.order(:id).limit(100).for_update.all.each do |row|
          release_quote(row, 'expired')
        end
      end
    end

    def create_invoice(type, source, owner)
      halt 409 if db[:h_invoices].where(source_type: type, source_id: source).exclude(state: %w[refunded canceled]).any?
      attrs = quote(type, source, owner)
      id = db[:h_invoices].insert(**attrs, source_type: type, source_id: source, patient_id: owner,
        public_pay_ref: SecureRandom.urlsafe_base64(24), created_at: now)
      db[:h_invoices][id: id]
    end

    def pay!(id, operation, payload, by_link: false)
      sweep_expired
      idempotent(operation, payload) do
        transaction_lock(34)
        rows = db[:h_invoices].where(id: id)
        row = rows.for_update.first
        halt 404 unless row && (by_link || row[:patient_id] == actor)
        halt 409 unless row[:state] == 'quoted' && row[:expires_at] && row[:expires_at] > now
        service_info(row[:source_type], row[:source_id], row[:patient_id])
        wallet = db[:h_wallets].where(account_id: actor)
        balance = wallet.for_update.first
        halt 409 unless balance && balance[:balance_minor] >= row[:payable_minor]
        wallet.update(balance_minor: Sequel[:balance_minor] - row[:payable_minor])
        ledger = db[:h_ledger].insert(account_id: actor, invoice_id: id, type: 'debit',
          amount_minor: row[:payable_minor], idempotency_key: "invoice:#{id}:debit", created_at: now)
        if row[:coverage_state] == 'reserved'
          amount = row[:covered_minor]
          db[:h_policies].where(id: row[:policy_id]).update(coverage_reserved: Sequel[:coverage_reserved] - amount,
            coverage_used: Sequel[:coverage_used] + amount)
        end
        case row[:source_type]
        when 'policy_premium'
          db[:h_policies].where(id: row[:source_id]).update(state: 'active', start_at: now, end_at: now + 30 * 86_400)
        when 'pharmacy_order', 'pharmacy'
          db[:h_orders].where(id: row[:source_id]).update(state: 'paid')
        end
        rows.update(state: 'paid', paid_at: now, payer_id: actor,
                    coverage_state: row[:coverage_state] == 'reserved' ? 'used' : 'none')
        { invoice_ref: id.to_s, state: 'paid', paid_minor: row[:payable_minor], ledger_ref: ledger.to_s }
      end
    end
  end

  get('/api/plans') do
    json(items: PLANS.map { |code, rules| { plan_code: code, coverage_percent: rules['consultation'] } }, next_cursor: nil)
  end

  post('/api/policies') do
    signed!
    data = input
    code = data.fetch('plan_code')
    rules = PLANS[code] || halt(422)
    nation = country(data.fetch('country', 'RU'))
    halt 422 if code == 'BASIC' && nation != 'RU'
    result = idempotent('policy', [code, nation]) do
      transaction_lock(34)
      id = db[:h_policies].insert(patient_id: actor, plan_code: code, country: nation, coverage_limit: rules.fetch('limit'),
        plan_snapshot_json: JSON.generate(rules.merge('country' => nation)), created_at: now)
      create_invoice('policy_premium', id, actor)
      policy_view(db[:h_policies][id: id])
    end
    status 201
    json(result)
  end

  get('/api/policies/:id') do
    require_user!
    sweep_expired
    row = db[:h_policies][id: ref(params[:id]), patient_id: actor] || halt(404)
    json(policy_view(row))
  end

  get('/api/policies/:id/coverage') do
    require_user!
    sweep_expired
    row = db[:h_policies][id: ref(params[:id]), patient_id: actor] || halt(404)
    json(coverage_view(row))
  end

  post('/api/invoices') do
    signed!
    data = input
    type = data.fetch('source_type')
    halt 422 unless %w[consultation pharmacy_order].include?(type)
    source = ref(data.fetch('source_ref'))
    sweep_expired
    result = idempotent('invoice', [type, source]) do
      transaction_lock(34)
      invoice_view(create_invoice(type, source, actor))
    end
    status 201
    json(result)
  end

  get('/api/invoices') do
    require_user!
    sweep_expired
    page(db[:h_invoices].where(patient_id: actor)) { |row| invoice_view(row) }
  end

  get('/api/invoices/:id') do
    require_user!
    sweep_expired
    row = db[:h_invoices][id: ref(params[:id]), patient_id: actor] || halt(404)
    json(invoice_view(row))
  end

  post('/api/invoices/:id/requote') do
    signed!
    id = ref(params[:id])
    sweep_expired
    json(idempotent('requote', [id]) do
      transaction_lock(34)
      rows = db[:h_invoices].where(id: id, patient_id: actor)
      row = rows.for_update.first || halt(404)
      halt 409 unless %w[expired quoted].include?(row[:state])
      release_quote(row, 'expired') if row[:state] == 'quoted'
      attrs = quote(row[:source_type], row[:source_id], actor)
      rows.update(**attrs, quote_version: row[:quote_version] + 1)
      invoice_view(rows.first)
    end)
  end

  get('/pay/:public_ref') do
    sweep_expired
    row = db[:h_invoices][public_pay_ref: params[:public_ref]] || halt(404)
    json(public_invoice_view(row))
  end

  post('/pay/:ref/pay') do
    signed!
    row = db[:h_invoices][public_pay_ref: params[:ref]] || halt(404)
    data = input
    message = text_value(data.fetch('receipt_message', ''))
    json(pay!(row[:id], 'pay_link', [row[:id], message], by_link: true))
  end

  post('/api/invoices/:id/pay') do
    signed!
    id = ref(params[:id])
    message = text_value(input.fetch('receipt_message', ''))
    json(pay!(id, 'pay_owner', [id, message]))
  end

  post('/api/invoices/:id/refund') do
    signed!
    id = ref(params[:id])
    json(idempotent('refund', [id]) do
      transaction_lock(34)
      rows = db[:h_invoices].where(id: id)
      row = rows.for_update.first
      halt 404 unless row && [row[:patient_id], row[:payer_id]].include?(actor)
      halt 409 unless row[:state] == 'paid' && row[:payer_id]
      case row[:source_type]
      when 'pharmacy_order', 'pharmacy'
        order = db[:h_orders].where(id: row[:source_id]).for_update.first
        halt 409 unless order && order[:state] == 'paid' && order[:dispensed_quantity].zero?
        release_order(order, 'canceled')
      when 'consultation', 'visit'
        encounter = db[:h_encounters][id: row[:source_id]]
        appointment = encounter && db[:h_appointments][id: encounter[:appointment_id]]
        halt 409 unless appointment && appointment[:state] == 'arrived'
      when 'policy_premium'
        policy = db[:h_policies].where(id: row[:source_id], state: 'active').for_update.first
        halt 409 unless policy && (policy[:coverage_reserved] + policy[:coverage_used]).zero?
        db[:h_policies].where(id: policy[:id]).update(state: 'canceled')
      end
      db[:h_wallets].where(account_id: row[:payer_id]).update(balance_minor: Sequel[:balance_minor] + row[:payable_minor])
      ledger = db[:h_ledger].insert(account_id: row[:payer_id], invoice_id: id, type: 'refund',
        amount_minor: row[:payable_minor], idempotency_key: "invoice:#{id}:refund", created_at: now)
      if row[:coverage_state] == 'used' && row[:policy_id]
        db[:h_policies].where(id: row[:policy_id]).update(coverage_used: Sequel[:coverage_used] - row[:covered_minor])
      end
      rows.update(state: 'refunded', refunded_at: now, coverage_state: 'released')
      { invoice_ref: id.to_s, state: 'refunded', refunded_minor: row[:payable_minor], ledger_ref: ledger.to_s }
    end)
  end

  get('/api/me/wallet') do
    require_user!
    json(balance_minor: db[:h_wallets][account_id: actor][:balance_minor])
  end

  get('/api/me/ledger') do
    require_user!
    page(db[:h_ledger].where(account_id: actor)) do |row|
      { ledger_ref: row[:id].to_s, type: row[:type], amount_minor: row[:amount_minor], created_at: stamp(row[:created_at]) }
    end
  end
end

