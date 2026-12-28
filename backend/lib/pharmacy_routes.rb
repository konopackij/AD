class HealthApp
  helpers do
    def pharmacy_staff?(pharmacy)
      pharmacy[:owner_account_id] == actor || db[:h_pharmacy_staff].where(pharmacy_id: pharmacy[:id], account_id: actor).any?
    end

    def pharmacy_view(row)
      { pharmacy_ref: row[:id].to_s, name: row[:name], country: row[:country] }
    end

    def medicine!(code)
      db[:h_medicines][code: code, active: true] || halt(404)
    end

    def inventory_view(row)
      { pharmacy_ref: row[:pharmacy_id].to_s, medicine_code: db[:h_medicines][id: row[:medicine_id]][:code],
        stock: row[:stock], reserved: row[:reserved] }
    end

    def prescription_party?(row)
      return true if row[:patient_id] == actor
      encounter = db[:h_encounters][id: row[:encounter_id]]
      encounter && current_doctor&.dig(:id) == encounter[:doctor_id]
    end

    def owner_view_allowed?(row)
      require_user!
      halt 404 unless prescription_party?(row)
      true
    end

    def author_prescription!(id)
      row = db[:h_prescriptions].where(id: id).for_update.first
      halt 404 unless row
      encounter = db[:h_encounters][id: row[:encounter_id]]
      halt 403 unless encounter && current_doctor&.dig(:id) == encounter[:doctor_id]
      row
    end

    def rx_signature(ref)
      OpenSSL::HMAC.hexdigest('SHA256', settings.session_secret, "public_verify:#{ref}")
    end

    def prescription_view(row)
      result = { prescription_ref: row[:id].to_s, state: row[:state], patient_ref: row[:patient_id].to_s,
        medicine_code: db[:h_medicines][id: row[:medicine_id]][:code], quantity: row[:quantity], private_note: row[:private_note] }
      if row[:verify_exp]
        result[:rx_public_verify_ref] = "#{row[:verify_ref]}.#{rx_signature(row[:verify_ref])}"
        result[:expires_at] = stamp(row[:verify_exp])
      end
      result
    end

    def order_invoice(row)
      db[:h_invoices].where(source_id: row[:id], source_type: %w[pharmacy_order pharmacy]).order(Sequel.desc(:id)).first
    end

    def order_view(row)
      result = { order_ref: row[:id].to_s, prescription_ref: row[:prescription_id].to_s,
        pharmacy_ref: row[:pharmacy_id].to_s, quantity: row[:quantity], state: row[:state],
        dispensed_quantity: row[:dispensed_quantity] }
      result[:expires_at] = stamp(row[:reserved_until]) if row[:reserved_until]
      invoice = order_invoice(row)
      result[:invoice_ref] = invoice[:id].to_s if invoice
      result
    end

    def locked_inventory(order, rx)
      db[:h_inventory].where(pharmacy_id: order[:pharmacy_id], medicine_id: rx[:medicine_id]).for_update.first || halt(409)
    end

    def release_order(order, state)
      rx = db[:h_prescriptions].where(id: order[:prescription_id]).for_update.first
      inventory = locked_inventory(order, rx)
      quantity = order[:reserved_quantity]
      db[:h_inventory].where(id: inventory[:id]).update(reserved: inventory[:reserved] - quantity)
      db[:h_prescriptions].where(id: rx[:id]).update(quantity_reserved: rx[:quantity_reserved] - quantity)
      db[:h_orders].where(id: order[:id]).update(state: state, reserved_quantity: 0)
    end

    def expire_orders
      db[:h_orders].where(state: 'reserved').where { reserved_until <= Time.now.utc }.order(:id).limit(100).for_update.all.each do |row|
        invoice = order_invoice(row)
        release_quote(invoice, 'expired') if invoice && invoice[:state] == 'quoted'
        release_order(row, 'expired')
      end
    end

    def order_party!(id, staff_only: false)
      row = db[:h_orders].where(id: id).for_update.first
      halt 404 unless row
      staff = pharmacy_staff?(db[:h_pharmacies][id: row[:pharmacy_id]])
      halt 404 unless staff || (!staff_only && row[:patient_id] == actor)
      row
    end
  end

  get('/api/medicines') do
    page(db[:h_medicines].where(active: true)) { |row| { medicine_code: row[:code], name: row[:name] } }
  end

  post('/api/prescriptions') do
    signed!
    data = input
    encounter, appointment = encounter_party!(ref(data.fetch('encounter_ref')))
    halt 403 unless current_doctor&.dig(:id) == encounter[:doctor_id]
    halt 403 if active_consent(appointment[:patient_id], encounter[:doctor_id], 'prescribe').empty?
    medicine = medicine!(data.fetch('medicine_code'))
    quantity = integer(data.fetch('quantity'), 1..30)
    note = text_value(data.fetch('private_note', ''))
    id = db[:h_prescriptions].insert(encounter_id: encounter[:id], patient_id: appointment[:patient_id],
      medicine_id: medicine[:id], quantity: quantity, private_note: note, created_at: now)
    status 201
    json(prescription_view(db[:h_prescriptions][id: id]))
  end

  get('/api/prescriptions') do
    require_user!
    encounters = db[:h_encounters].where(doctor_id: current_doctor&.dig(:id)).select(:id)
    rows = db[:h_prescriptions].where(Sequel.|({ patient_id: actor }, { encounter_id: encounters }))
    page(rows) { |row| prescription_view(row) }
  end

  get('/api/prescriptions/:id') do
    require_user!
    row = db[:h_prescriptions][id: ref(params[:id])]
    halt 404 unless row && prescription_party?(row)
    json(prescription_view(row))
  end

  post('/api/prescriptions/:id/issue') do
    signed!
    row = atomic do
      transaction_lock(34)
      rx = author_prescription!(ref(params[:id]))
      halt 409 unless rx[:state] == 'draft'
      encounter = db[:h_encounters][id: rx[:encounter_id]]
      halt 403 if active_consent(rx[:patient_id], encounter[:doctor_id], 'prescribe').empty?
      db[:h_prescriptions].where(id: rx[:id]).update(state: 'issued', verify_ref: SecureRandom.urlsafe_base64(24),
        verify_exp: now + 7 * 86_400, issued_at: now, updated_at: now)
      db[:h_prescriptions][id: rx[:id]]
    end
    status 201
    json(prescription_view(row))
  end

  post('/api/prescriptions/:id/cancel') do
    signed!
    row = atomic do
      transaction_lock(34)
      expire_orders
      rx = author_prescription!(ref(params[:id]))
      halt 409 unless rx[:state] == 'issued' && rx[:quantity_reserved].zero?
      db[:h_prescriptions].where(id: rx[:id]).update(state: 'canceled', updated_at: now)
      db[:h_prescriptions][id: rx[:id]]
    end
    status 201
    json(prescription_view(row))
  end

  get('/rx/verify/:ref') do
    token, signature = params[:ref].split('.', 2)
    halt 404 unless token && signature && Rack::Utils.secure_compare(rx_signature(token), signature)
    row = db[:h_prescriptions][verify_ref: token]
    halt 404 unless row && row[:verify_exp]
    view = params.fetch('view', 'status')
    halt 422 unless %w[status owner].include?(view)
    state = row[:state] == 'issued' && row[:verify_exp] <= now ? 'expired' : row[:state]
    result = { rx_ref: params[:ref], status: state, medicine_code: db[:h_medicines][id: row[:medicine_id]][:code],
               expires_at: stamp(row[:verify_exp]) }
    if view == 'owner'
      result.merge!(prescription_ref: row[:id].to_s, private_note: row[:private_note])
    end
    json(result)
  end

  post('/api/pharmacies') do
    signed!
    data = input
    id = db[:h_pharmacies].insert(owner_account_id: actor, name: text_value(data.fetch('name'), 160, empty: false),
      country: country(data.fetch('country')), created_at: now)
    status 201
    json(pharmacy_view(db[:h_pharmacies][id: id]))
  end

  get('/api/pharmacies') do
    page(db[:h_pharmacies].where(active: true)) { |row| pharmacy_view(row) }
  end

  post('/api/pharmacies/:id/staff') do
    signed!
    pharmacy = db[:h_pharmacies][id: ref(params[:id]), owner_account_id: actor]
    halt 404 unless pharmacy
    data = input
    account = ref(data.fetch('account_ref'))
    role = data.fetch('role')
    halt 422 unless %w[staff pharmacist].include?(role) && db[:h_accounts][id: account]
    db[:h_pharmacy_staff].insert_conflict(target: [:pharmacy_id, :account_id], update: { role: role })
      .insert(pharmacy_id: pharmacy[:id], account_id: account, role: role, created_at: now)
    status 201
    json(ok: true)
  end

  get('/api/pharmacies/:id/stock') do
    pharmacy = ref(params[:id])
    halt 404 unless db[:h_pharmacies][id: pharmacy, active: true]
    atomic { transaction_lock(34); expire_orders }
    page(db[:h_inventory].where(pharmacy_id: pharmacy)) { |row| inventory_view(row) }
  end

  patch('/api/pharmacies/:id/stock') do
    signed!
    pharmacy = db[:h_pharmacies][id: ref(params[:id]), active: true]
    halt 404 unless pharmacy && pharmacy_staff?(pharmacy)
    data = input
    medicine = medicine!(data.fetch('medicine_code'))
    stock = integer(data.fetch('stock'), 0..1_000_000)
    row = atomic do
      transaction_lock(34)
      expire_orders
      inventory = db[:h_inventory].where(pharmacy_id: pharmacy[:id], medicine_id: medicine[:id])
      prior = inventory.for_update.first
      halt 409 if prior && stock < prior[:reserved]
      if prior
        inventory.update(stock: stock)
      else
        inventory.insert(pharmacy_id: pharmacy[:id], medicine_id: medicine[:id], stock: stock, created_at: now)
      end
      inventory.first
    end
    json(inventory_view(row))
  end

  post('/api/orders') do
    signed!
    data = input
    rx_id = ref(data.fetch('prescription_ref'))
    pharmacy_id = ref(data.fetch('pharmacy_ref'))
    quantity = integer(data.fetch('quantity'), 1..30)
    sweep_expired
    result = idempotent('reserve', [rx_id, pharmacy_id, quantity]) do
      transaction_lock(34)
      rx = db[:h_prescriptions].where(id: rx_id, patient_id: actor).for_update.first
      halt 404 unless rx && db[:h_pharmacies][id: pharmacy_id, active: true]
      halt 409 unless rx[:state] == 'issued' && rx[:verify_exp] > now &&
                      rx[:quantity_dispensed] + rx[:quantity_reserved] + quantity <= rx[:quantity]
      inventory = locked_inventory({ pharmacy_id: pharmacy_id }, rx)
      halt 409 unless inventory[:stock] - inventory[:reserved] >= quantity
      db[:h_inventory].where(id: inventory[:id]).update(reserved: inventory[:reserved] + quantity)
      db[:h_prescriptions].where(id: rx_id).update(quantity_reserved: rx[:quantity_reserved] + quantity)
      id = db[:h_orders].insert(patient_id: actor, prescription_id: rx_id, pharmacy_id: pharmacy_id,
        quantity: quantity, reserved_quantity: quantity, reserved_until: now + ttl('HEALTH_RESERVATION_TTL', 1800),
        idempotency_key: request.env['HTTP_IDEMPOTENCY_KEY'], created_at: now)
      order_view(db[:h_orders][id: id])
    end
    status 201
    json(result)
  end

  get('/api/orders') do
    require_user!
    sweep_expired
    owned = db[:h_pharmacies].where(owner_account_id: actor).select(:id)
    staff = db[:h_pharmacy_staff].where(account_id: actor).select(:pharmacy_id)
    page(db[:h_orders].where(Sequel.|({ patient_id: actor }, { pharmacy_id: owned }, { pharmacy_id: staff }))) { |row| order_view(row) }
  end

  post('/api/orders/:id/cancel') do
    signed!
    id = ref(params[:id])
    sweep_expired
    json(idempotent('cancel_order', [id]) do
      transaction_lock(34)
      row = order_party!(id)
      halt 409 unless row[:state] == 'reserved'
      invoice = order_invoice(row)
      release_quote(invoice, 'canceled') if invoice && invoice[:state] == 'quoted'
      release_order(row, 'canceled')
      order_view(db[:h_orders][id: id])
    end)
  end

  post('/api/orders/:id/dispense') do
    signed!
    id = ref(params[:id])
    quantity = integer(input.fetch('quantity'), 1..30)
    json(idempotent('dispense', [id, quantity]) do
      transaction_lock(34)
      order = order_party!(id, staff_only: true)
      halt 409 unless order[:state] == 'paid' && quantity <= order[:reserved_quantity]
      rx = db[:h_prescriptions].where(id: order[:prescription_id]).for_update.first
      inventory = locked_inventory(order, rx)
      db[:h_inventory].where(id: inventory[:id]).update(stock: inventory[:stock] - quantity, reserved: inventory[:reserved] - quantity)
      db[:h_prescriptions].where(id: rx[:id]).update(quantity_reserved: rx[:quantity_reserved] - quantity,
        quantity_dispensed: rx[:quantity_dispensed] + quantity)
      db[:h_dispenses].insert(order_id: id, quantity: quantity, created_at: now)
      left = order[:reserved_quantity] - quantity
      db[:h_orders].where(id: id).update(reserved_quantity: left, dispensed_quantity: order[:dispensed_quantity] + quantity,
        state: left.zero? ? 'dispensed' : 'paid')
      order_view(db[:h_orders][id: id])
    end)
  end
end

