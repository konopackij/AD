class HealthApp
  helpers do
    def patient_sections(patient, sections = Health::SECTIONS)
      ids = db[:h_patient_current].where(patient_id: patient, section: sections).select(:entry_id)
      db[:h_patient_entries].where(id: ids).select_hash(:section, :text_value)
    end

    def append_entry(section, value)
      halt 422 unless Health::SECTIONS.include?(section)
      text_value(value)
      prior = db[:h_patient_current][patient_id: actor, section: section]
      previous = prior && db[:h_patient_entries][id: prior[:entry_id]]
      id = db[:h_patient_entries].insert(patient_id: actor, section: section, text_value: value,
        version: previous ? previous[:version] + 1 : 1, supersedes_id: previous&.dig(:id), created_at: now)
      db[:h_patient_current].insert_conflict(target: [:patient_id, :section], update: { entry_id: id })
        .insert(patient_id: actor, section: section, entry_id: id)
      db[:h_patient_entries][id: id]
    end

    def entry_view(row)
      result = { entry_ref: row[:id].to_s, patient_ref: row[:patient_id].to_s, section: row[:section],
                 text_value: row[:text_value], created_at: stamp(row[:created_at]) }
      result[:revoked_at] = stamp(row[:revoked_at]) if row[:revoked_at]
      result
    end

    def share_view(row)
      result = { emergency_ref: row[:public_ref], allowed_sections: JSON.parse(row[:allowed_sections_json]),
                 expires_at: stamp(row[:expires_at]) }
      result[:revoked_at] = stamp(row[:revoked_at]) if row[:revoked_at]
      result
    end

    def emergency_view(selected = nil)
      share = db[:h_emergency_shares].where(public_ref: params[:ref], revoked_at: nil)
        .where { expires_at > Time.now.utc }.first
      halt 404 unless share
      scope = Health::EmergencyShareScope.new(JSON.parse(share[:allowed_sections_json]))
      requested = selected || params['sections']&.split(',')
      sections = scope.visible_sections(requested)
      json(emergency_ref: share[:public_ref], sections: patient_sections(share[:patient_id], sections))
    end

    def consent_view(row)
      result = { consent_ref: row[:id].to_s, doctor_ref: row[:doctor_id].to_s,
                 sections: JSON.parse(row[:sections_json]), actions: JSON.parse(row[:actions_json]),
                 expires_at: stamp(row[:expires_at]) }
      result[:revoked_at] = stamp(row[:revoked_at]) if row[:revoked_at]
      result
    end
  end

  get('/api/me/summary') do
    require_user!
    json(patient_ref: actor.to_s, sections: patient_sections(actor))
  end

  patch('/api/me/summary') do
    signed!
    sections = input.fetch('sections')
    halt 422 unless sections.is_a?(Hash) && (sections.keys - Health::SECTIONS).empty?
    atomic do
      transaction_lock(31, actor)
      sections.each { |section, value| append_entry(section, value) }
    end
    json(patient_ref: actor.to_s, sections: patient_sections(actor))
  end

  post('/api/me/entries') do
    signed!
    data = input
    entry = atomic do
      transaction_lock(31, actor)
      append_entry(data.fetch('section'), data.fetch('text_value'))
    end
    status 201
    json(entry_view(entry))
  end

  get('/api/me/entries') do
    require_user!
    page(db[:h_patient_entries].where(patient_id: actor)) { |row| entry_view(row) }
  end

  get('/api/me/entries/:entry_id') do
    require_user!
    row = db[:h_patient_entries][id: ref(params[:entry_id]), patient_id: actor]
    halt 404 unless row
    json(entry_view(row))
  end

  post('/api/me/emergency-shares') do
    signed!
    data = input
    sections = subset(data.fetch('allowed_sections'), Health::EMERGENCY_SECTIONS)
    expires = Time.iso8601(data.fetch('expires_at'))
    halt 422 unless expires > now
    shares = db[:h_emergency_shares]
    id = shares.insert(patient_id: actor, public_ref: SecureRandom.urlsafe_base64(24),
      allowed_sections_json: JSON.generate(sections), expires_at: expires, created_at: now)
    status 201
    json(share_view(shares[id: id]))
  end

  get('/api/me/emergency-shares') do
    require_user!
    page(db[:h_emergency_shares].where(patient_id: actor)) { |row| share_view(row) }
  end

  post('/api/me/emergency-shares/:id/revoke') do
    signed!
    changed = db[:h_emergency_shares].where(patient_id: actor, revoked_at: nil)
      .where(Sequel.|({ public_ref: params[:id] }, { id: params[:id].to_i })).update(revoked_at: now)
    halt 404 if changed.zero?
    json(ok: true)
  end

  get('/emergency/:ref') { emergency_view }

  post('/api/emergency/:ref/preview') do
    csrf!
    selected = subset(input.fetch('selected_sections'), Health::SECTIONS, empty: true)
    status 201
    emergency_view(selected)
  end

  post('/api/consents') do
    signed!
    data = input
    doctor = ref(data.fetch('doctor_ref'))
    halt 404 unless db[:h_doctors][id: doctor]
    sections = subset(data.fetch('sections'), Health::SECTIONS)
    actions = subset(data.fetch('actions', ['read']), %w[read prescribe])
    expires = Time.iso8601(data.fetch('expires_at'))
    halt 422 unless expires > now
    id = db[:h_consents].insert(patient_id: actor, doctor_id: doctor, sections_json: JSON.generate(sections),
      actions_json: JSON.generate(actions), expires_at: expires, created_at: now)
    status 201
    json(consent_view(db[:h_consents][id: id]))
  end

  get('/api/consents') do
    require_user!
    page(db[:h_consents].where(patient_id: actor)) { |row| consent_view(row) }
  end

  post('/api/consents/:id/revoke') do
    signed!
    halt 404 if db[:h_consents].where(id: ref(params[:id]), patient_id: actor, revoked_at: nil)
      .update(revoked_at: now).zero?
    json(ok: true)
  end

  get('/api/consents/:id/summary') do
    require_user!
    row = db[:h_consents][id: ref(params[:id]), doctor_id: current_doctor&.dig(:id)]
    halt 404 unless row && active_consent(row[:patient_id], row[:doctor_id], 'read').any? { |c| c[:id] == row[:id] }
    json(patient_ref: row[:patient_id].to_s, sections: patient_sections(row[:patient_id], JSON.parse(row[:sections_json])))
  end

  get('/api/me/history') do
    require_user!
    sources = { patient_entry: [:h_patient_entries, :patient_id], appointment: [:h_appointments, :patient_id],
                prescription: [:h_prescriptions, :patient_id], invoice: [:h_invoices, :patient_id],
                policy: [:h_policies, :patient_id], order: [:h_orders, :patient_id] }
    items = sources.flat_map do |kind, (table, owner)|
      db[table].where(owner => actor).order(Sequel.desc(:created_at)).limit(50).all.map do |row|
        { ref: row[:id].to_s, kind: kind.to_s, created_at: stamp(row[:created_at]) }
      end
    end
    json(items: items.sort_by { |row| row[:created_at] }.reverse.take(50), next_cursor: nil)
  end
end

