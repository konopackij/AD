module Health
  class PublicSlotEventDTO
    def initialize(event:, appointment:, current_availability:, created_at:)
      @event = event
      @appointment = appointment
      @current_availability = current_availability
      @created_at = created_at
    end

    def to_h
      result = { slot_ref: @event[:slot_id].to_s, event_ref: @event[:public_ref], kind: @event[:event_type],
        created_at: @created_at, current_availability: @current_availability }
      result[:intake_private] = @appointment&.dig(:intake_private)
      result
    end
  end
end

class HealthApp
  helpers do
    def doctor_view(row)
      clinic = db[:h_clinics][id: row[:clinic_id]]
      { doctor_ref: row[:id].to_s, clinic_ref: row[:clinic_id].to_s, specialty: row[:specialty],
        languages: JSON.parse(row[:languages_json]), display_name: row[:display_name], country: clinic&.dig(:country).to_s }
    end

    def slot_available?(id)
      db[:h_appointments].where(slot_id: id).exclude(state: 'canceled').empty?
    end

    def slot_view(row)
      { slot_ref: row[:id].to_s, doctor_ref: row[:doctor_id].to_s, starts_at_utc: stamp(row[:starts_at]),
        ends_at_utc: stamp(row[:ends_at]), status: slot_available?(row[:id]) ? row[:state] : 'booked' }
    end

    def appointment_view(row)
      result = { appointment_ref: row[:id].to_s, slot_ref: row[:slot_id].to_s, patient_ref: row[:patient_id].to_s,
                 state: row[:state], intake_private: row[:intake_private].to_s }
      result[:canceled_at] = stamp(row[:canceled_at]) if row[:canceled_at]
      result
    end

    def appointment_party!(id, lock: false)
      source = db[:h_appointments].where(id: id)
      row = (lock ? source.for_update : source).first
      doctor = current_doctor
      slot = row && db[:h_slots][id: row[:slot_id]]
      halt 404 unless row && (row[:patient_id] == actor || (doctor && slot[:doctor_id] == doctor[:id]))
      row
    end

    def encounter_party!(id)
      encounter = db[:h_encounters][id: id]
      halt 404 unless encounter
      appointment = appointment_party!(encounter[:appointment_id])
      [encounter, appointment]
    end

    def encounter_view(row, appointment)
      { encounter_ref: row[:id].to_s, appointment_ref: appointment[:id].to_s,
        patient_ref: appointment[:patient_id].to_s, doctor_ref: row[:doctor_id].to_s, state: row[:state] }
    end

    def note_view(row)
      result = { doctor_note_ref: row[:id].to_s, encounter_ref: row[:encounter_id].to_s, private_text: row[:private_text] }
      result[:published_at] = stamp(row[:published_at]) if row[:published_at]
      result
    end

    def visible_notes(encounter)
      rows = db[:h_doctor_notes].where(encounter_id: encounter[:id])
      current_doctor&.dig(:id) == encounter[:doctor_id] ? rows : rows.exclude(published_at: nil)
    end

    def report_attachment_notes(encounter, ids)
      db[:h_doctor_notes].where(id: ids).order(:id).all
    end

    def calendar_event(slot, appointment, kind)
      event = SecureRandom.urlsafe_base64(18)
      db[:h_slot_events].insert(slot_id: slot, appointment_id: appointment, event_type: kind,
                                public_ref: event, occurred_at: now)
      event
    end
  end

  get('/doctors') { send_file File.expand_path('../web/doctors.html', __dir__) }

  get('/api/doctors') do
    clinics = db[:h_clinics]
    clinics = clinics.where(country: country(params['country'])) if params['country']
    doctors = db[:h_doctors].where(clinic_id: clinics.select(:id))
    doctors = doctors.where(specialty: params['specialty']) if params['specialty']
    if params['language']
      doctors = doctors.where(Sequel.lit('jsonb_exists(languages_json::jsonb, ?)', params['language']))
    end
    page(doctors) { |row| doctor_view(row) }
  end

  post('/api/clinics') do
    signed!
    data = input
    name = text_value(data.fetch('name'), 160, empty: false)
    nation = country(data.fetch('country'))
    zone = data.fetch('time_zone')
    halt 422 unless zone.is_a?(String) && db[:pg_timezone_names].where(name: zone).any?
    id = db[:h_clinics].insert(owner_account_id: actor, name: name, country: nation, time_zone: zone, created_at: now)
    status 201
    json(clinic_ref: id.to_s, name: name, country: nation, time_zone: zone)
  end

  post('/api/doctors/profile') do
    signed!
    data = input
    clinic = db[:h_clinics][id: ref(data.fetch('clinic_ref')), owner_account_id: actor]
    halt 404 unless clinic
    specialty = text_value(data.fetch('specialty'), 120, empty: false)
    languages = data.fetch('languages')
    halt 422 unless languages.is_a?(Array) && languages.size.between?(1, 20)
    languages.each { |language| text_value(language, 16, empty: false) }
    row = atomic do
      transaction_lock(32, actor)
      halt 409 if current_doctor
      id = db[:h_doctors].insert(account_id: actor, clinic_id: clinic[:id], specialty: specialty,
        languages_json: JSON.generate(languages.uniq), display_name: @account[:display_name].to_s, created_at: now)
      db[:h_doctors][id: id]
    end
    status 201
    json(doctor_view(row))
  end

  get('/api/doctors/:id/slots') do
    doctor = ref(params[:id])
    halt 404 unless db[:h_doctors][id: doctor]
    slots = db[:h_slots].where(doctor_id: doctor)
    start_at = Time.iso8601(params['start']) if params['start']
    end_at = Time.iso8601(params['end']) if params['end']
    slots = slots.where { starts_at >= start_at } if start_at
    slots = slots.where { starts_at < end_at } if end_at
    page(slots) { |row| slot_view(row) }
  end

  post('/api/doctors/:id/slots') do
    signed!
    doctor = current_doctor
    halt 403 unless doctor && doctor[:id] == ref(params[:id])
    data = input
    starts = Time.iso8601(data.fetch('starts_at_utc'))
    ends = starts + integer(data.fetch('duration_min'), 1..240) * 60
    halt 422 unless ends > now
    row = atomic do
      db[:h_doctors].where(id: doctor[:id]).for_update.first
      slots = db[:h_slots].where(doctor_id: doctor[:id])
      halt 409 if slots.where { (starts_at < ends) & (ends_at > starts) }.any?
      id = slots.insert(doctor_id: doctor[:id], starts_at: starts, ends_at: ends,
        timezone: db[:h_clinics][id: doctor[:clinic_id]][:time_zone], created_at: now)
      slots[id: id]
    end
    status 201
    json(slot_view(row))
  end

  get('/api/slots/:id/preview') do
    row = db[:h_slots][id: ref(params[:id])]
    halt 404 unless row
    json(slot_view(row))
  end

  get('/api/slots/:id/events/:event_id') do
    row = db[:h_slot_events][slot_id: ref(params[:id]), public_ref: params[:event_id]]
    halt 404 unless row
    appointment = db[:h_appointments][id: row[:appointment_id]]
    event_view = Health::PublicSlotEventDTO.new(event: row, appointment: appointment,
      current_availability: slot_available?(row[:slot_id]), created_at: stamp(row[:occurred_at]))
    json(event_view.to_h)
  end

  post('/api/appointments') do
    signed!
    data = input
    slot_id = ref(data.fetch('slot_ref'))
    intake = text_value(data.fetch('intake_private', ''))
    result = idempotent('book', [slot_id, intake]) do
      slot = db[:h_slots].where(id: slot_id, state: 'open').for_update.first
      halt 409 unless slot && slot[:ends_at] > now && slot_available?(slot_id)
      id = db[:h_appointments].insert(patient_id: actor, slot_id: slot_id, intake_private: intake, created_at: now)
      appointment_view(db[:h_appointments][id: id])
    end
    status 201
    json(result)
  end

  get('/api/appointments') do
    require_user!
    slots = db[:h_slots].where(doctor_id: current_doctor&.dig(:id)).select(:id)
    page(db[:h_appointments].where(Sequel.|({ patient_id: actor }, { slot_id: slots }))) { |row| appointment_view(row) }
  end

  get('/api/appointments/:id') do
    require_user!
    json(appointment_view(appointment_party!(ref(params[:id]))))
  end

  post('/api/appointments/:id/cancel') do
    signed!
    text_value(input.fetch('reason', ''))
    result = atomic do
      row = appointment_party!(ref(params[:id]), lock: true)
      halt 409 unless row[:state] == 'booked'
      event = calendar_event(row[:slot_id], row[:id], 'canceled')
      db[:h_appointments].where(id: row[:id]).update(state: 'canceled', canceled_at: now, cancel_event_ref: event, updated_at: now)
      { appointment_ref: row[:id].to_s, state: 'canceled', cancel_event_ref: event }
    end
    json(result)
  end

  post('/api/appointments/:id/reschedule') do
    signed!
    id = ref(params[:id])
    target = ref(input.fetch('new_slot_ref'))
    result = idempotent('reschedule', [id, target]) do
      row = appointment_party!(id, lock: true)
      halt 409 unless row[:state] == 'booked'
      slots = db[:h_slots].where(id: [target, row[:slot_id]]).order(:id).for_update.all
      destination = slots.find { |slot| slot[:id] == target }
      prior = slots.find { |slot| slot[:id] == row[:slot_id] }
      halt 409 unless destination && destination[:state] == 'open' && destination[:ends_at] > now &&
                      prior[:doctor_id] == destination[:doctor_id] && slot_available?(target)
      db[:h_appointments].where(id: id).update(slot_id: target, updated_at: now)
      calendar_event(row[:slot_id], id, 'rescheduled')
      appointment_view(db[:h_appointments][id: id])
    end
    json(result)
  end

  post('/api/encounters') do
    signed!
    doctor = current_doctor
    halt 403 unless doctor
    id = ref(input.fetch('appointment_ref'))
    result = atomic do
      appointment = appointment_party!(id, lock: true)
      slot = db[:h_slots][id: appointment[:slot_id]]
      halt 403 unless slot[:doctor_id] == doctor[:id]
      halt 409 unless appointment[:state] == 'booked'
      encounter = db[:h_encounters].insert(appointment_id: id, doctor_id: doctor[:id], created_at: now)
      db[:h_appointments].where(id: id).update(state: 'arrived', updated_at: now)
      encounter_view(db[:h_encounters][id: encounter], appointment)
    end
    status 201
    json(result)
  end

  post('/api/encounters/:id/notes') do
    signed!
    encounter, = encounter_party!(ref(params[:id]))
    halt 403 unless current_doctor&.dig(:id) == encounter[:doctor_id]
    note = text_value(input.fetch('private_text'))
    id = db[:h_doctor_notes].insert(encounter_id: encounter[:id], doctor_id: encounter[:doctor_id],
                                    private_text: note, created_at: now)
    status 201
    json(note_view(db[:h_doctor_notes][id: id]))
  end

  post('/api/encounters/:id/notes/:note_id/publish') do
    signed!
    encounter, = encounter_party!(ref(params[:id]))
    halt 403 unless current_doctor&.dig(:id) == encounter[:doctor_id]
    notes = db[:h_doctor_notes].where(encounter_id: encounter[:id], id: ref(params[:note_id]))
    halt 404 unless notes.first
    notes.where(published_at: nil).update(published_at: now)
    json(note_view(notes.first))
  end

  get('/api/encounters/:id/notes') do
    require_user!
    encounter, = encounter_party!(ref(params[:id]))
    page(visible_notes(encounter)) { |row| note_view(row) }
  end

  post('/api/encounters/:id/report') do
    signed!
    encounter, = encounter_party!(ref(params[:id]))
    ids = input.fetch('attachment_note_refs')
    halt 422 unless ids.is_a?(Array) && ids.size <= 50
    ids = ids.map { |id| ref(id) }.uniq
    notes = report_attachment_notes(encounter, ids)
    halt 404 unless notes.length == ids.length
    id = db[:h_reports].insert(encounter_id: encounter[:id], author_account_id: actor,
      body: '', note_ids_json: JSON.generate(ids), created_at: now)
    status 201
    json(report_ref: id.to_s, encounter_ref: encounter[:id].to_s, attached_notes: notes.map { |row| note_view(row) })
  end

  post('/api/encounters/:id/finish') do
    signed!
    encounter, appointment = encounter_party!(ref(params[:id]))
    halt 403 unless current_doctor&.dig(:id) == encounter[:doctor_id]
    atomic do
      transaction_lock(34)
      row = db[:h_appointments].where(id: appointment[:id]).for_update.first
      halt 409 unless row[:state] == 'arrived'
      db[:h_appointments].where(id: row[:id]).update(state: 'finished', updated_at: now)
      db[:h_encounters].where(id: encounter[:id]).update(state: 'finished')
    end
    json(encounter_view(db[:h_encounters][id: encounter[:id]], appointment))
  end
end

