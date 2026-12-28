const cabinet = document.querySelector('#account-forms');
if (cabinet) startWorkspace();

function startAccountIdentity(identity, login, workspace) {
  const name = identity.querySelector('[data-profile-name]');
  const loginValue = login.querySelector('bdi');
  const editor = identity.querySelector('details');
  const edit = editor.querySelector('summary');
  const form = editor.querySelector('form');
  const input = form.elements.display_name;
  const save = form.querySelector('[type="submit"]');
  const cancel = form.querySelector('[type="button"]');
  const error = form.querySelector('[role="alert"]');
  const status = identity.querySelector('[role="status"]');
  let revision = 0;
  let confirmedName = '';

  function renderName(value) {
    confirmedName = typeof value === 'string' ? value : '';
    name.textContent = confirmedName || 'Пока не добавлено';
    edit.textContent = confirmedName ? 'Изменить имя' : 'Добавить имя';
  }

  async function load() {
    const current = revision;
    try {
      const { display_name, can_edit_display_name, login_id } = await workspace();
      if (current !== revision) return;
      renderName(display_name);
      loginValue.textContent = typeof login_id === 'string' ? login_id : '';
      login.hidden = !loginValue.textContent;
      editor.hidden = can_edit_display_name !== true;
      identity.hidden = false;
    } catch {
      if (current === revision) login.hidden = identity.hidden = true;
    }
  }

  edit.addEventListener('click', event => {
    if (save.disabled) event.preventDefault();
    if (editor.open) return;
    input.value = confirmedName;
    error.textContent = '';
    status.textContent = '';
  });
  cancel.addEventListener('click', () => { editor.open = false; edit.focus(); });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (save.disabled || editor.hidden) return;
    const value = input.value.trim();
    if (!value || [...value].length > 120 || /\p{Cc}/u.test(value)) {
      error.textContent = 'Введите имя в одну строку, до 120 символов.';
      input.focus();
      return;
    }
    const current = revision;
    save.disabled = cancel.disabled = input.disabled = true;
    error.textContent = '';
    try {
      const result = await call('/api/me/profile', 'PATCH', { display_name: value });
      if (current !== revision) return;
      renderName(result.display_name);
      editor.open = false;
      status.textContent = 'Имя сохранено.';
      edit.focus();
    } catch {
      if (current === revision) error.textContent = 'Не удалось сохранить имя. Попробуйте снова.';
    } finally {
      if (current === revision) save.disabled = cancel.disabled = input.disabled = false;
    }
  });
  window.addEventListener('pagehide', () => {
    revision++;
    confirmedName = input.value = name.textContent = error.textContent = status.textContent = '';
    loginValue.textContent = '';
    login.hidden = identity.hidden = editor.hidden = true;
    editor.open = save.disabled = cancel.disabled = input.disabled = false;
  });
  window.addEventListener('pageshow', event => { if (event.persisted) void load(); });
  void load();
}

function startWorkspace() {
  const result = document.querySelector('#account-result');
  const nav = document.querySelector('#account-links');
  const sectionNames = { allergies: 'Аллергии', medications: 'Лекарства', diagnoses: 'Диагнозы',
    private_note: 'Личная заметка', emergency_contact: 'Экстренный контакт' };
  const labels = { ...sectionNames, sections: 'Медицинская сводка', text_value: 'Текст записи', private_text: 'Заключение',
    intake_private: 'Причина обращения', amount_minor: 'Стоимость', payable_minor: 'К оплате', covered_minor: 'Покрытие',
    balance_minor: 'Баланс', state: 'Состояние', dispensed_quantity: 'Выдано', plan_code: 'Тариф', created_at: 'Создано',
    starts_at_utc: 'Начало', ends_at_utc: 'Окончание', name: 'Название', country: 'Страна', display_name: 'Имя',
    specialty: 'Специальность', medicine_code: 'Лекарство', quantity: 'Количество', type: 'Операция', kind: 'Событие' };
  const states = { booked: 'Записан', arrived: 'Приём открыт', finished: 'Завершён', canceled: 'Отменён',
    draft: 'Черновик', issued: 'Выпущен', reserved: 'Зарезервирован', paid: 'Оплачен', dispensed: 'Выдан',
    active: 'Активен', pending: 'Ожидает оплаты', quoted: 'К оплате', refunded: 'Возвращён', expired: 'Истёк' };
  const entries = (mapping) => Object.entries(mapping).map(([value, label]) => [value, label]);
  const choices = (rows, key, describe) => rows.map(row => [row[key], describe(row)]);
  const appointmentLabel = (row) => 'Запись · ' + (states[row.state] || row.state);
  const encounterLabel = (row) => 'Приём · ' + new Date(row.starts_at).toLocaleString('ru-RU');
  const doctorLabel = (row) => [row.display_name, row.specialty, row.country].filter(Boolean).join(' · ');
  const itemLabel = (row) => [row.medicine_code, states[row.state] || row.state, row.quantity].filter(Boolean).join(' · ');
  const workspace = () => call('/api/me/workspace');
  const identity = document.querySelector('#account-identity');
  const login = document.querySelector('#account-login');
  if (identity && login) startAccountIdentity(identity, login, workspace);
  async function list(path) {
    const { items } = await call(path);
    return items;
  }
  const doctors = () => list('/api/doctors?limit=50');
  const appointments = () => list('/api/appointments?limit=50');
  const prescriptions = () => list('/api/prescriptions?limit=50');
  const orders = () => list('/api/orders?limit=50');
  const invoices = () => list('/api/invoices?limit=50');
  const doctorOptions = async () => choices(await doctors(), 'doctor_ref', doctorLabel);
  const myDoctor = async () => choices([(await workspace()).doctor].filter(Boolean), 'doctor_ref', doctorLabel);
  const appointmentOptions = async () => choices(await appointments(), 'appointment_ref', appointmentLabel);
  const encounterOptions = async () => choices((await workspace()).encounters, 'encounter_ref', encounterLabel);
  const prescriptionOptions = async () => choices(await prescriptions(), 'prescription_ref', itemLabel);
  const pharmacyOptions = async () => choices(await list('/api/pharmacies?limit=50'), 'pharmacy_ref', row => row.name + ' · ' + row.country);
  const myPharmacies = async () => choices((await workspace()).pharmacies, 'pharmacy_ref', row => row.name);
  const orderOptions = async () => choices(await orders(), 'order_ref', row => [states[row.state] || row.state, row.quantity + ' шт.'].join(' · '));
  const invoiceOptions = async () => choices(await invoices(), 'invoice_ref',
    row => [row.source_type === 'policy_premium' ? 'Полис' : 'Услуга', row.payable_minor, states[row.state] || row.state].join(' · '));
  const slotOptions = async (fields) => choices((await list('/api/doctors/' + encodeURIComponent(fields.doctor_ref) + '/slots?limit=50'))
    .filter(row => row.status === 'open' && new Date(row.ends_at_utc) > new Date()), 'slot_ref',
  row => new Date(row.starts_at_utc).toLocaleString('ru-RU'));
  const noteOptions = async (fields) => choices(await list('/api/encounters/' + encodeURIComponent(fields.id) + '/notes'), 'doctor_note_ref',
    row => row.published_at ? 'Опубликовано · ' + new Date(row.published_at).toLocaleString('ru-RU') : 'Черновик');
  const medicines = async () => choices(await list('/api/medicines?limit=50'), 'medicine_code', row => row.name);
  const sections = () => entries(sectionNames);

  function render(value, parent, key = '') {
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) {
      if (value.length === 0) parent.append('Нет записей');
      for (const item of value) {
        const group = document.createElement('section');
        render(item, group);
        parent.append(group);
      }
    } else if (typeof value === 'object') {
      const fields = document.createElement('dl');
      for (const [name, item] of Object.entries(value)) {
        if (name === 'rx_public_verify_ref' || name === 'public_pay_ref') {
          if (!item) continue;
          const link = document.createElement('a');
          link.href = (name === 'public_pay_ref' ? '/pay/' : '/rx/verify/') + encodeURIComponent(item);
          link.textContent = name === 'public_pay_ref' ? 'Публичная ссылка оплаты' : 'Проверка рецепта';
          parent.append(link);
        } else if (!name.endsWith('_ref') && name !== 'ref' && name !== 'next_cursor' && item !== null) {
          if (name === 'items') {
            render(item, parent);
            continue;
          }
          const title = document.createElement('dt');
          title.textContent = labels[name] || name;
          const detail = document.createElement('dd');
          detail.dataset.field = name;
          render(item, detail, name);
          fields.append(title, detail);
        }
      }
      if (fields.children.length) parent.append(fields);
    } else {
      parent.append(key === 'state' ? (states[value] || value) : String(value));
    }
  }

  async function show(action, promise) {
    result.dataset.outcome = 'pending';
    result.dataset.action = action;
    result.textContent = 'Загрузка…';
    try {
      const value = await promise;
      result.textContent = '';
      render(value, result);
      if (!result.textContent.trim()) result.textContent = 'Нет данных';
      result.dataset.outcome = 'ok';
    } catch (error) {
      result.textContent = error.message;
      result.dataset.outcome = 'error';
    }
  }

  for (const [label, path] of Object.entries({
    'Сводка': '/api/me/summary', 'История': '/api/me/history', 'Записи': '/api/appointments',
    'Рецепты': '/api/prescriptions', 'Аптеки': '/api/pharmacies', 'Лекарства': '/api/medicines',
    'Заказы': '/api/orders', 'Тарифы': '/api/plans', 'Счета': '/api/invoices', 'Кошелёк': '/api/me/wallet'
  })) {
    const button = document.createElement('button');
    button.textContent = label;
    button.addEventListener('click', () => show(label, call(path)));
    nav.append(button);
  }
  const select = (key, label, options, depends = '') => ({ key, label, options, depends });
  const field = (key, label, type = 'text', initial = '', required = true) => ({ key, label, type, initial, required });
  const numeric = (key, label, initial) => field(key, label, 'number', initial);
  const consentDate = () => new Date(Date.now() + 86400000).toISOString();
  const doctorChoice = select('doctor_ref', 'Врач', doctorOptions);
  const encounter = select('id', 'Приём', encounterOptions);
  const actions = [
    ['Медицинская запись', 'POST', '/api/me/entries', [select('section', 'Раздел', sections), field('text_value', 'Текст', 'textarea')]],
    ['Экстренная выписка', 'POST', '/api/me/emergency-shares', [field('allowed_sections', 'Разделы через запятую', 'list', 'allergies'), field('expires_at', 'Действует до (UTC)', 'text', consentDate)]],
    ['Отозвать выписку', 'POST', '/api/me/emergency-shares/:id/revoke', [select('id', 'Выписка', async () => choices((await list('/api/me/emergency-shares')).filter(row => !row.revoked_at), 'emergency_ref', row => 'До ' + new Date(row.expires_at).toLocaleString('ru-RU')))]],
    ['Согласие врачу', 'POST', '/api/consents', [doctorChoice, field('sections', 'Разделы через запятую', 'list', 'allergies'), field('actions', 'Действия', 'list', 'read,prescribe'), field('expires_at', 'Действует до (UTC)', 'text', consentDate)]],
    ['Отозвать согласие', 'POST', '/api/consents/:id/revoke', [select('id', 'Согласие', async () => choices((await list('/api/consents')).filter(row => !row.revoked_at), 'consent_ref', row => 'До ' + new Date(row.expires_at).toLocaleString('ru-RU')))]],
    ['Создать клинику', 'POST', '/api/clinics', [field('name', 'Название'), field('country', 'Страна', 'text', 'RU'), field('time_zone', 'Часовой пояс', 'text', 'Europe/Moscow')]],
    ['Профиль врача', 'POST', '/api/doctors/profile', [select('clinic_ref', 'Клиника', async () => choices((await workspace()).clinics, 'clinic_ref', r => r.name)), field('specialty', 'Специальность'), field('languages', 'Языки', 'list', 'ru')]],
    ['Создать слот', 'POST', '/api/doctors/:id/slots', [select('id', 'Ваш профиль', myDoctor), field('starts_at_utc', 'Начало (UTC)', 'text', () => new Date(Date.now() + 60000).toISOString()), numeric('duration_min', 'Длительность, мин', 20)]],
    ['Записаться', 'POST', '/api/appointments', [{ ...doctorChoice, local: true }, select('slot_ref', 'Время', slotOptions, 'doctor_ref'), field('intake_private', 'Причина обращения', 'textarea', '', false)]],
    ['Перенести запись', 'POST', '/api/appointments/:id/reschedule', [select('id', 'Запись', appointmentOptions), { ...doctorChoice, local: true }, select('new_slot_ref', 'Новое время', slotOptions, 'doctor_ref')]],
    ['Отменить запись', 'POST', '/api/appointments/:id/cancel', [select('id', 'Запись', appointmentOptions), field('reason', 'Причина отмены', 'text', '', false)]],
    ['Открыть приём', 'POST', '/api/encounters', [select('appointment_ref', 'Запись', appointmentOptions)]],
    ['Врачебная запись', 'POST', '/api/encounters/:id/notes', [encounter, field('private_text', 'Текст заключения', 'textarea')]],
    ['Опубликовать запись', 'POST', '/api/encounters/:id/notes/:note_id/publish', [encounter, select('note_id', 'Заключение', noteOptions, 'id')]],
    ['Посмотреть заключение', 'GET', '/api/encounters/:id/notes', [encounter]],
    ['Закончить приём', 'POST', '/api/encounters/:id/finish', [encounter]],
    ['Выписать рецепт', 'POST', '/api/prescriptions', [select('encounter_ref', 'Приём', encounterOptions), select('medicine_code', 'Лекарство', medicines), numeric('quantity', 'Количество', 1), field('private_note', 'Заметка', 'textarea', '', false)]],
    ['Выпустить рецепт', 'POST', '/api/prescriptions/:id/issue', [select('id', 'Рецепт', prescriptionOptions)]],
    ['Отменить рецепт', 'POST', '/api/prescriptions/:id/cancel', [select('id', 'Рецепт', prescriptionOptions)]],
    ['Посмотреть рецепт', 'GET', '/api/prescriptions/:id', [select('id', 'Рецепт', prescriptionOptions)]],
    ['Открыть аптеку', 'POST', '/api/pharmacies', [field('name', 'Название'), field('country', 'Страна', 'text', 'RU')]],
    ['Сотрудник аптеки', 'POST', '/api/pharmacies/:id/staff', [select('id', 'Ваша аптека', myPharmacies), field('account_ref', 'Ссылка аккаунта сотрудника'), field('role', 'Роль', 'text', 'pharmacist')]],
    ['Обновить склад', 'PATCH', '/api/pharmacies/:id/stock', [select('id', 'Ваша аптека', myPharmacies), select('medicine_code', 'Лекарство', medicines), numeric('stock', 'Остаток', 0)]],
    ['Зарезервировать заказ', 'POST', '/api/orders', [select('prescription_ref', 'Рецепт', prescriptionOptions), select('pharmacy_ref', 'Аптека', pharmacyOptions), numeric('quantity', 'Количество', 1)]],
    ['Отменить резерв', 'POST', '/api/orders/:id/cancel', [select('id', 'Заказ', orderOptions)]],
    ['Купить полис', 'POST', '/api/policies', [select('plan_code', 'Тариф', async () => choices(await list('/api/plans'), 'plan_code', r => r.plan_code)), field('country', 'Страна', 'text', 'RU')]],
    ['Посмотреть покрытие', 'GET', '/api/policies/:id/coverage', [field('id', 'Ссылка полиса')]],
    ['Создать счёт', 'POST', '/api/invoices', [select('source_type', 'Назначение', () => entries({ pharmacy_order: 'Аптечный заказ', consultation: 'Консультация' })), select('source_ref', 'Заказ или приём', values => values.source_type === 'pharmacy_order' ? orderOptions() : encounterOptions(), 'source_type')]],
    ['Оплатить счёт', 'POST', '/api/invoices/:id/pay', [select('id', 'Счёт', invoiceOptions)]],
    ['Оплатить по ссылке', 'POST', '/pay/:ref/pay', [field('ref', 'Публичная ссылка или код')]],
    ['Выдать заказ', 'POST', '/api/orders/:id/dispense', [select('id', 'Заказ', orderOptions), numeric('quantity', 'Выдать, шт.', 1)]],
    ['Вернуть оплату', 'POST', '/api/invoices/:id/refund', [select('id', 'Счёт', invoiceOptions)]],
  ];

  for (const [title, method, route, specs] of actions) {
    const details = document.createElement('details');
    const summary = document.createElement('summary');
    const form = document.createElement('form');
    const feedback = document.createElement('p');
    feedback.setAttribute('role', 'status');
    summary.textContent = title;
    for (const spec of specs) {
      const label = document.createElement('label');
      const element = document.createElement(spec.options ? 'select' : spec.type === 'textarea' ? 'textarea' : 'input');
      label.textContent = spec.label;
      element.name = spec.key;
      element.required = spec.required !== false;
      if (!spec.options) {
        if (spec.type === 'number') element.type = 'number';
        element.value = typeof spec.initial === 'function' ? spec.initial() : spec.initial;
      }
      label.append(element);
      form.append(label);
    }

    async function loadOptions(changed) {
      feedback.textContent = 'Загрузка вариантов…';
      try {
        for (const spec of specs.filter(item => item.options && (!changed || item.depends === changed))) {
          const element = form.elements.namedItem(spec.key);
          const current = element.value;
          const data = Object.fromEntries(new FormData(form));
          const options = !spec.depends || data[spec.depends] ? await spec.options(data) : [];
          element.replaceChildren(new Option('Выберите…', ''));
          for (const [value, label] of options) element.add(new Option(label, value));
          if (options.some(([value]) => value === current)) element.value = current;
        }
        feedback.textContent = '';
      } catch (error) { feedback.textContent = error.message; }
    }
    const submit = document.createElement('button');
    submit.textContent = title;
    form.append(submit, feedback);
    details.addEventListener('toggle', () => { if (details.open) loadOptions(); });
    form.addEventListener('change', event => loadOptions(event.target.name));
    form.addEventListener('submit', event => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(form));
      if (values.ref?.includes('/pay/')) values.ref = values.ref.split('/pay/').at(-1);
      const path = route.replace(/:([a-z_]+)/g, (_, key) => encodeURIComponent(values[key]));
      const payload = {};
      for (const spec of specs) {
        const value = values[spec.key];
        if (spec.local || route.includes(':' + spec.key) || value === '') continue;
        payload[spec.key] = spec.type === 'number' ? Number(value) : spec.type === 'list' ? value.split(',').map(part => part.trim()) : value;
      }
      show(title, call(path, method, method === 'GET' ? undefined : payload));
    });
    details.append(summary, form);
    cabinet.append(details);
  }
  show('Сводка', call('/api/me/summary'));
}

