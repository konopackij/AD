const form = document.querySelector('#local-auth-form');
const output = document.querySelector('#local-auth-result');

async function submitLocalAuth(action) {
  const button = form.querySelector(`[data-action="${action}"]`);
  button.disabled = true;
  output.textContent = '';
  const data = { login_id: form.elements.login_id.value, password: form.elements.password.value };
  const name = form.elements.display_name.value;
  if (action === 'register' && name.trim()) data.display_name = name;
  try {
    const csrf = await fetch('/api/csrf', { credentials: 'same-origin' }).then(async response => {
      if (!response.ok) throw new Error('Не удалось подготовить защищённый запрос.');
      return response.json();
    });
    const response = await fetch(`/api/auth/local/${action}`, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'Origin': location.origin,
        'X-CSRF-Token': csrf.csrf_token, 'Idempotency-Key': window.zenitHealthUuidV4() },
      body: JSON.stringify(data)
    });
    if (response.ok && action === 'register') {
      output.textContent = 'Запрос обработан. Теперь выполните локальный вход.';
      return;
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      const code = body.error?.code;
      output.textContent = code === 'local_auth_failed' ? 'Логин или пароль не подошёл. Проверьте данные и повторите попытку.'
        : code === 'http_422' ? 'Проверьте логин и пароль. Имя при регистрации может содержать до 120 символов без управляющих знаков.'
          : 'Не удалось выполнить запрос. Попробуйте позже.';
      return;
    }
    form.elements.password.value = '';
    location.assign('/me');
  } catch {
    output.textContent = 'Сервис временно недоступен. Попробуйте позже.';
  } finally {
    button.disabled = false;
  }
}

form.addEventListener('submit', event => { event.preventDefault(); submitLocalAuth('login'); });
form.querySelectorAll('button[data-action]').forEach(button => button.addEventListener('click', () => {
  if (form.reportValidity()) submitLocalAuth(button.dataset.action);
}));
form.dataset.ready = 'true';
