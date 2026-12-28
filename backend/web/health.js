async function call(path, method = 'GET', payload = undefined) {
  const headers = {};
  if (method !== 'GET') {
    const csrf = await fetch('/api/csrf').then(response => response.json());
    headers['X-CSRF-Token'] = csrf.csrf_token;
    headers['Idempotency-Key'] = window.zenitHealthUuidV4();
    headers['Content-Type'] = 'application/json';
  }
  const response = await fetch(path, { method, headers, body: payload === undefined ? undefined : JSON.stringify(payload) });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error?.message ?? response.statusText);
  return result;
}

const directory = document.querySelector('#directory');
if (directory) directory.addEventListener('submit', async event => {
  event.preventDefault();
  const output = document.querySelector('#directory-results');
  const query = new URLSearchParams([...new FormData(directory)].filter(([, value]) => value));
  try {
    const { items } = await call('/api/doctors?' + query);
    output.textContent = items.map(row => [row.display_name, row.specialty, row.country, row.doctor_ref].join(' · ')).join('\n') || 'Врачи не найдены';
  } catch (error) { output.textContent = error.message; }
});


