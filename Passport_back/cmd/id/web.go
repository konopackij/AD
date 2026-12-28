package main

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

type field struct{ Name, Label, Type string }
type action struct {
	Label, Method, Path string
	Fields              []field
}
type view struct {
	Title, Next string
	Actions     []action
}

func input(name, label, kind string) field { return field{name, label, kind} }
func operation(label, method, path string, fields ...field) action {
	return action{label, method, path, fields}
}

var workspacePage = template.Must(template.New("workspace").Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} · ZENIT ID</title>
<style>body{font:16px system-ui;max-width:66rem;margin:2rem auto;padding:0 1rem}nav{display:flex;gap:1rem;flex-wrap:wrap}form{border:1px solid #ccd4df;padding:1rem;margin:1rem 0}label{display:block;margin:.5rem 0}input{margin-left:.5rem;max-width:95%}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style></head>
<body data-next="{{.Next}}"><nav><a href="/">ZENIT ID</a><a href="/register">Регистрация</a><a href="/login">Вход</a><a href="/me">Кабинет</a><a href="/me/card">Карточка</a><a href="/directory">Каталог</a><a href="/requests">Запросы</a><a href="/me/certificates">Сертификаты</a></nav>
<main><h1>{{.Title}}</h1>
{{range .Actions}}<form data-method="{{.Method}}" data-path="{{.Path}}"><h2>{{.Label}}</h2>
{{range .Fields}}<label>{{.Label}} {{if eq .Type "recipient"}}<select name="{{.Name}}" data-kind="recipient"><option value="">Загрузка каталога…</option></select>{{else if eq .Type "share_kind"}}<select name="{{.Name}}"><option value="country_only">Только страна</option><option value="public_snapshot">Публичный снимок</option><option value="recipient_bound">Определённому получателю</option></select>{{else if eq .Type "decision"}}<select name="{{.Name}}"><option value="approved">Подтвердить</option><option value="denied">Отклонить</option></select>{{else if eq .Type "revoke_reason"}}<select name="{{.Name}}"><option value="unspecified">Без уточнения</option><option value="key_compromise">Компрометация ключа</option><option value="cessation_of_operation">Прекращение использования</option></select>{{else if eq .Type "textarea"}}<textarea name="{{.Name}}" rows="8" required></textarea>{{else}}<input name="{{.Name}}" data-kind="{{.Type}}" {{if eq .Type "password"}}type="password" autocomplete="off"{{else if eq .Type "number"}}type="number"{{else if eq .Type "boolean"}}type="checkbox"{{else}}type="text"{{end}}>{{end}}</label>{{if eq .Type "optional"}}<label><input type="checkbox" name="clear__{{.Name}}" value="1"> Очистить поле</label>{{end}}{{end}}
<button type="submit">Выполнить</button><pre aria-live="polite"></pre></form>{{end}}
</main><script>
if (document.querySelector('input[name="card_version_id"]')) {
 fetch('/api/me/card').then(r => r.ok ? r.json() : null).then(card => {
   if (!card) return;
   for (const el of document.querySelectorAll('input[name="card_version_id"]')) el.value = card.version_id;
   for (const el of document.querySelectorAll('input[name="expected_version"]')) el.value = card.version_no;
 }).catch(() => {});
}
for (const select of document.querySelectorAll('select[data-kind="recipient"]')) {
 fetch('/api/directory?limit=50').then(r => r.ok ? r.json() : null).then(page => {
   if (!page) return;
   select.replaceChildren(new Option('Выберите получателя', ''));
   for (const item of page.items) select.add(new Option(item.display_name + ' · ' + (item.country || 'без страны'), item.sub));
 }).catch(() => {});
}
for (const form of document.querySelectorAll('form')) form.addEventListener('submit', async event => {
 event.preventDefault();
 const result = form.querySelector('pre');
 result.textContent = '';
 const method = form.dataset.method;
 let path = form.dataset.path;
 const data = {};
 for (const el of form.elements) {
   if (!el.name) continue;
   if (el.name === 'ref' || el.name === 'serial') { path = path.replace('{' + el.name + '}', encodeURIComponent(el.value)); continue; }
   if (el.name.startsWith("clear__")) { if (el.checked) data[el.name.slice(7)] = ""; continue; }
   const kind = el.dataset.kind;
   if (kind === 'boolean') { if (el.checked) data[el.name] = true; continue; }
   if (el.value === '' && kind !== 'clearable') continue;
   data[el.name] = kind === 'number' ? Number(el.value) : kind === 'list' ? el.value.split(',').map(x => x.trim()) : el.value;
 }
 try {
   const options = {method,headers:{}};
   if (method === 'GET') {
     const query = new URLSearchParams(data);
     if (query.size) path += '?' + query.toString();
   } else {
     const bootstrap = await fetch('/api/csrf');
     options.headers['X-CSRF-Token'] = (await bootstrap.json()).csrf_token;
     options.headers['Content-Type'] = 'application/json';
     if (Object.keys(data).length || path === '/api/me/sessions') options.body = JSON.stringify(data);
   }
   const response = await fetch(path, options);
   const value = await response.json();
   if (response.ok && path === '/api/sessions') { location.assign(document.body.dataset.next || '/me'); return; }
   if (response.ok && path === '/api/accounts') { location.assign('/login'); return; }
   result.textContent = JSON.stringify(value, null, 2);
   if (response.ok && value.version_id) {
     for (const el of document.querySelectorAll('input[name="card_version_id"]')) el.value = value.version_id;
     for (const el of document.querySelectorAll('input[name="expected_version"]')) el.value = value.version_no;
   }
   if (response.ok && value.request_ref) {
     for (const form of document.querySelectorAll('form[data-path*="/api/verification-requests/{ref}"]')) {
       const ref = form.querySelector('input[name="ref"]'); if (ref) ref.value = value.request_ref;
     }
   }
   if (response.ok && value.presentation_ref) {
     for (const form of document.querySelectorAll('form[data-path^="/api/presentations/{ref}"]')) {
       const ref = form.querySelector('input[name="ref"]'); if (ref) ref.value = value.presentation_ref;
     }
   }
   if (response.ok && method !== 'GET') for (const el of form.querySelectorAll('input[type=password]')) el.value='';
 } catch { result.textContent = 'Запрос не выполнен.'; }
});
</script></body></html>`))

func (s *server) renderWorkspace(w http.ResponseWriter, r *http.Request, page string, p view) {
	if s.nativeWeb.render(w, r, page, http.StatusOK, nativeWebView{Next: p.Next}) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = workspacePage.Execute(w, p)
}
func (s *server) pageOwner(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := s.account(r); !ok {
		write(w, 401, nil)
		return false
	}
	return true
}
func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	handle := input("handle", "Имя входа", "text")
	password := input("password", "Пароль", "password")
	if r.URL.Path == "/register" {
		s.renderWorkspace(w, r, "register", view{Title: "Регистрация", Actions: []action{operation("Создать аккаунт", "POST", "/api/accounts", handle, password,
			input("display_name", "Имя для каталога", "text"), input("country", "Страна (две заглавные буквы)", "text"), input("contact_alias", "Контакт", "text"))}})
		return
	}
	next := ""
	if u, err := url.Parse(r.URL.Query().Get("next")); err == nil && u.Host == "" && u.Scheme == "" && u.Path == "/oauth/authorize" && strings.HasPrefix(u.String(), "/oauth/authorize?") {
		next = u.RequestURI()
	}
	s.renderWorkspace(w, r, "sign-in", view{Title: "Вход и восстановление", Next: next, Actions: []action{
		operation("Войти", "POST", "/api/sessions", handle, password),
		operation("Восстановить пароль", "POST", "/api/recovery/consume", input("recovery_code", "Одноразовый код", "password"), input("new_password", "Новый пароль", "password")),
	}})
}
func (s *server) accountPage(w http.ResponseWriter, r *http.Request) {
	if !s.pageOwner(w, r) {
		return
	}
	s.renderWorkspace(w, r, "account", view{Title: "Кабинет", Actions: []action{
		operation("Активные сессии", "GET", "/api/me/sessions"),
		operation("Отозвать сессию", "DELETE", "/api/me/sessions", input("session_ref", "Ссылка сессии", "text"), input("all", "Все сессии", "boolean")),
		operation("Выйти", "DELETE", "/api/sessions/current"),
		operation("Сменить пароль", "POST", "/api/me/password", input("current_password", "Текущий пароль", "password"), input("new_password", "Новый пароль", "password")),
		operation("Выпустить новые коды восстановления", "POST", "/api/me/recovery-codes/rotate", input("password", "Пароль", "password")),
		operation("Подключённые приложения", "GET", "/api/me/apps"),
		operation("Отозвать согласие Zenit Health", "POST", "/api/me/apps/zenit-health/revoke"),
		operation("Экспортировать данные", "GET", "/api/me/export"),
	}})
}
func (s *server) cardPage(w http.ResponseWriter, r *http.Request) {
	if !s.pageOwner(w, r) {
		return
	}
	version := input("expected_version", "Номер текущей версии", "number")
	s.renderWorkspace(w, r, "card", view{Title: "Моя ID-карточка", Actions: []action{
		operation("Текущая версия", "GET", "/api/me/card"),
		operation("Сохранить новую версию", "PATCH", "/api/me/card", version, input("display_name", "Имя", "optional"), input("country", "Страна", "text"), input("date_of_birth_year", "Год рождения", "number"), input("contact_alias", "Контакт", "optional"), input("address_line1", "Адрес", "optional"), input("address_line2", "Дополнение к адресу", "optional"), input("private_note", "Заметка", "optional")),
		operation("Перевыпустить карточку", "POST", "/api/me/card/reissue", version),
		operation("Поиск по истории", "GET", "/api/me/card/versions", input("q", "Поиск", "text"), input("cursor", "Курсор", "text")),
		operation("Прочитать версию", "GET", "/api/me/card/versions/{ref}", input("ref", "Идентификатор версии", "text")),
	}})
}
func (s *server) directoryPage(w http.ResponseWriter, r *http.Request) {
	s.renderWorkspace(w, r, "directory", view{Title: "Публичный каталог", Actions: []action{
		operation("Найти карточку", "GET", "/api/directory", input("q", "Имя или sub", "text"), input("country", "Страна", "text"), input("cursor", "Курсор", "text")),
	}})
}
func (s *server) requestsPage(w http.ResponseWriter, r *http.Request) {
	if !s.pageOwner(w, r) {
		return
	}
	ref := input("ref", "Ссылка", "text")
	s.renderWorkspace(w, r, "requests", view{Title: "Запросы и предъявления", Actions: []action{
		operation("Мои запросы", "GET", "/api/verification-requests", input("cursor", "Курсор", "text")),
		operation("Создать запрос", "POST", "/api/verification-requests", input("target_subject", "Получатель из каталога", "recipient"), input("requested_fields", "Поля через запятую", "list"), input("purpose", "Цель", "text"), input("private_context", "Личное пояснение", "text")),
		operation("Открыть запрос", "GET", "/api/verification-requests/{ref}", ref),
		operation("Публичный статус", "GET", "/api/verification-requests/{ref}/public", ref),
		operation("Решение по запросу", "POST", "/api/verification-requests/{ref}/decision", ref, input("decision", "Решение", "decision"), input("allowed_fields", "Разрешённые поля через запятую", "list")),
		operation("Мои предъявления", "GET", "/api/me/presentations", input("cursor", "Курсор", "text")),
		operation("Создать предъявление", "POST", "/api/me/presentations", input("kind", "Тип предъявления", "share_kind"), input("card_version_id", "Версия карточки", "text"), input("allowed_fields", "Поля через запятую", "list"), input("recipient_sub", "Sub получателя", "text"), input("expires_at", "Срок RFC3339", "text")),
		operation("Открыть предъявление", "GET", "/api/presentations/{ref}", ref),
		operation("Показать выбранные поля", "POST", "/api/presentations/{ref}/preview", ref, input("fields", "Поля через запятую", "list")),
		operation("Отозвать предъявление", "POST", "/api/presentations/{ref}/revoke", ref),
	}})
}
