package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"html/template"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const oauthClient = "zenit-health"

var pkcePattern = regexp.MustCompile("^[A-Za-z0-9._\\x7e-]{43,128}$")
var challengePattern = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
var consentPage = template.Must(template.New("consent").Parse(`<!doctype html><html lang="ru"><meta charset="utf-8"><title>Доступ Zenit Health</title><main>
<h1>Подключение Zenit Health</h1><p>Разрешения: {{.Scope}}</p>
<form action="/oauth/authorize" method="post">
<input type="hidden" name="request_ref" value="{{.Ref}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
<button name="decision" value="approve">Разрешить</button><button name="decision" value="deny">Отказать</button></form></main></html>`))

func signingKey(path string) (*rsa.PrivateKey, []byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		raw = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, nil, err
		}
		_, err = f.Write(raw)
		closeErr := f.Close()
		if err != nil {
			return nil, nil, err
		}
		return key, raw, closeErr
	}
	if err != nil {
		return nil, nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, nil, errors.New("signing key must be PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		key, _ = k.(*rsa.PrivateKey)
	}
	if key == nil {
		key, _ = x509.ParsePKCS1PrivateKey(b.Bytes)
	}
	if key == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, nil, errors.New("invalid RSA signing key")
	}
	return key, raw, nil
}

func scopes(raw string) ([]string, bool) {
	if raw == "" {
		raw = "openid"
	}
	parts := strings.Fields(raw)
	if len(parts) < 1 || len(parts) > 2 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range parts {
		if (s != "openid" && s != "profile") || seen[s] {
			return nil, false
		}
		seen[s] = true
	}
	return parts, seen["openid"]
}
func configuredOAuth(allowInsecureHTTP bool) (string, string, error) {
	secret, redirect := os.Getenv("SSO_CLIENT_SECRET"), os.Getenv("SSO_REDIRECT_URI")
	if path := os.Getenv("SSO_CLIENT_SECRET_FILE"); path != "" {
		contents, err := os.ReadFile(path)
		if err != nil {
			return "", "", errors.New("cannot read SSO client secret file")
		}
		secret = strings.TrimRight(string(contents), "\r\n")
	}
	u, err := url.Parse(redirect)
	validScheme := err == nil && (u.Scheme == "https" || (u.Scheme == "http" && (allowInsecureHTTP || isLoopbackHost(u.Hostname()))) )
	if len(secret) < 24 || !validScheme || u.Hostname() == "" || u.User != nil || u.Path != "/auth/callback" || u.Fragment != "" || u.RawQuery != "" {
		return "", "", errors.New("set SSO_CLIENT_SECRET (at least 24 bytes) and an allowed SSO_REDIRECT_URI ending in /auth/callback")
	}
	return secret, redirect, nil
}
func (s *server) oauthAuthorize(w http.ResponseWriter, r *http.Request) {
	if acceptsNativeWebHTML(r) {

		w.Header().Set("Referrer-Policy", "strict-origin")
	}
	q := r.URL.Query()
	for _, v := range q {
		if len(v) != 1 {
			s.oauthWebProblem(w, r, 400, "bad_request")
			return
		}
	}
	scope, ok := scopes(q.Get("scope"))
	state, nonce, challenge := q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
	if !ok || q.Get("response_type") != "code" || q.Get("client_id") != oauthClient || q.Get("redirect_uri") != s.redirectURI ||
		q.Get("code_challenge_method") != "S256" || !challengePattern.MatchString(challenge) || len(state) < 16 || len(state) > 512 || len(nonce) < 16 || len(nonce) > 512 {
		s.oauthWebProblem(w, r, 400, "bad_request")
		return
	}
	id, ok := s.account(r)
	if !ok {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), 302)
		return
	}
	session, _ := r.Cookie(s.cookieName("session"))
	ref := token(24)
	_, err := s.db.Exec(r.Context(), `INSERT INTO oauth_pending(request_ref,account_id,client_id,redirect_uri,state,nonce,code_challenge,scope,expires_at,session_hash)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '5 minutes',$9)`, ref, id, oauthClient, s.redirectURI, state, nonce, challenge, strings.Join(scope, " "), digest(session.Value))
	if err != nil {
		write(w, 503, nil)
		return
	}
	csrf := s.csrfToken(token(32))
	s.setCookie(w, "csrf", csrf, 0)
	if s.nativeWeb.render(w, r, "consent", http.StatusOK, nativeWebView{Ref: ref, CSRF: csrf, Scope: strings.Join(scope, " ")}) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = consentPage.Execute(w, map[string]string{"Ref": ref, "CSRF": csrf, "Scope": strings.Join(scope, " ")})
}
func (s *server) oauthConsent(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/x-www-form-urlencoded" || r.ParseForm() != nil || len(r.PostForm) != 3 {
		s.oauthWebProblem(w, r, 422, "invalid_input")
		return
	}
	for _, k := range []string{"request_ref", "decision", "csrf_token"} {
		if len(r.PostForm[k]) != 1 {
			s.oauthWebProblem(w, r, 422, "invalid_input")
			return
		}
	}
	decision := r.PostForm.Get("decision")
	if decision != "approve" && decision != "deny" {
		s.oauthWebProblem(w, r, 422, "invalid_input")
		return
	}
	id, ok := s.account(r)
	if !ok {
		s.oauthWebProblem(w, r, 401, "missing_session")
		return
	}
	session, _ := r.Cookie(s.cookieName("session"))
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	var state, nonce, challenge, scope string
	err = tx.QueryRow(ctx, `DELETE FROM oauth_pending WHERE request_ref=$1 AND account_id=$2 AND client_id=$3 AND redirect_uri=$4 AND session_hash=$5 AND expires_at>now()
 RETURNING state,nonce,code_challenge,scope`, r.PostForm.Get("request_ref"), id, oauthClient, s.redirectURI, digest(session.Value)).Scan(&state, &nonce, &challenge, &scope)
	if err != nil {
		writeDBError(w, err)
		return
	}
	result := url.Values{"state": {state}}
	if decision == "deny" {
		result.Set("error", "access_denied")
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO oauth_consents(account_id,client_id,scope,revoked_at) VALUES($1,$2,$3,NULL)
   ON CONFLICT(account_id,client_id) DO UPDATE SET scope=EXCLUDED.scope,revoked_at=NULL,updated_at=now()`, id, oauthClient, scope)
		if err == nil {
			code := token(32)
			_, err = tx.Exec(ctx, `INSERT INTO oauth_codes(code_hash,account_id,client_id,redirect_uri,nonce,code_challenge,scope,expires_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,now()+interval '60 seconds')`, digest(code), id, oauthClient, s.redirectURI, nonce, challenge, scope)
			result.Set("code", code)
		}
	}
	if err != nil || tx.Commit(ctx) != nil {
		write(w, 503, nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.redirectURI+"?"+result.Encode(), 302)
}
func (s *server) oauthToken(w http.ResponseWriter, r *http.Request) {
	u, p, ok := r.BasicAuth()
	if !ok || u != oauthClient || subtle.ConstantTimeCompare([]byte(p), []byte(s.clientSecret)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="zenit-id"`)
		oauthErr(w, 401, "invalid_client")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/x-www-form-urlencoded" || r.ParseForm() != nil || len(r.PostForm) != 4 {
		oauthErr(w, 400, "invalid_request")
		return
	}
	for _, k := range []string{"grant_type", "code", "redirect_uri", "code_verifier"} {
		if len(r.PostForm[k]) != 1 {
			oauthErr(w, 400, "invalid_request")
			return
		}
	}
	f := r.PostForm
	verifier, code := f.Get("code_verifier"), f.Get("code")
	if f.Get("grant_type") != "authorization_code" || f.Get("redirect_uri") != s.redirectURI || !pkcePattern.MatchString(verifier) || len(code) != 43 {
		oauthErr(w, 400, "invalid_grant")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	sum := sha256.Sum256([]byte(verifier))
	var id, nonce, scope string
	tx, err := s.db.Begin(ctx)
	if err != nil {
		oauthErr(w, 503, "temporarily_unavailable")
		return
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `UPDATE oauth_codes c SET consumed_at=now() WHERE code_hash=$1 AND client_id=$2 AND redirect_uri=$3 AND code_challenge=$4
 AND expires_at>now() AND consumed_at IS NULL
 AND EXISTS(SELECT 1 FROM oauth_consents a WHERE a.account_id=c.account_id AND a.client_id=c.client_id AND a.revoked_at IS NULL AND string_to_array(c.scope,' ') <@ string_to_array(a.scope,' '))
 RETURNING account_id,nonce,scope`, digest(code), oauthClient, s.redirectURI, base64.RawURLEncoding.EncodeToString(sum[:])).Scan(&id, &nonce, &scope)
	if err != nil {
		oauthErr(w, 400, "invalid_grant")
		return
	}
	c, err := readCurrentCard(ctx, s.identityDB, id)
	if err != nil {
		oauthErr(w, 503, "temporarily_unavailable")
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": s.origin, "sub": c.Sub, "aud": oauthClient, "iat": now, "exp": now + 300, "nonce": nonce}
	for _, v := range strings.Fields(scope) {
		if v == "profile" {
			if c.DisplayName != "" {
				claims["display_name"] = c.DisplayName
			}
			if strings.TrimSpace(c.Contact) != "" {
				claims["contact_alias"] = c.Contact
			}
		}
	}
	jwt, err := s.signJWT(claims)
	if err != nil || tx.Commit(ctx) != nil {
		oauthErr(w, 503, "temporarily_unavailable")
		return
	}
	write(w, 200, map[string]any{"token_type": "Bearer", "access_token": token(32), "expires_in": 300, "id_token": jwt})
}
func oauthErr(w http.ResponseWriter, status int, e string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": e})
}
func (s *server) listApps(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT client_id,scope,updated_at,revoked_at FROM oauth_consents WHERE account_id=$1 ORDER BY client_id`, id)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var client, scope string
		var updated time.Time
		var revoked *time.Time
		if rows.Scan(&client, &scope, &updated, &revoked) != nil {
			write(w, 500, nil)
			return
		}
		item := map[string]any{"client_id": client, "scopes": strings.Fields(scope), "last_authorized_at": updated.UTC()}
		if revoked != nil {
			item["revoked_at"] = revoked.UTC()
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		write(w, 503, nil)
		return
	}
	write(w, 200, map[string]any{"items": items, "next_cursor": nil})
}
func (s *server) revokeApp(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `UPDATE oauth_consents SET revoked_at=coalesce(revoked_at,now()) WHERE account_id=$1 AND client_id=$2`, id, oauthClient)
	if err == nil {
		_, err = tx.Exec(ctx, `DELETE FROM oauth_codes WHERE account_id=$1 AND client_id=$2 AND consumed_at IS NULL`, id, oauthClient)
	}
	if err != nil || tx.Commit(ctx) != nil {
		write(w, 503, nil)
		return
	}
	write(w, 200, map[string]bool{"ok": true})
}
func (s *server) signJWT(claims map[string]any) (string, error) {
	pub := s.signing.PublicKey
	sum := sha256.Sum256(x509.MarshalPKCS1PublicKey(&pub))
	kid := base64.RawURLEncoding.EncodeToString(sum[:8])
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	p, e := json.Marshal(claims)
	if e != nil {
		return "", e
	}
	data := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	d := sha256.Sum256([]byte(data))
	sig, e := rsa.SignPKCS1v15(rand.Reader, s.signing, crypto.SHA256, d[:])
	return data + "." + base64.RawURLEncoding.EncodeToString(sig), e
}
func (s *server) jwks(w http.ResponseWriter, r *http.Request) {
	pub := s.signing.PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	sum := sha256.Sum256(x509.MarshalPKCS1PublicKey(&pub))
	write(w, 200, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": base64.RawURLEncoding.EncodeToString(sum[:8]), "n": n, "e": e}}})
}
