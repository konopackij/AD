package main

import (
	"crypto/sha256"
	"encoding/base64"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"time"
)

func (s *server) listSessions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]any{"error": "missing_session"})
		return
	}
	cur := ""
	if c, e := r.Cookie(s.cookieName("session")); e == nil {
		x := sha256.Sum256([]byte(c.Value))
		_ = s.db.QueryRow(r.Context(), `SELECT session_ref FROM sessions WHERE token_hash=$1`, base64.RawStdEncoding.EncodeToString(x[:])).Scan(&cur)
	}
	rows, e := s.db.Query(r.Context(), `SELECT session_ref,created_at,expires_at FROM sessions WHERE account_id=$1 AND expires_at>now() ORDER BY created_at DESC LIMIT 50`, id)
	if e != nil {
		write(w, 500, nil)
		return
	}
	defer rows.Close()
	a := []any{}
	for rows.Next() {
		var ref string
		var created, exp time.Time
		if rows.Scan(&ref, &created, &exp) == nil {
			a = append(a, map[string]any{"session_ref": ref, "created_at": created, "expires_at": exp, "current": ref == cur})
		}
	}
	write(w, 200, map[string]any{"items": a, "next_cursor": nil})
}
func (s *server) revokeSessions(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var in struct {
		Ref string `json:"session_ref"`
		All bool   `json:"all"`
	}
	if decodeJSON(w, r, &in) != nil || (in.Ref != "") == in.All || len(in.Ref) > 128 {
		write(w, 422, nil)
		return
	}
	if in.All {
		_, e := s.db.Exec(r.Context(), `DELETE FROM sessions WHERE account_id=$1`, id)
		if e != nil {
			write(w, 500, nil)
			return
		}
		s.setCookie(w, "session", "", -1)
		write(w, 200, map[string]bool{"ok": true})
		return
	}
	tag, e := s.db.Exec(r.Context(), `DELETE FROM sessions WHERE account_id=$1 AND session_ref=$2`, id, in.Ref)
	if e != nil || tag.RowsAffected() == 0 {
		write(w, 404, map[string]any{"error": "not_found"})
		return
	}
	write(w, 200, map[string]bool{"ok": true})
}
func (s *server) changePassword(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if decodeJSON(w, r, &in) != nil || !validPassword(in.New) {
		write(w, 422, nil)
		return
	}
	var old string
	if s.db.QueryRow(r.Context(), `SELECT password_hash FROM accounts WHERE id=$1`, id).Scan(&old) != nil || bcryptCheck(old, in.Current) != nil {
		write(w, 401, map[string]any{"error": "invalid_credentials"})
		return
	}
	hashed, e := bcryptHash(in.New)
	if e != nil {
		write(w, 500, nil)
		return
	}
	ctx := r.Context()
	tx, e := s.db.Begin(ctx)
	if e != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, `UPDATE accounts SET password_hash=$2 WHERE id=$1 AND password_hash=$3`, id, hashed, old)
	if e != nil {
		write(w, 500, nil)
		return
	}
	if tag.RowsAffected() != 1 {
		write(w, 409, nil)
		return
	}
	c, e := r.Cookie(s.cookieName("session"))
	if e != nil {
		write(w, 401, nil)
		return
	}
	if _, e = tx.Exec(ctx, `DELETE FROM sessions WHERE account_id=$1 AND token_hash<>$2`, id, digest(c.Value)); e != nil || tx.Commit(ctx) != nil {
		write(w, 500, nil)
		return
	}
	write(w, 200, map[string]bool{"ok": true})
}
func (s *server) rotateRecovery(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if decodeJSON(w, r, &in) != nil {
		write(w, 422, nil)
		return
	}
	var ph string
	if s.db.QueryRow(r.Context(), `SELECT password_hash FROM accounts WHERE id=$1`, id).Scan(&ph) != nil || bcryptCheck(ph, in.Password) != nil {
		write(w, 401, nil)
		return
	}
	tx, e := s.db.Begin(r.Context())
	if e != nil {
		write(w, 500, nil)
		return
	}
	defer tx.Rollback(r.Context())
	var locked string
	if e = tx.QueryRow(r.Context(), `SELECT password_hash FROM accounts WHERE id=$1 FOR UPDATE`, id).Scan(&locked); e != nil || locked != ph {
		write(w, 409, nil)
		return
	}
	if _, e = tx.Exec(r.Context(), `DELETE FROM recovery_codes WHERE account_id=$1`, id); e != nil {
		write(w, 500, nil)
		return
	}
	codes := make([]string, 8)
	for i := range codes {
		codes[i] = token(12)
		sum := sha256.Sum256([]byte(codes[i]))
		if _, e = tx.Exec(r.Context(), `INSERT INTO recovery_codes(account_id,code_hash) VALUES($1,$2)`, id, base64.RawStdEncoding.EncodeToString(sum[:])); e != nil {
			write(w, 500, nil)
			return
		}
	}
	if e = tx.Commit(r.Context()); e != nil {
		write(w, 500, nil)
		return
	}
	write(w, 200, map[string]any{"codes": codes})
}
func (s *server) consumeRecovery(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	var in struct {
		Code string `json:"recovery_code"`
		New  string `json:"new_password"`
	}
	if decodeJSON(w, r, &in) != nil || !validPassword(in.New) {
		write(w, 422, nil)
		return
	}
	hash := digest(in.Code)
	if len(in.Code) != 16 {
		write(w, 401, map[string]string{"error": "invalid_recovery_code"})
		return
	}
	ctx := r.Context()
	var id string
	if e := s.db.QueryRow(ctx, `SELECT account_id FROM recovery_codes WHERE code_hash=$1 AND consumed_at IS NULL`, hash).Scan(&id); e != nil {
		write(w, 401, map[string]string{"error": "invalid_recovery_code"})
		return
	}
	ph, e := bcryptHash(in.New)
	if e != nil {
		write(w, 500, nil)
		return
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	var locked string
	if e = tx.QueryRow(ctx, `SELECT id FROM accounts WHERE id=$1 FOR UPDATE`, id).Scan(&locked); e != nil {
		write(w, 503, nil)
		return
	}
	tag, e := tx.Exec(ctx, `UPDATE recovery_codes SET consumed_at=now() WHERE account_id=$1 AND code_hash=$2 AND consumed_at IS NULL`, id, hash)
	if e != nil {
		write(w, 500, nil)
		return
	}
	if tag.RowsAffected() != 1 {
		write(w, 401, map[string]string{"error": "invalid_recovery_code"})
		return
	}
	if _, e = tx.Exec(r.Context(), `UPDATE accounts SET password_hash=$2 WHERE id=$1`, id, ph); e != nil {
		write(w, 500, nil)
		return
	}
	if _, e = tx.Exec(r.Context(), `DELETE FROM sessions WHERE account_id=$1`, id); e != nil {
		write(w, 500, nil)
		return
	}
	if e = tx.Commit(r.Context()); e != nil {
		write(w, 500, nil)
		return
	}
	write(w, 200, map[string]bool{"ok": true})
}
func bcryptCheck(hash, password string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}
func bcryptHash(p string) (string, error) {
	b, e := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
	return string(b), e
}
