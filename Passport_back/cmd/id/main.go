package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type server struct {
	db           *pgxpool.Pool
	identityDB   *pgxpool.Pool
	directoryDB  *pgxpool.Pool
	secret       []byte
	origin       string
	signing      *rsa.PrivateKey
	clientSecret string
	redirectURI  string
	pki          *pkiManager
	nativeWeb    *nativeWebTemplates
}

func token(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func main() {
	secretPath := env("ID_SECRET_FILE", "secrets/signing.key")
	if len(os.Args) == 2 && os.Args[1] == "--init-key" {
		if _, _, err := signingKey(secretPath); err != nil {
			log.Fatal(err)
		}
		log.Print("ID signing key ready")
		return
	}
	origin := env("ID_ISSUER", env("ID_ORIGIN", "http://127.0.0.1:18080"))
	allowInsecureHTTP := false
	switch os.Getenv("ID_ALLOW_INSECURE_HTTP") {
	case "", "0":
	case "1":
		allowInsecureHTTP = true
	default:
		log.Fatal("ID_ALLOW_INSECURE_HTTP must be 0 or 1")
	}
	u, err := parseIssuerOrigin(origin, allowInsecureHTTP)
	if err != nil {
		log.Fatal("invalid ID_ISSUER: ", err)
	}
	if u.Scheme == "https" || allowInsecureHTTP {
		for _, key := range []string{"ID_DATABASE_URL", "ID_IDENTITY_DATABASE_URL", "ID_DIRECTORY_DATABASE_URL"} {
			if os.Getenv(key) == "" {
				log.Fatalf("set %s for the competition profile", key)
			}
		}
	}
	clientSecret, redirectURI, e := configuredOAuth(allowInsecureHTTP)
	if e != nil {
		log.Fatal(e)
	}
	dsn := os.Getenv("ID_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://zenit_id_auth:dev-auth@127.0.0.1:55431/zenit_id?sslmode=disable"
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		log.Fatal("invalid auth database configuration")
	}
	cfg.MaxConns = 12
	db, e := pgxpool.NewWithConfig(context.Background(), cfg)
	if e != nil {
		log.Fatal("auth DB pool unavailable")
	}
	defer db.Close()
	identityDSN := env("ID_IDENTITY_DATABASE_URL", "postgres://zenit_id_identity:dev-identity@127.0.0.1:55431/zenit_id?sslmode=disable")
	directoryDSN := env("ID_DIRECTORY_DATABASE_URL", "postgres://zenit_id_directory_ro:dev-directory@127.0.0.1:55431/zenit_id?sslmode=disable")
	identityDB, e := openPool(identityDSN)
	if e != nil {
		log.Fatal("identity DB pool unavailable")
	}
	defer identityDB.Close()
	directoryDB, e := openPool(directoryDSN)
	if e != nil {
		log.Fatal("directory DB pool unavailable")
	}
	defer directoryDB.Close()
	priv, key, e := signingKey(secretPath)
	if e != nil {
		log.Fatal(e)
	}
	pki, e := loadPKIConfig(priv)
	if e != nil {
		log.Fatal(e)
	}
	nativeWeb, e := loadNativeWebTemplates(os.Getenv("ZENIT_ID_WEB_TEMPLATES"))
	if e != nil {
		log.Fatalf("cannot load local ID web templates: %v", e)
	}
	s := &server{db: db, identityDB: identityDB, directoryDB: directoryDB, secret: key, signing: priv,
		clientSecret: clientSecret, redirectURI: redirectURI, origin: origin, pki: pki, nativeWeb: nativeWeb}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) { write(w, 200, map[string]any{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /healthz", s.ready)
	mux.HandleFunc("GET /api/csrf", s.csrf)
	mux.HandleFunc("POST /api/accounts", s.register)
	mux.HandleFunc("POST /api/sessions", s.login)
	mux.HandleFunc("DELETE /api/sessions/current", s.logout)
	mux.HandleFunc("GET /api/me/sessions", s.listSessions)
	mux.HandleFunc("DELETE /api/me/sessions", s.revokeSessions)
	mux.HandleFunc("POST /api/me/password", s.changePassword)
	mux.HandleFunc("POST /api/me/recovery-codes/rotate", s.rotateRecovery)
	mux.HandleFunc("POST /api/recovery/consume", s.consumeRecovery)
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /me/card", s.cardPage)
	mux.HandleFunc("GET /directory", s.directoryPage)
	mux.HandleFunc("GET /requests", s.requestsPage)
	mux.HandleFunc("GET /register", s.loginPage)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /me", s.accountPage)
	mux.HandleFunc("GET /api/me/card", s.card)
	mux.HandleFunc("PATCH /api/me/card", s.updateCard)
	mux.HandleFunc("POST /api/me/card/reissue", s.reissue)
	mux.HandleFunc("GET /api/me/card/versions", s.versions)
	mux.HandleFunc("GET /api/me/card/versions/{id}", s.cardVersion)
	mux.HandleFunc("GET /api/directory", s.directory)
	mux.HandleFunc("GET /api/me/export", s.export)
	mux.HandleFunc("POST /api/me/presentations", s.createPresentation)
	mux.HandleFunc("GET /api/me/presentations", s.listPresentations)
	mux.HandleFunc("GET /api/presentations/{ref}", s.publicPresentation)
	mux.HandleFunc("POST /api/presentations/{ref}/revoke", s.revokePresentation)
	mux.HandleFunc("POST /api/verification-requests", s.createVerification)
	mux.HandleFunc("GET /api/verification-requests", s.listVerification)
	mux.HandleFunc("GET /api/verification-requests/{id}", s.verificationDetail)
	mux.HandleFunc("POST /api/presentations/{ref}/preview", s.previewPresentation)
	mux.HandleFunc("GET /api/me/apps", s.listApps)
	mux.HandleFunc("POST /api/me/apps/zenit-health/revoke", s.revokeApp)
	mux.HandleFunc("GET /api/verification-requests/{ref}/public", s.publicVerification)
	mux.HandleFunc("POST /api/verification-requests/{id}/decision", s.decideVerification)
	mux.HandleFunc("GET /oauth/authorize", s.oauthAuthorize)
	mux.HandleFunc("POST /oauth/authorize", s.oauthConsent)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	mux.HandleFunc("GET /api/pki/ca-chain", s.pkiChain)
	mux.HandleFunc("GET /api/pki/crl", s.pkiCRL)
	mux.HandleFunc("POST /api/pki/certificates", s.pkiIssue)
	mux.HandleFunc("GET /api/pki/certificates", s.pkiList)
	mux.HandleFunc("GET /api/pki/certificates/{serial}", s.pkiGet)
	mux.HandleFunc("POST /api/pki/certificates/{serial}/revoke", s.pkiRevoke)
	mux.HandleFunc("GET /me/certificates", s.pkiPage)
	publicHost := strings.ToLower(u.Host)
	trustedServiceHosts := strings.Split(env("ID_TRUSTED_SERVICE_HOSTS", ""), ",")
	for i := range trustedServiceHosts {
		trustedServiceHosts[i] = strings.TrimSpace(trustedServiceHosts[i])
	}
	appHandler := security(mux)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validRequestHost(r.Host, publicHost, trustedServiceHosts) {
			http.Error(w, "invalid host", http.StatusBadRequest)
			return
		}
		appHandler.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: env("ID_LISTEN", "127.0.0.1:18080"), Handler: concurrencyLimit(handler), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, MaxHeaderBytes: 16384, IdleTimeout: 60 * time.Second, WriteTimeout: 10 * time.Second}
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("ZENIT ID listening on %s", listener.Addr())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	select {
	case err := <-done:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
		return
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e := srv.Shutdown(ctx); e != nil {
		log.Printf("graceful shutdown failed: %v", e)
	}
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func openPool(dsn string) (*pgxpool.Pool, error) {
	c, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		return nil, e
	}
	c.MaxConns = 8
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		p, poolErr := pgxpool.NewWithConfig(context.Background(), c)
		if poolErr == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			poolErr = p.Ping(ctx)
			cancel()
			if poolErr == nil {
				return p, nil
			}
			p.Close()
		}
		lastErr = poolErr
		if attempt < 4 {
			time.Sleep(time.Duration(attempt+1) * 250 * time.Millisecond)
		}
	}
	return nil, lastErr
}
func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, c := context.WithTimeout(r.Context(), 2*time.Second)
	defer c()
	if e := s.db.Ping(ctx); e != nil {
		write(w, 503, map[string]any{"status": "unavailable"})
		return
	}
	if e := s.identityDB.Ping(ctx); e != nil {
		write(w, 503, map[string]any{"status": "unavailable"})
		return
	}
	if e := s.directoryDB.Ping(ctx); e != nil {
		write(w, 503, map[string]any{"status": "unavailable"})
		return
	}
	write(w, 200, map[string]any{"status": "ok"})
}
func (s *server) csrf(w http.ResponseWriter, r *http.Request) {
	t := s.csrfToken(token(32))
	s.setCookie(w, "csrf", t, 0)
	write(w, 200, map[string]string{"csrf_token": t})
}
func (s *server) csrfOK(w http.ResponseWriter, r *http.Request) bool {
	c, e := r.Cookie(s.cookieName("csrf"))
	submitted := r.Header.Get("X-CSRF-Token")
	if submitted == "" {
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if r.ParseForm() == nil {
			submitted = r.PostForm.Get("csrf_token")
		}
	}
	if e != nil || submitted == "" || c.Value != submitted || !s.validCSRF(submitted) {
		write(w, 403, map[string]string{"error": "csrf_failed"})
		return false
	}
	o := r.Header.Get("Origin")
	if o != s.origin {
		write(w, 403, map[string]string{"error": "origin_rejected"})
		return false
	}
	return true
}

var handlePattern = regexp.MustCompile("^[a-z0-9][a-z0-9_.@+-]{2,127}$")
var countryPattern = regexp.MustCompile("^[A-Z]{2}$")

const dummyPasswordHash = "$2a$10$C6UzMDM.H6dfI/f/IKcEe.ou7b.D7.i2IN3SIzx/2L9u/Tt88sVfO"

func normalizeHandle(value string) string { return strings.ToLower(strings.TrimSpace(value)) }
func validPassword(password string) bool  { return len(password) >= 12 && len(password) <= 72 }
func fieldLength(value string) bool {
	return utf8.RuneCountInString(value) <= 4096 && !strings.ContainsRune(value, 0)
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	var in struct {
		Handle   string `json:"handle"`
		Password string `json:"password"`
		Display  string `json:"display_name"`
		Country  string `json:"country"`
		Alias    string `json:"contact_alias"`
	}
	if decodeJSON(w, r, &in) != nil {
		write(w, 422, nil)
		return
	}
	in.Handle = normalizeHandle(in.Handle)
	if !handlePattern.MatchString(in.Handle) || !validPassword(in.Password) || !fieldLength(in.Display) || !fieldLength(in.Alias) || (in.Country != "" && !countryPattern.MatchString(in.Country)) {
		write(w, 422, nil)
		return
	}
	hash, err := bcryptHash(in.Password)
	if err != nil {
		write(w, 500, nil)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	id, sub, version := token(16), token(24), token(16)
	_, err = tx.Exec(ctx, `INSERT INTO accounts(id,email,password_hash,display_name) VALUES($1,$2,$3,$4)`, id, in.Handle, hash, in.Display)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			write(w, 409, nil)
			return
		}
		write(w, 500, nil)
		return
	}
	if _, err = tx.Exec(ctx, `INSERT INTO identities(account_id,sub) VALUES($1,$2)`, id, sub); err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO id_cards(account_id,sub,current_version) VALUES($1,$2,1)`, id, sub)
	}
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO id_card_versions(version_id,account_id,version_no,display_name,country,contact_alias) VALUES($1,$2,1,$3,NULLIF($4,'')::char(2),$5)`, version, id, in.Display, in.Country, in.Alias)
	}
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO id_directory(sub,account_id,display_name,country) VALUES($1,$2,$3,NULLIF($4,'')::char(2))`, sub, id, in.Display, in.Country)
	}
	if err != nil || tx.Commit(ctx) != nil {
		write(w, 500, nil)
		return
	}
	write(w, 201, map[string]string{"sub": sub, "handle": in.Handle})
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	var in struct {
		Handle   string `json:"handle"`
		Password string `json:"password"`
	}
	if decodeJSON(w, r, &in) != nil || !handlePattern.MatchString(normalizeHandle(in.Handle)) || in.Password == "" || len(in.Password) > 72 {
		write(w, 422, nil)
		return
	}
	ctx := r.Context()
	handle := normalizeHandle(in.Handle)
	var id, sub, hash string
	err := s.db.QueryRow(ctx, `SELECT a.id,i.sub,a.password_hash FROM accounts a JOIN identities i ON i.account_id=a.id WHERE a.email=$1`, handle).Scan(&id, &sub, &hash)
	if err != nil {
		hash = dummyPasswordHash
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil || err != nil {
		write(w, 401, map[string]string{"error": "invalid_credentials"})
		return
	}
	raw := token(32)
	exp := time.Now().UTC().Add(12 * time.Hour)
	tag, err := s.db.Exec(ctx, `INSERT INTO sessions(token_hash,account_id,session_ref,expires_at)
 SELECT $1,id,$2,$3 FROM (SELECT id FROM accounts WHERE id=$4 AND password_hash=$5 FOR UPDATE) a`, digest(raw), token(16), exp, id, hash)
	if err != nil {
		write(w, 500, nil)
		return
	}
	if tag.RowsAffected() != 1 {
		write(w, 401, nil)
		return
	}
	s.setCookie(w, "session", raw, int((12*time.Hour)/time.Second))
	write(w, 200, map[string]any{"sub": sub, "handle": handle, "session_expires_at": exp})
}
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	if _, ok := s.account(r); !ok {
		write(w, 401, nil)
		return
	}
	c, _ := r.Cookie(s.cookieName("session"))
	if _, err := s.db.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, digest(c.Value)); err != nil {
		write(w, 500, nil)
		return
	}
	s.setCookie(w, "session", "", -1)
	write(w, 200, map[string]bool{"ok": true})
}
func (s *server) home(w http.ResponseWriter, r *http.Request) {
	s.renderWorkspace(w, r, "home", view{Title: "Цифровое удостоверение ZENIT"})
}
func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if code >= 400 {
		label := map[int]string{400: "bad_request", 401: "missing_session", 403: "forbidden", 404: "not_found", 409: "conflict", 422: "invalid_input", 429: "rate_limited", 503: "unavailable"}[code]
		if label == "" {
			label = "internal_error"
		}
		switch value := v.(type) {
		case map[string]any:
			if key, ok := value["error"].(string); ok {
				label = key
			}
		case map[string]string:
			if key := value["error"]; key != "" {
				label = key
			}
		}
		v = map[string]any{"error": map[string]string{"code": label, "message": http.StatusText(code), "request_id": token(16)}}
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

type card struct {
	Sub         string    `json:"sub"`
	VersionID   string    `json:"version_id"`
	VersionNo   int       `json:"version_no"`
	DisplayName string    `json:"display_name"`
	Country     string    `json:"country"`
	BirthYear   int       `json:"date_of_birth_year"`
	Contact     string    `json:"contact_alias"`
	Address1    string    `json:"address_line1"`
	Address2    string    `json:"address_line2"`
	Note        string    `json:"private_note"`
	Created     time.Time `json:"created_at"`
}

func (s *server) account(r *http.Request) (string, bool) {
	c, e := r.Cookie(s.cookieName("session"))
	if e != nil {
		return "", false
	}
	x := sha256.Sum256([]byte(c.Value))
	var id string
	e = s.db.QueryRow(r.Context(), `SELECT account_id FROM sessions WHERE token_hash=$1 AND expires_at>now()`, base64.RawStdEncoding.EncodeToString(x[:])).Scan(&id)
	return id, e == nil
}
func (s *server) card(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]any{"error": "missing_session"})
		return
	}
	c, e := s.getCard(r.Context(), id, "", false)
	if e != nil {
		write(w, 404, map[string]any{"error": "not_found"})
		return
	}
	write(w, 200, c)
}
func (s *server) getCard(ctx context.Context, id, version string, exact bool) (card, error) {
	var c card
	q := `SELECT ic.sub,v.version_id,v.version_no,v.display_name,coalesce(v.country::text,''),coalesce(v.date_of_birth_year,0),v.contact_alias,v.address_line1,v.address_line2,v.private_note,v.created_at FROM id_cards ic JOIN id_card_versions v ON v.account_id=ic.account_id AND v.version_no=ic.current_version WHERE ic.account_id=$1`
	args := []any{id}
	if exact {
		q = `SELECT ic.sub,v.version_id,v.version_no,v.display_name,coalesce(v.country::text,''),coalesce(v.date_of_birth_year,0),v.contact_alias,v.address_line1,v.address_line2,v.private_note,v.created_at FROM id_cards ic JOIN id_card_versions v ON v.account_id=ic.account_id WHERE ic.account_id=$1 AND v.version_id=$2`
		args = append(args, version)
	}
	e := s.identityDB.QueryRow(ctx, q, args...).Scan(&c.Sub, &c.VersionID, &c.VersionNo, &c.DisplayName, &c.Country, &c.BirthYear, &c.Contact, &c.Address1, &c.Address2, &c.Note, &c.Created)
	return c, e
}
func (s *server) updateCard(w http.ResponseWriter, r *http.Request) {
	s.writeCard(w, r, false)
}
func (s *server) reissue(w http.ResponseWriter, r *http.Request) {
	s.writeCard(w, r, true)
}
func (s *server) writeCard(w http.ResponseWriter, r *http.Request, reissue bool) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]any{"error": "missing_session"})
		return
	}
	var in struct {
		Expected int     `json:"expected_version"`
		Display  *string `json:"display_name"`
		Country  *string `json:"country"`
		Birth    *int    `json:"date_of_birth_year"`
		Contact  *string `json:"contact_alias"`
		A1       *string `json:"address_line1"`
		A2       *string `json:"address_line2"`
		Note     *string `json:"private_note"`
	}
	if reissue {
		var req struct {
			Expected int `json:"expected_version"`
		}
		if decodeJSON(w, r, &req) != nil {
			write(w, 422, nil)
			return
		}
		in.Expected = req.Expected
	} else if decodeJSON(w, r, &in) != nil {
		write(w, 422, nil)
		return
	}
	for _, v := range []*string{in.Display, in.Contact, in.A1, in.A2, in.Note} {
		if v != nil && !fieldLength(*v) {
			write(w, 422, nil)
			return
		}
	}
	if in.Expected < 1 || (in.Country != nil && !countryPattern.MatchString(*in.Country)) || (in.Birth != nil && (*in.Birth < 1900 || *in.Birth > time.Now().Year())) {
		write(w, 422, map[string]any{"error": "invalid_input"})
		return
	}
	tx, e := s.identityDB.Begin(r.Context())
	if e != nil {
		write(w, 500, nil)
		return
	}
	defer tx.Rollback(r.Context())
	var locked string
	e = tx.QueryRow(r.Context(), `SELECT account_id FROM id_cards WHERE account_id=$1 FOR UPDATE`, id).Scan(&locked)
	if e != nil {
		writeDBError(w, e)
		return
	}
	c, e := readCurrentCard(r.Context(), tx, id)
	if e != nil {
		writeDBError(w, e)
		return
	}
	if in.Expected != c.VersionNo {
		write(w, 409, map[string]any{"error": "version_conflict"})
		return
	}
	set(&c.DisplayName, in.Display)
	set(&c.Country, in.Country)
	if in.Birth != nil {
		c.BirthYear = *in.Birth
	}
	set(&c.Contact, in.Contact)
	set(&c.Address1, in.A1)
	set(&c.Address2, in.A2)
	set(&c.Note, in.Note)
	c.VersionNo++
	c.VersionID = token(16)
	e = tx.QueryRow(r.Context(), `INSERT INTO id_card_versions(version_id,account_id,version_no,display_name,country,date_of_birth_year,contact_alias,address_line1,address_line2,private_note) VALUES($1,$2,$3,$4,nullif($5,'')::char(2),nullif($6,0),$7,$8,$9,$10) RETURNING created_at`, c.VersionID, id, c.VersionNo, c.DisplayName, c.Country, c.BirthYear, c.Contact, c.Address1, c.Address2, c.Note).Scan(&c.Created)
	if e == nil {
		_, e = tx.Exec(r.Context(), `UPDATE id_cards SET current_version=$2 WHERE account_id=$1`, id, c.VersionNo)
	}
	if e == nil {
		_, e = tx.Exec(r.Context(), `UPDATE id_directory SET display_name=$2,country=nullif($3,'')::char(2),updated_at=now() WHERE account_id=$1`, id, c.DisplayName, c.Country)
	}
	if e == nil {
		_, e = tx.Exec(r.Context(), `INSERT INTO audit_events(actor_id,action) VALUES($1,'card.update')`, id)
	}
	if e == nil {
		e = tx.Commit(r.Context())
	}
	if e != nil {
		write(w, 500, map[string]any{"error": "internal_error"})
		return
	}
	status := 200
	if reissue {
		status = 201
	}
	write(w, status, c)
}
func set(dst *string, src *string) {
	if src != nil {
		*dst = *src
	}
}
func (s *server) cardVersion(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]any{"error": "missing_session"})
		return
	}
	c, e := s.getCard(r.Context(), id, r.PathValue("id"), true)
	if e != nil {
		write(w, 404, map[string]any{"error": "not_found"})
		return
	}
	write(w, 200, c)
}

func pageQuery(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	limit, offset := 25, 0
	var err error
	if v := r.URL.Query().Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
	}
	if err != nil || limit < 1 || limit > 50 {
		write(w, 422, nil)
		return 0, 0, false
	}
	if v := r.URL.Query().Get("cursor"); v != "" {
		b, e := base64.RawURLEncoding.DecodeString(v)
		offset, err = strconv.Atoi(string(b))
		if e != nil || err != nil || offset < 1 || offset > 10000 {
			write(w, 422, nil)
			return 0, 0, false
		}
	}
	return limit, offset, true
}
func writePage[T any](w http.ResponseWriter, items []T, limit, offset int) {
	var next any
	if len(items) > limit {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + limit)))
		items = items[:limit]
	}
	write(w, 200, map[string]any{"items": items, "next_cursor": next})
}
func cardHistorySearch(accountID, q string, limit, offset int) (string, []any) {
	query := `SELECT version_id,version_no,created_at,coalesce(address_line2,'')
 FROM id_card_versions WHERE account_id=$1
 AND concat_ws(' ',display_name,country,contact_alias,address_line1,address_line2,private_note) ILIKE '%` + q + `%'
	ORDER BY version_no DESC LIMIT $2 OFFSET $3`
	return query, []any{accountID, limit + 1, offset}
}

func (s *server) versions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	limit, offset, ok := pageQuery(w, r)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if !utf8.ValidString(q) || utf8.RuneCountInString(q) > 2048 {
		write(w, 422, nil)
		return
	}
	query, args := cardHistorySearch(id, q, limit, offset)
	ctx, cancel := context.WithTimeout(r.Context(), 750*time.Millisecond)
	defer cancel()
	tx, err := s.identityDB.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL ROLE zenit_id_history`); err == nil {
		_, err = tx.Exec(ctx, `SET LOCAL statement_timeout='750ms'`)
	}
	if err != nil {
		write(w, 503, nil)
		return
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		write(w, 503, nil)
		return
	}
	items := []map[string]any{}
	for rows.Next() {
		var versionID string
		var versionNo int
		var created time.Time
		var address string
		if err = rows.Scan(&versionID, &versionNo, &created, &address); err != nil {
			rows.Close()
			write(w, 500, nil)
			return
		}
		item := map[string]any{"version_id": versionID, "version_no": versionNo, "created_at": created.UTC()}
		if address != "" {
			item["changed_fields_preview"] = []string{"address_line2=" + address}
		}
		items = append(items, item)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil || tx.Commit(ctx) != nil {
		write(w, 503, nil)
		return
	}
	writePage(w, items, limit, offset)
}
func (s *server) directory(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	country := strings.ToUpper(r.URL.Query().Get("country"))
	sort := r.URL.Query().Get("sort")
	if len(q) > 256 || (country != "" && !countryPattern.MatchString(country)) || (sort != "" && sort != "name" && sort != "country" && sort != "subject") {
		write(w, 422, nil)
		return
	}
	limit, offset, ok := pageQuery(w, r)
	if !ok {
		return
	}
	rows, err := s.directoryDB.Query(r.Context(), `SELECT sub,display_name,coalesce(country::text,'') FROM id_directory
 WHERE ($1='' OR country::text=$1) AND ($2='' OR sub=$2 OR strpos(lower(display_name),lower($2))>0)
 ORDER BY CASE WHEN $3='country' THEN country END,CASE WHEN $3<>'subject' THEN lower(display_name) END,sub LIMIT $4 OFFSET $5`, country, q, sort, limit+1, offset)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer rows.Close()
	items := []map[string]string{}
	for rows.Next() {
		var sub, name, c string
		if err = rows.Scan(&sub, &name, &c); err != nil {
			write(w, 500, nil)
			return
		}
		item := map[string]string{"sub": sub, "display_name": name}
		if c != "" {
			item["country"] = c
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		write(w, 503, nil)
		return
	}
	writePage(w, items, limit, offset)
}
func (s *server) export(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var sub string
	var versions, requests, presentations json.RawMessage
	err := s.identityDB.QueryRow(r.Context(), `SELECT c.sub,
 (SELECT coalesce(jsonb_agg(v),'[]') FROM (SELECT version_id,version_no,display_name,country,date_of_birth_year,contact_alias,address_line1,address_line2,private_note,created_at FROM id_card_versions WHERE account_id=c.account_id ORDER BY version_no DESC LIMIT 50) v),
 (SELECT coalesce(jsonb_agg(v),'[]') FROM (SELECT request_ref,state,requested_fields,private_context,purpose FROM verification_requests WHERE requester_account=c.account_id OR target_account=c.account_id ORDER BY created_at DESC LIMIT 50) v),
 (SELECT coalesce(jsonb_agg(v),'[]') FROM (SELECT presentation_ref,kind,status,version_no,snapshot,recipient_sub,expires_at FROM presentations WHERE owner_account=c.account_id ORDER BY created_at DESC LIMIT 50) v)
 FROM id_cards c WHERE c.account_id=$1`, id).Scan(&sub, &versions, &requests, &presentations)
	if err != nil {
		write(w, 503, nil)
		return
	}
	write(w, 200, map[string]any{"sub": sub, "versions": versions, "requests": requests, "presentations": presentations})
}
