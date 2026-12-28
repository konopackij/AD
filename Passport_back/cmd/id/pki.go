package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/x509/pkix"
	"github.com/jackc/pgx/v5"
)

const pkiBodyLimit = 32768

var pkiTeamPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

type pkiManager struct {
	team    string
	root    *x509.Certificate
	issuer  *x509.Certificate
	key     crypto.Signer
	leafTTL time.Duration
	crlTTL  time.Duration
	rateMu  sync.Mutex
	rates   map[string][]time.Time
}

func loadPKIConfig(oauth *rsa.PrivateKey) (*pkiManager, error) {
	team := strings.TrimSpace(os.Getenv("ID_PKI_TEAM_ID"))
	rootPath, issuerPath, keyPath := os.Getenv("ID_PKI_ROOT_CERT_FILE"), os.Getenv("ID_PKI_ISSUING_CERT_FILE"), os.Getenv("ID_PKI_ISSUING_KEY_FILE")
	if team == "" && rootPath == "" && issuerPath == "" && keyPath == "" {
		if os.Getenv("ID_PKI_REQUIRED") == "1" {
			return nil, errors.New("ID_PKI_REQUIRED is set but team PKI profile is missing")
		}
		return nil, nil
	}
	if team == "" || !pkiTeamPattern.MatchString(team) || rootPath == "" || issuerPath == "" || keyPath == "" {
		return nil, errors.New("incomplete ID PKI team profile")
	}
	root, err := readCertificate(rootPath)
	if err != nil {
		return nil, errors.New("ID PKI root certificate unavailable")
	}
	issuer, err := readCertificate(issuerPath)
	if err != nil {
		return nil, errors.New("ID PKI issuing certificate unavailable")
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, errors.New("ID PKI issuing key unavailable")
	}
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		return nil, errors.New("invalid ID PKI issuing key encoding")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid ID PKI issuing key")
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("ID PKI issuing key must implement crypto.Signer")
	}
	if !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != (x509.KeyUsageCertSign|x509.KeyUsageCRLSign) || root.CheckSignatureFrom(root) != nil {
		return nil, errors.New("invalid ID PKI root trust anchor")
	}
	now := time.Now()
	if now.Before(root.NotBefore) || !now.Before(root.NotAfter) || now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) {
		return nil, errors.New("ID PKI CA certificate outside validity")
	}
	if !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != (x509.KeyUsageCertSign|x509.KeyUsageCRLSign) || issuer.MaxPathLen != 0 || !issuer.MaxPathLenZero {
		return nil, errors.New("invalid ID PKI issuing CA profile")
	}
	if !publicKeysEqual(issuer.PublicKey, key.Public()) {
		return nil, errors.New("ID PKI issuing key does not match certificate")
	}
	if issuer.CheckSignatureFrom(root) != nil {
		return nil, errors.New("ID PKI issuing certificate is not signed by configured root")
	}
	
	
	
	
	if root.Subject.CommonName != "ZENIT ID Root "+team || issuer.Subject.CommonName != "ZENIT ID Issuing "+team {
		return nil, errors.New("ID PKI CA certificates do not match configured team profile")
	}
	if publicKeysEqual(key.Public(), &oauth.PublicKey) {
		return nil, errors.New("OAuth and PKI signing keys must be distinct")
	}
	leafDays := 90
	if raw := os.Getenv("ID_PKI_LEAF_TTL_DAYS"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < 1 || n > 365 {
			return nil, errors.New("ID_PKI_LEAF_TTL_DAYS must be between 1 and 365")
		}
		leafDays = n
	}
	return &pkiManager{team: team, root: root, issuer: issuer, key: key, leafTTL: time.Duration(leafDays) * 24 * time.Hour, crlTTL: 24 * time.Hour, rates: map[string][]time.Time{}}, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return nil, errors.New("certificate PEM required")
	}
	return x509.ParseCertificate(p.Bytes)
}
func publicKeysEqual(a, b any) bool {
	x, e1 := x509.MarshalPKIXPublicKey(a)
	y, e2 := x509.MarshalPKIXPublicKey(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}
func (p *pkiManager) allow(account string) bool {
	now := time.Now()
	p.rateMu.Lock()
	defer p.rateMu.Unlock()
	old := p.rates[account]
	keep := old[:0]
	for _, t := range old {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 5 {
		p.rates[account] = keep
		return false
	}
	if len(p.rates) > 10000 {
		for key, times := range p.rates {
			active := false
			for _, stamp := range times {
				if now.Sub(stamp) < time.Minute {
					active = true
					break
				}
			}
			if !active {
				delete(p.rates, key)
			}
		}
	}
	p.rates[account] = append(keep, now)
	return true
}
func (s *server) pkiReady(w http.ResponseWriter) bool {
	if s.pki == nil {
		write(w, 503, map[string]string{"error": "pki_unavailable"})
		return false
	}
	return true
}
func (s *server) pkiChain(w http.ResponseWriter, r *http.Request) {
	if !s.pkiReady(w) {
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.pki.issuer.Raw}))
	_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.pki.root.Raw}))
}
func (s *server) pkiCRL(w http.ResponseWriter, r *http.Request) {
	if !s.pkiReady(w) {
		return
	}
	der, e := s.createCRL(r.Context())
	if e != nil {
		write(w, 503, map[string]string{"error": "crl_unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(der)
}

type issueRequest struct {
	CSR            string `json:"csr_pem"`
	IdempotencyKey string `json:"idempotency_key"`
}
type certResponse struct {
	Serial      string    `json:"serial"`
	Certificate string    `json:"certificate_pem"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Revoked     bool      `json:"revoked"`
}

func (s *server) pkiIssue(w http.ResponseWriter, r *http.Request) {
	if !s.pkiReady(w) {
		return
	}
	if !s.csrfOK(w, r) {
		return
	}
	account, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]string{"error": "missing_session"})
		return
	}
	if !s.pki.allow(account) {
		write(w, 429, map[string]string{"error": "rate_limited"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pkiBodyLimit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var in issueRequest
	if dec.Decode(&in) != nil || strings.TrimSpace(in.IdempotencyKey) == "" || len(in.IdempotencyKey) > 128 {
		write(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		write(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	block, _ := pem.Decode([]byte(in.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		write(w, 400, map[string]string{"error": "invalid_csr"})
		return
	}
	csr, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil || csr.CheckSignature() != nil || !pkiPublicKeyAllowed(csr.PublicKey) {
		write(w, 400, map[string]string{"error": "invalid_csr"})
		return
	}
	var sub string
	if e = s.identityDB.QueryRow(r.Context(), `SELECT sub FROM id_cards WHERE account_id=$1`, account).Scan(&sub); e != nil {
		write(w, 403, map[string]string{"error": "identity_required"})
		return
	}
	csrHash := sha256.Sum256(block.Bytes)
	cert, serial, e := s.issueLeaf(r.Context(), account, sub, in.IdempotencyKey, hex.EncodeToString(csrHash[:]), csr.PublicKey)
	if e != nil {
		if errors.Is(e, errIdempotencyConflict) {
			write(w, 409, map[string]string{"error": "idempotency_conflict"})
		} else {
			write(w, 503, map[string]string{"error": "issuance_unavailable"})
		}
		return
	}
	write(w, 201, certResponse{Serial: serial, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), Issuer: s.pki.issuer.Subject.String(), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter})
}

var errIdempotencyConflict = errors.New("idempotency key conflict")

func pkiPublicKeyAllowed(v any) bool {
	switch k := v.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096
	case *ecdsa.PublicKey:
		return k.Curve == ellipticP256() || k.Curve == ellipticP384()
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	}
	return false
}


func ellipticP256() elliptic.Curve { return elliptic.P256() }
func ellipticP384() elliptic.Curve { return elliptic.P384() }
func (s *server) issueLeaf(ctx context.Context, account, sub, idempotency, csrHash string, pub any) (*x509.Certificate, string, error) {
	var oldPEM, oldHash, team string
	var oldSerial string
	err := s.identityDB.QueryRow(ctx, `SELECT serial,certificate_pem,csr_sha256,team_id FROM pki_certificates WHERE team_id=$1 AND account_id=$2 AND idempotency_key=$3`, s.pki.team, account, idempotency).Scan(&oldSerial, &oldPEM, &oldHash, &team)
	if err == nil {
		if oldHash != csrHash || team != s.pki.team {
			return nil, "", errIdempotencyConflict
		}
		c, e := parseStoredCert(oldPEM)
		return c, oldSerial, e
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ZENIT ID " + sub}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(s.pki.leafTTL), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: false, URIs: []*url.URL{{Scheme: "urn", Opaque: "zenit:team:" + s.pki.team + ":subject:" + sub}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.pki.issuer, pub, s.pki.key)
	if err != nil {
		return nil, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	serialText := serial.Text(16)
	_, err = s.identityDB.Exec(ctx, `INSERT INTO pki_certificates(team_id,account_id,serial,idempotency_key,csr_sha256,certificate_pem,issuer,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`, s.pki.team, account, serialText, idempotency, csrHash, certPEM, s.pki.issuer.Subject.String(), cert.NotBefore, cert.NotAfter)
	if err != nil {
		return nil, "", err
	}
	err = s.identityDB.QueryRow(ctx, `SELECT serial,certificate_pem,csr_sha256,team_id FROM pki_certificates WHERE team_id=$1 AND account_id=$2 AND idempotency_key=$3`, s.pki.team, account, idempotency).Scan(&oldSerial, &oldPEM, &oldHash, &team)
	if err != nil {
		return nil, "", err
	}
	if oldHash != csrHash || team != s.pki.team {
		return nil, "", errIdempotencyConflict
	}
	stored, err := parseStoredCert(oldPEM)
	return stored, oldSerial, err
}
func parseStoredCert(text string) (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(text))
	if b == nil {
		return nil, errors.New("stored certificate invalid")
	}
	return x509.ParseCertificate(b.Bytes)
}
func randomSerial() (*big.Int, error) {
	b := make([]byte, 20)
	if _, e := rand.Read(b); e != nil {
		return nil, e
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b)
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func (s *server) pkiList(w http.ResponseWriter, r *http.Request) {
	if !s.pkiReady(w) {
		return
	}
	account, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]string{"error": "missing_session"})
		return
	}
	rows, e := s.identityDB.Query(r.Context(), `SELECT serial,issuer,not_before,not_after,revoked_at IS NOT NULL,csr_sha256 FROM pki_certificates WHERE account_id=$1 AND team_id=$2 ORDER BY created_at DESC LIMIT 100`, account, s.pki.team)
	if e != nil {
		write(w, 503, nil)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var serial, issuer, csrHash string
		var nb, na time.Time
		var revoked bool
		if rows.Scan(&serial, &issuer, &nb, &na, &revoked, &csrHash) != nil {
			write(w, 503, nil)
			return
		}
		out = append(out, map[string]any{"serial": serial, "csr_sha256": csrHash, "issuer": issuer, "not_before": nb, "not_after": na, "revoked": revoked})
	}
	if rows.Err() != nil {
		write(w, 503, nil)
		return
	}
	write(w, 200, map[string]any{"items": out})
}
func (s *server) pkiGet(w http.ResponseWriter, r *http.Request) {
	if !s.pkiReady(w) {
		return
	}
	account, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]string{"error": "missing_session"})
		return
	}
	var resp certResponse
	var revoked *time.Time
	err := s.identityDB.QueryRow(r.Context(), `SELECT serial,certificate_pem,issuer,not_before,not_after,revoked_at FROM pki_certificates WHERE serial=$1 AND account_id=$2 AND team_id=$3`, strings.ToLower(r.PathValue("serial")), account, s.pki.team).Scan(&resp.Serial, &resp.Certificate, &resp.Issuer, &resp.NotBefore, &resp.NotAfter, &revoked)
	if err != nil {
		write(w, 404, map[string]string{"error": "not_found"})
		return
	}
	resp.Revoked = revoked != nil
	write(w, 200, resp)
}
func (s *server) pkiRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.pkiReady(w) {
		return
	}
	if !s.csrfOK(w, r) {
		return
	}
	account, ok := s.account(r)
	if !ok {
		write(w, 401, map[string]string{"error": "missing_session"})
		return
	}
	if !s.pki.allow(account) {
		write(w, 429, map[string]string{"error": "rate_limited"})
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		write(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		write(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	reason := in.Reason
	if reason == "" {
		reason = "unspecified"
	}
	if reason != "unspecified" && reason != "key_compromise" && reason != "cessation_of_operation" {
		write(w, 400, map[string]string{"error": "invalid_reason"})
		return
	}
	tag := 0 
	if reason == "key_compromise" {
		tag = 1 
	}
	if reason == "cessation_of_operation" {
		tag = 5 
	}
	cmd, e := s.identityDB.Exec(r.Context(), `UPDATE pki_certificates SET revoked_at=coalesce(revoked_at,now()),revoke_reason=coalesce(revoke_reason,$1) WHERE serial=$2 AND account_id=$3 AND team_id=$4`, tag, strings.ToLower(r.PathValue("serial")), account, s.pki.team)
	if e != nil || cmd.RowsAffected() == 0 {
		write(w, 404, map[string]string{"error": "not_found"})
		return
	}
	write(w, 200, map[string]string{"status": "revoked"})
}

func (s *server) createCRL(ctx context.Context) ([]byte, error) {
	rows, e := s.identityDB.Query(ctx, `SELECT serial,revoked_at,revoke_reason FROM pki_certificates WHERE team_id=$1 AND revoked_at IS NOT NULL ORDER BY serial`, s.pki.team)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	entries := []x509.RevocationListEntry{}
	for rows.Next() {
		var serial string
		var at time.Time
		var reason int
		if e = rows.Scan(&serial, &at, &reason); e != nil {
			return nil, e
		}
		n, ok := new(big.Int).SetString(serial, 16)
		if !ok {
			return nil, errors.New("invalid stored serial")
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: at, ReasonCode: reason})
	}
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	var number int64
	if e = s.identityDB.QueryRow(ctx, `SELECT nextval('pki_crl_number_seq')`).Scan(&number); e != nil {
		return nil, e
	}
	now := time.Now().UTC().Truncate(time.Second)
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(s.pki.crlTTL), RevokedCertificateEntries: entries}, s.pki.issuer, s.pki.key)
}

func verifyCRL(root, issuer *x509.Certificate, crlDER []byte, serial *big.Int, now time.Time) error {
	list, e := x509.ParseRevocationList(crlDER)
	if e != nil {
		return e
	}
	if e = list.CheckSignatureFrom(issuer); e != nil {
		return e
	}
	if !bytes.Equal(list.RawIssuer, issuer.RawSubject) || list.Number == nil || list.Number.Sign() <= 0 {
		return errors.New("CRL issuer or number invalid")
	}
	if issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("issuer lacks cRLSign")
	}
	if now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		return errors.New("CRL outside validity")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, e = issuer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); e != nil {
		return e
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			return errors.New("certificate revoked")
		}
	}
	for _, entry := range list.RevokedCertificates {
		if entry.SerialNumber.Cmp(serial) == 0 {
			return errors.New("certificate revoked")
		}
	}
	return nil
}

func (s *server) pkiPage(w http.ResponseWriter, r *http.Request) {
	if !s.pageOwner(w, r) {
		return
	}
	s.renderWorkspace(w, r, "certificates", view{Title: "Мои сертификаты", Actions: []action{
		operation("Зарегистрировать CSR и выпустить клиентский сертификат", "POST", "/api/pki/certificates", input("idempotency_key", "Ключ идемпотентности", "text"), input("csr_pem", "Подписанный CSR в PEM", "textarea")),
		operation("Мои сертификаты и статусы отзыва", "GET", "/api/pki/certificates"),
		operation("Отозвать мой сертификат", "POST", "/api/pki/certificates/{serial}/revoke", input("serial", "Серийный номер в hex", "text"), input("reason", "Причина", "revoke_reason")),
	}})
}


func (p *pkiManager) VerifyCertificate(certPEM, crlDER []byte, now time.Time) error {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return errors.New("invalid certificate PEM")
	}
	c, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		return e
	}
	if !bytes.Equal(c.RawIssuer, p.issuer.RawSubject) || c.CheckSignatureFrom(p.issuer) != nil {
		return errors.New("certificate not issued by configured CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.root)
	inter := x509.NewCertPool()
	inter.AddCert(p.issuer)
	if _, e = c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return e
	}
	if c.IsCA || !c.NotBefore.Before(now) || !now.Before(c.NotAfter) {
		return errors.New("certificate outside valid purpose/time")
	}
	if len(c.URIs) != 1 || !strings.HasPrefix(c.URIs[0].Opaque, "zenit:team:"+p.team+":subject:") {
		return errors.New("foreign certificate")
	}
	return verifyCRL(p.root, p.issuer, crlDER, c.SerialNumber, now)
}

func writePEMCert(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}
