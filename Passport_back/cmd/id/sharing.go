package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type shareInput struct {
	Kind      string   `json:"kind"`
	Version   string   `json:"card_version_id"`
	Fields    []string `json:"allowed_fields"`
	Recipient string   `json:"recipient_sub"`
	Expires   string   `json:"expires_at"`
}
type presentation struct {
	Ref       string         `json:"presentation_ref"`
	Kind      string         `json:"kind"`
	Status    string         `json:"status"`
	Version   int            `json:"version_no"`
	Snapshot  map[string]any `json:"snapshot,omitempty"`
	Recipient string         `json:"recipient_sub,omitempty"`
	Expires   time.Time      `json:"expires_at"`
	VersionID string         `json:"-"`
	OwnerID   string         `json:"-"`
}
type shareDB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

var shareFields = map[string]bool{"display_name": true, "country": true, "date_of_birth_year": true, "contact_alias": true, "address_line1": true, "address_line2": true}

func validFields(fields []string) bool {
	if len(fields) == 0 || len(fields) > len(shareFields) {
		return false
	}
	seen := map[string]bool{}
	for _, field := range fields {
		if !shareFields[field] || seen[field] {
			return false
		}
		seen[field] = true
	}
	return true
}

func parsePreviewFields(w http.ResponseWriter, r *http.Request, p presentation) ([]string, bool) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	var input struct {
		Fields []string `json:"fields"`
	}
	if d.Decode(&input) != nil {
		return nil, false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, false
	}
	for i, field := range input.Fields {
		input.Fields[i] = strings.ToLower(field)
	}
	if !validFields(input.Fields) {
		return nil, false
	}
	return input.Fields, true
}
func newPresentation(ctx context.Context, db shareDB, owner string, c card, in shareInput, expires time.Time) (presentation, error) {
	vals := map[string]any{"display_name": c.DisplayName, "country": c.Country, "date_of_birth_year": c.BirthYear, "contact_alias": c.Contact, "address_line1": c.Address1, "address_line2": c.Address2}
	snapshot := map[string]any{}
	for _, f := range in.Fields {
		snapshot[f] = vals[f]
	}
	p := presentation{Ref: token(20), Kind: in.Kind, Status: "active", Version: c.VersionNo, Snapshot: snapshot, Recipient: in.Recipient, Expires: expires.UTC(), VersionID: c.VersionID, OwnerID: owner}
	_, err := db.Exec(ctx, `INSERT INTO presentations(presentation_ref,owner_account,kind,status,version_id,version_no,snapshot,allowed_fields,recipient_sub,expires_at)
 VALUES($1,$2,$3,'active',$4,$5,$6,$7,NULLIF($8,''),$9)`, p.Ref, owner, in.Kind, c.VersionID, c.VersionNo, p.Snapshot, in.Fields, p.Recipient, p.Expires)
	return p, err
}
func audit(ctx context.Context, db shareDB, actor, action string) error {
	_, err := db.Exec(ctx, `INSERT INTO audit_events(actor_id,action) VALUES($1,$2)`, actor, action)
	return err
}
func (s *server) createPresentation(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var in shareInput
	if decodeJSON(w, r, &in) != nil || !validFields(in.Fields) || in.Version == "" {
		write(w, 422, nil)
		return
	}
	switch in.Kind {
	case "recipient_bound":
		var exists bool
		if in.Recipient == "" {
			write(w, 422, nil)
			return
		}
		if err := s.directoryDB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM id_directory WHERE sub=$1)`, in.Recipient).Scan(&exists); err != nil {
			write(w, 503, nil)
			return
		}
		if !exists {
			write(w, 404, nil)
			return
		}
	case "country_only":
		if in.Recipient != "" || len(in.Fields) != 1 || in.Fields[0] != "country" {
			write(w, 422, nil)
			return
		}
	case "public_snapshot":
		if in.Recipient != "" {
			write(w, 422, nil)
			return
		}
	default:
		write(w, 422, nil)
		return
	}
	now := time.Now()
	expires := now.Add(24 * time.Hour)
	if in.Expires != "" {
		value, err := time.Parse(time.RFC3339, in.Expires)
		if err != nil || !value.After(now) || value.After(now.Add(30*24*time.Hour)) {
			write(w, 422, nil)
			return
		}
		expires = value
	}
	c, err := s.getCard(r.Context(), id, in.Version, true)
	if err != nil {
		writeDBError(w, err)
		return
	}
	if in.Kind == "public_snapshot" && contains(in.Fields, "address_line2") &&
		(c.VersionNo != 1 || c.Address2 != "") {
		write(w, 422, nil)
		return
	}
	if in.Kind == "country_only" && c.Country == "" {
		write(w, 422, nil)
		return
	}
	ctx := r.Context()
	tx, err := s.identityDB.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	p, err := newPresentation(ctx, tx, id, c, in, expires)
	if err == nil {
		err = audit(ctx, tx, id, "presentation.create")
	}
	if err != nil || tx.Commit(ctx) != nil {
		write(w, 500, nil)
		return
	}
	write(w, 201, p)
}

const presentationColumns = `presentation_ref,kind,CASE WHEN status='active' AND expires_at<=now() THEN 'expired' ELSE status END,version_no,snapshot,coalesce(recipient_sub,''),expires_at,version_id,owner_account`

func readPresentation(row pgx.Row) (presentation, error) {
	var p presentation
	err := row.Scan(&p.Ref, &p.Kind, &p.Status, &p.Version, &p.Snapshot, &p.Recipient, &p.Expires, &p.VersionID, &p.OwnerID)
	p.Expires = p.Expires.UTC()
	return p, err
}

type presentationReadPolicy uint8

const (
	presentationPublicRead presentationReadPolicy = iota
	presentationSignedInRead
	presentationPartyRead
)

func presentationPolicy(kind string) presentationReadPolicy {
	switch kind {
	case "recipient_bound":
		return presentationSignedInRead
	case "country_only", "public_snapshot":
		return presentationPublicRead
	default:
		return presentationPublicRead
	}
}

func (s *server) listPresentations(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	limit, offset, ok := pageQuery(w, r)
	if !ok {
		return
	}
	rows, err := s.identityDB.Query(r.Context(), `SELECT `+presentationColumns+` FROM presentations WHERE owner_account=$1 ORDER BY created_at DESC,presentation_ref LIMIT $2 OFFSET $3`, id, limit+1, offset)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer rows.Close()
	items := []presentation{}
	for rows.Next() {
		p, err := readPresentation(rows)
		if err != nil {
			write(w, 500, nil)
			return
		}
		items = append(items, p)
	}
	if rows.Err() != nil {
		write(w, 503, nil)
		return
	}
	writePage(w, items, limit, offset)
}
func (s *server) viewPresentation(w http.ResponseWriter, r *http.Request) (presentation, bool) {
	ctx := r.Context()
	p, err := readPresentation(s.identityDB.QueryRow(ctx, `SELECT `+presentationColumns+` FROM presentations WHERE presentation_ref=$1`, r.PathValue("ref")))
	if err != nil {
		writeDBError(w, err)
		return p, false
	}
	if p.Status != "active" {
		write(w, 404, nil)
		return p, false
	}
	policy := presentationPolicy(p.Kind)
	if policy != presentationPublicRead {
		id, ok := s.account(r)
		if !ok {
			write(w, 401, nil)
			return p, false
		}
		if policy == presentationPartyRead {
			var allowed bool
			err = s.identityDB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM presentations p JOIN id_cards c ON c.account_id=$2 WHERE p.presentation_ref=$1 AND (p.owner_account=$2 OR p.recipient_sub=c.sub))`, p.Ref, id).Scan(&allowed)
			if err != nil {
				write(w, 503, nil)
				return p, false
			}
			if !allowed {
				write(w, 404, nil)
				return p, false
			}
		}
	}
	return p, true
}
func (s *server) publicPresentation(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.viewPresentation(w, r); ok {
		if p.Kind == "public_snapshot" {
			if _, selected := p.Snapshot["address_line2"]; selected {
				current, err := readCurrentCard(r.Context(), s.identityDB, p.OwnerID)
				if err != nil {
					write(w, 503, nil)
					return
				}
				p.Snapshot["address_line2"] = current.Address2
			}
		}
		write(w, 200, p)
	}
}
func (s *server) previewPresentation(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	p, ok := s.viewPresentation(w, r)
	if !ok {
		return
	}
	fields, valid := parsePreviewFields(w, r, p)
	if !valid {
		write(w, 422, nil)
		return
	}
	if p.Kind == "public_snapshot" && contains(fields, "address_line2") && !publicSnapshotSafe(p) {
		write(w, 422, nil)
		return
	}
	data := map[string]any{}
	for _, field := range fields {
		v, found := p.Snapshot[field]
		if !found && p.Kind == "country_only" {
			c, err := s.getCard(r.Context(), p.OwnerID, p.VersionID, true)
			if err != nil {
				write(w, 503, nil)
				return
			}
			v, found = cardField(c, field)
		}
		if !found {
			write(w, 422, nil)
			return
		}
		data[field] = v
	}
	p.Snapshot = data
	write(w, 201, p)
}

func cardField(c card, name string) (any, bool) {
	switch name {
	case "display_name":
		return c.DisplayName, true
	case "country":
		return c.Country, true
	case "date_of_birth_year":
		return c.BirthYear, true
	case "contact_alias":
		return c.Contact, true
	case "address_line1":
		return c.Address1, true
	case "address_line2":
		return c.Address2, true
	default:
		return nil, false
	}
}

func publicSnapshotSafe(p presentation) bool {
	value, exists := p.Snapshot["address_line2"]
	if !exists {
		return true
	}
	address, ok := value.(string)
	return ok && p.Version == 1 && address == ""
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
func (s *server) revokePresentation(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	ctx := r.Context()
	tx, err := s.identityDB.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE presentations SET status='revoked' WHERE presentation_ref=$1 AND owner_account=$2 AND status='active' AND expires_at>now()`, r.PathValue("ref"), id)
	if err != nil {
		write(w, 503, nil)
		return
	}
	if tag.RowsAffected() != 1 {
		write(w, 404, nil)
		return
	}
	if audit(ctx, tx, id, "presentation.revoke") != nil || tx.Commit(ctx) != nil {
		write(w, 500, nil)
		return
	}
	write(w, 200, map[string]bool{"ok": true})
}

type verification struct {
	Ref       string   `json:"request_ref"`
	State     string   `json:"state"`
	Fields    []string `json:"requested_fields"`
	Context   string   `json:"private_context,omitempty"`
	Requester string   `json:"requester_sub,omitempty"`
	Target    string   `json:"target_sub,omitempty"`
	*verificationWorkspace
}

type verificationWorkspace struct {
	Purpose               string     `json:"purpose"`
	CreatedAt             time.Time  `json:"created_at"`
	ExpiresAt             time.Time  `json:"expires_at"`
	PresentationRef       *string    `json:"presentation_ref,omitempty"`
	PresentationStatus    *string    `json:"presentation_status,omitempty"`
	PresentationExpiresAt *time.Time `json:"presentation_expires_at,omitempty"`
}

const verificationQuery = `SELECT v.request_ref,CASE WHEN v.state='pending' AND v.expires_at<=now() THEN 'expired' ELSE v.state END,
 v.requested_fields,v.private_context,a.sub,b.sub,v.purpose,v.created_at,v.expires_at,
 CASE WHEN p.status='active' AND p.expires_at>now() THEN p.presentation_ref END,
 CASE WHEN p.status='active' AND p.expires_at<=now() THEN 'expired' ELSE p.status END,p.expires_at
 FROM verification_requests v JOIN id_cards a ON a.account_id=v.requester_account JOIN id_cards b ON b.account_id=v.target_account
 LEFT JOIN presentations p ON p.presentation_ref=v.presentation_ref AND v.state='approved'
 AND p.kind='recipient_bound' AND p.owner_account=v.target_account AND p.recipient_sub=a.sub`

type verificationReadPolicy uint8

const (
	verificationParticipantRead verificationReadPolicy = iota
	verificationSignedInRead
)

func verificationDetailPolicy() verificationReadPolicy {
	return verificationSignedInRead
}

func verificationDetailQuery(ref, accountID string, policy verificationReadPolicy) (string, []any) {
	query := verificationQuery + ` WHERE v.request_ref=$1`
	args := []any{ref}
	if policy == verificationParticipantRead {
		query += ` AND (v.requester_account=$2 OR v.target_account=$2)`
		args = append(args, accountID)
	}
	return query, args
}

func scanVerification(row pgx.Row, workspaceView bool) (verification, error) {
	var v verification
	var details verificationWorkspace
	err := row.Scan(&v.Ref, &v.State, &v.Fields, &v.Context, &v.Requester, &v.Target, &details.Purpose, &details.CreatedAt, &details.ExpiresAt,
		&details.PresentationRef, &details.PresentationStatus, &details.PresentationExpiresAt)
	if workspaceView {
		v.verificationWorkspace = &details
	}
	return v, err
}
func (s *server) createVerification(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	owner, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var in struct {
		Target  string   `json:"target_subject"`
		Fields  []string `json:"requested_fields"`
		Purpose string   `json:"purpose"`
		Context string   `json:"private_context"`
	}
	if decodeJSON(w, r, &in) != nil || !validFields(in.Fields) || in.Target == "" || in.Purpose == "" || !fieldLength(in.Purpose) || !fieldLength(in.Context) {
		write(w, 422, nil)
		return
	}
	ctx := r.Context()
	tx, err := s.identityDB.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	var target, requester string
	if err = tx.QueryRow(ctx, `SELECT account_id FROM id_cards WHERE sub=$1`, in.Target).Scan(&target); err != nil {
		writeDBError(w, err)
		return
	}
	if target == owner {
		write(w, 422, nil)
		return
	}
	if err = tx.QueryRow(ctx, `SELECT sub FROM id_cards WHERE account_id=$1`, owner).Scan(&requester); err != nil {
		writeDBError(w, err)
		return
	}
	ref := token(20)
	_, err = tx.Exec(ctx, `INSERT INTO verification_requests(request_ref,requester_account,target_account,requested_fields,purpose,private_context,state)
 VALUES($1,$2,$3,$4,$5,$6,'pending')`, ref, owner, target, in.Fields, in.Purpose, in.Context)
	if err == nil {
		err = audit(ctx, tx, owner, "verification.create")
	}
	if err != nil || tx.Commit(ctx) != nil {
		write(w, 500, nil)
		return
	}
	write(w, 201, verification{Ref: ref, State: "pending", Fields: in.Fields, Context: in.Context, Requester: requester, Target: in.Target})
}
func (s *server) listVerification(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	limit, offset, ok := pageQuery(w, r)
	if !ok {
		return
	}
	rows, err := s.identityDB.Query(r.Context(), verificationQuery+` WHERE v.requester_account=$1 OR v.target_account=$1 ORDER BY v.created_at DESC,v.request_ref LIMIT $2 OFFSET $3`, id, limit+1, offset)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer rows.Close()
	items := []verification{}
	workspaceView := r.URL.Query().Get("view") == "workspace"
	for rows.Next() {
		v, err := scanVerification(rows, workspaceView)
		if err != nil {
			write(w, 500, nil)
			return
		}
		items = append(items, v)
	}
	if rows.Err() != nil {
		write(w, 503, nil)
		return
	}
	writePage(w, items, limit, offset)
}
func (s *server) verificationDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	workspaceView := r.URL.Query().Get("view") == "workspace"
	policy := verificationDetailPolicy()
	if workspaceView {
		policy = verificationParticipantRead
	}
	query, args := verificationDetailQuery(r.PathValue("id"), id, policy)
	v, err := scanVerification(s.identityDB.QueryRow(r.Context(), query, args...), workspaceView)
	if err != nil {
		writeDBError(w, err)
		return
	}
	write(w, 200, v)
}
func (s *server) publicVerification(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Ref    string   `json:"request_ref"`
		State  string   `json:"state"`
		Fields []string `json:"requested_fields"`
	}
	err := s.identityDB.QueryRow(r.Context(), `SELECT request_ref,CASE WHEN state='pending' AND expires_at<=now() THEN 'expired' ELSE state END,requested_fields
 FROM verification_requests WHERE request_ref=$1`, r.PathValue("ref")).Scan(&v.Ref, &v.State, &v.Fields)
	if err != nil {
		writeDBError(w, err)
		return
	}
	write(w, 200, v)
}
func (s *server) decideVerification(w http.ResponseWriter, r *http.Request) {
	if !s.csrfOK(w, r) {
		return
	}
	id, ok := s.account(r)
	if !ok {
		write(w, 401, nil)
		return
	}
	var in struct {
		Decision string   `json:"decision"`
		Fields   []string `json:"allowed_fields"`
	}
	if decodeJSON(w, r, &in) != nil || (in.Decision != "approved" && in.Decision != "denied") || (in.Decision == "approved" && !validFields(in.Fields)) || (in.Decision == "denied" && len(in.Fields) != 0) {
		write(w, 422, nil)
		return
	}
	ref, ctx := r.PathValue("id"), r.Context()
	tx, err := s.identityDB.Begin(ctx)
	if err != nil {
		write(w, 503, nil)
		return
	}
	defer tx.Rollback(ctx)
	var fields []string
	var recipient, state string
	err = tx.QueryRow(ctx, `SELECT v.requested_fields,c.sub,CASE WHEN v.state='pending' AND v.expires_at<=now() THEN 'expired' ELSE v.state END
 FROM verification_requests v JOIN id_cards c ON c.account_id=v.requester_account WHERE v.request_ref=$1 AND v.target_account=$2 FOR UPDATE OF v`, ref, id).Scan(&fields, &recipient, &state)
	if err != nil {
		writeDBError(w, err)
		return
	}
	if state != "pending" {
		write(w, 409, nil)
		return
	}
	result := map[string]string{"request_ref": ref, "state": in.Decision}
	var presentationRef *string
	if in.Decision == "approved" {
		allowed := map[string]bool{}
		for _, f := range fields {
			allowed[f] = true
		}
		for _, f := range in.Fields {
			if !allowed[f] {
				write(w, 422, nil)
				return
			}
		}
		c, err := readCurrentCard(ctx, tx, id)
		if err != nil {
			writeDBError(w, err)
			return
		}
		p, err := newPresentation(ctx, tx, id, c, shareInput{Kind: "recipient_bound", Recipient: recipient, Fields: in.Fields}, time.Now().Add(24*time.Hour))
		if err != nil {
			write(w, 500, nil)
			return
		}
		result["presentation_ref"] = p.Ref
		presentationRef = &p.Ref
	}
	allowed, _ := json.Marshal(in.Fields)
	_, err = tx.Exec(ctx, `UPDATE verification_requests SET state=$2,allowed_fields=$3,presentation_ref=$4 WHERE request_ref=$1`,
		ref, in.Decision, allowed, presentationRef)
	if err == nil {
		err = audit(ctx, tx, id, "verification."+in.Decision)
	}
	if err != nil || tx.Commit(ctx) != nil {
		write(w, 500, nil)
		return
	}
	write(w, 201, result)
}
func writeDBError(w http.ResponseWriter, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		write(w, 404, nil)
		return
	}
	write(w, 503, nil)
}

type cardQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readCurrentCard(ctx context.Context, db cardQuery, id string) (card, error) {
	var c card
	err := db.QueryRow(ctx, `SELECT ic.sub,v.version_id,v.version_no,v.display_name,coalesce(v.country::text,''),coalesce(v.date_of_birth_year,0),
 v.contact_alias,v.address_line1,v.address_line2,v.private_note,v.created_at FROM id_cards ic
 JOIN id_card_versions v ON v.account_id=ic.account_id AND v.version_no=ic.current_version WHERE ic.account_id=$1`, id).
		Scan(&c.Sub, &c.VersionID, &c.VersionNo, &c.DisplayName, &c.Country, &c.BirthYear, &c.Contact, &c.Address1, &c.Address2, &c.Note, &c.Created)
	return c, err
}
