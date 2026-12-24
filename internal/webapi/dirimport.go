package webapi

// This file: the Import page of the panel (SPEC §26.1, §26.2). A check
// keeps the file in the memory of the core for the session that sent it,
// until its confirmation ends; the import runs exactly that file with the
// options of the check, so the browser never sends it twice.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"aldap/internal/api"
	"aldap/internal/migrate"
)

// ActionDirImport is the admin_action of an import applied in the panel.
const ActionDirImport = "dir_import"

// Actions of admin_action for the end of keeping passwords at sign-in
// (SPEC §26.3).
const (
	ActionCaptureSet   = "dir_capture_set"
	ActionCaptureReset = "dir_capture_reset"
)

// Bounds of the checks of the Import page.
const (
	// maxPendingImports bounds the files the core keeps for checks: one
	// per session, this many at once.
	maxPendingImports = 4
	// maxListed bounds each list of a report the panel is sent.
	maxListed = 500
	// maxFileName bounds the name of a file as the browser gave it.
	maxFileName = 255
	// ImportTimeout bounds the reading of a file and the work of a check
	// or an import: a server of [migration] with many entries takes long.
	ImportTimeout = 3 * time.Minute
)

// ImportSource is the directory server of [migration] as the Import page
// shows it. It is read from the configuration and never holds the
// password of the reader.
type ImportSource struct {
	URL         string `json:"url"`
	Kind        string `json:"kind"`
	BaseDN      string `json:"base_dn"`
	UserFilter  string `json:"user_filter"`
	GroupFilter string `json:"group_filter"`
	// KeepTree repeats the units of the server; else every entry goes
	// into TargetOU.
	KeepTree bool   `json:"keep_tree"`
	TargetOU string `json:"target_ou,omitempty"`
	// CaptureUntil ends the keeping of passwords at sign-in (SPEC §26.3):
	// the day set in the panel, else capture_until; nil when passwords are
	// not kept.
	CaptureUntil *time.Time `json:"capture_until,omitempty"`
	// CaptureStored reports that CaptureUntil was set in the panel and
	// takes precedence over the configuration file.
	CaptureStored bool `json:"capture_stored"`
	// Hidden: the address, the base, the filters and the unit are left out
	// because the session has no permission of the server (SPEC §33.3).
	Hidden bool `json:"hidden,omitempty"`
}

// MovedPasswords counts the users moved from another directory by their
// passwords here (SPEC §26.3).
type MovedPasswords struct {
	Moved int `json:"moved"`
	// Own have a password here; MustChange of them must change it.
	Own        int `json:"own"`
	Without    int `json:"without"`
	MustChange int `json:"must_change"`
}

// CaptureRequest sets the end of keeping passwords at sign-in.
type CaptureRequest struct {
	Until *time.Time `json:"until"`
}

// ImportInfo is what the Import page shows before a check.
type ImportInfo struct {
	// Source is the server of [migration]; nil without one.
	Source *ImportSource `json:"source,omitempty"`
	// MaxBytes is the largest file a check takes.
	MaxBytes int64 `json:"max_bytes"`
	// Passwords counts the moved users by their passwords.
	Passwords *MovedPasswords `json:"passwords,omitempty"`
}

// ImportOmitted counts the items of each list of a report that the
// answer leaves out: the panel is sent the first maxListed of each.
type ImportOmitted struct {
	Skipped  int `json:"skipped"`
	Updated  int `json:"updated"`
	Created  int `json:"created"`
	Notes    int `json:"notes"`
	NotMoved int `json:"not_moved"`
	Accounts int `json:"accounts"`
	Matched  int `json:"matched"`
	Roles    int `json:"roles"`
}

// ImportCheck is a check of the Import page, or the import it ran.
type ImportCheck struct {
	// ID names the check in the calls of the Import page.
	ID string `json:"id,omitempty"`
	// Name is the name of the file as the browser gave it.
	Name    string    `json:"name,omitempty"`
	Format  string    `json:"format"`
	Unit    string    `json:"unit,omitempty"`
	Update  bool      `json:"update"`
	Checked time.Time `json:"checked"`
	// Confirm and Expires are the confirmation of the check; empty when
	// the import would change nothing.
	Confirm string     `json:"confirm,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	// Applied reports the answer of an import that ran.
	Applied bool            `json:"applied"`
	Report  *migrate.Report `json:"report"`
	Omitted ImportOmitted   `json:"omitted"`
}

// ImportRequest runs the import of a check.
type ImportRequest struct {
	ID      string `json:"id"`
	Confirm string `json:"confirm"`
	// Code is the 2FA code of the confirmation (SPEC §25.8).
	Code string `json:"code,omitempty"`
}

// importRefusal is the answer to an import whose check no longer holds:
// the new check to confirm.
type importRefusal struct {
	Error  string       `json:"error"`
	Code   string       `json:"code"`
	Import *ImportCheck `json:"import,omitempty"`
}

// importFormatError is the answer to a file that does not parse.
type importFormatError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	Line  int    `json:"line"`
}

// pendingImport is a check kept for its page and its import. A check
// that changes nothing keeps no file.
type pendingImport struct {
	id      string
	data    []byte
	o       migrate.Options
	name    string
	checked time.Time
	expires time.Time
	view    ImportCheck
}

// imports keeps one check per session.
//
// A session is named by the digest of its CSRF token: it stays the same
// for the whole session, while the cookie, and c.sid with it, is replaced
// every few minutes.
type imports struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte]*pendingImport
}

// errImportBusy: as many checks as the core keeps are waiting.
var errImportBusy = errors.New("webapi: too many imports are being checked")

func (im *imports) sweepLocked(now time.Time) {
	for k, p := range im.m {
		if !now.Before(p.expires) {
			delete(im.m, k)
		}
	}
}

// put keeps p as the check of the session, in place of an earlier one.
func (im *imports) put(session [sha256.Size]byte, p *pendingImport, now time.Time) error {
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.m == nil {
		im.m = map[[sha256.Size]byte]*pendingImport{}
	}
	im.sweepLocked(now)
	if _, ok := im.m[session]; !ok && len(im.m) >= maxPendingImports {
		return errImportBusy
	}
	im.m[session] = p
	return nil
}

// get returns the check id of the session while it holds.
func (im *imports) get(session [sha256.Size]byte, id string, now time.Time) (*pendingImport, bool) {
	im.mu.Lock()
	defer im.mu.Unlock()
	p, ok := im.m[session]
	if !ok || p.id != id || !now.Before(p.expires) {
		return nil, false
	}
	return p, true
}

// drop forgets the check of the session.
func (im *imports) drop(session [sha256.Size]byte) {
	im.mu.Lock()
	defer im.mu.Unlock()
	delete(im.m, session)
}

func (im *imports) sweep(now time.Time) {
	im.mu.Lock()
	defer im.mu.Unlock()
	im.sweepLocked(now)
}

// importer returns the importer of the own directory; it writes the
// refusal without one.
func (s *Server) importer(w http.ResponseWriter) (api.Importer, bool) {
	if s.o.Importer == nil {
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return nil, false
	}
	return s.o.Importer, true
}

func (s *Server) handleDirImportInfo(w http.ResponseWriter, _ *http.Request, _ *call) {
	if _, ok := s.importer(w); !ok {
		return
	}
	out, err := s.importInfo()
	if err != nil {
		s.captureError(w, err)
		return
	}
	writeJSON(w, out)
}

// importInfo is what the Import page shows before a check.
func (s *Server) importInfo() (ImportInfo, error) {
	out := ImportInfo{MaxBytes: migrate.MaxFile}
	if s.o.ImportSource != nil {
		out.Source = s.o.ImportSource()
	}
	if s.o.MovedPasswords != nil {
		pw, err := s.o.MovedPasswords()
		if err != nil {
			return ImportInfo{}, err
		}
		out.Passwords = &pw
	}
	return out, nil
}

// handleCaptureSet keeps the end of keeping passwords at sign-in in the
// store: it takes precedence over capture_until (SPEC §26.3).
func (s *Server) handleCaptureSet(w http.ResponseWriter, r *http.Request, c *call) {
	if _, ok := s.importer(w); !ok {
		return
	}
	var req CaptureRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Until == nil || req.Until.IsZero() {
		writeError(w, http.StatusBadRequest, "bad_request", "until is required")
		return
	}
	s.setCapture(w, c, req.Until, ActionCaptureSet, req.Until.UTC().Format(time.RFC3339))
}

// handleCaptureReset returns the end of keeping passwords at sign-in to
// capture_until.
func (s *Server) handleCaptureReset(w http.ResponseWriter, _ *http.Request, c *call) {
	if _, ok := s.importer(w); !ok {
		return
	}
	s.setCapture(w, c, nil, ActionCaptureReset, "migration.capture_until")
}

func (s *Server) setCapture(w http.ResponseWriter, c *call, until *time.Time, action, target string) {
	if s.o.SetCapture == nil {
		writeError(w, http.StatusConflict, "no_source", "no directory server is set in [migration]")
		return
	}
	if err := s.o.SetCapture(until, c.sess.account, c.ip); err != nil {
		s.captureError(w, err)
		return
	}
	s.action(c, action, target)
	out, err := s.importInfo()
	if err != nil {
		s.captureError(w, err)
		return
	}
	writeJSON(w, out)
}

// captureError writes the refusal of the passwords of moved users.
func (s *Server) captureError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, migrate.ErrNoSource):
		writeError(w, http.StatusConflict, "no_source", err.Error())
	case errors.Is(err, api.ErrChangeRequired):
		writeError(w, http.StatusConflict, "change_required", err.Error())
	default:
		s.panelError(w, err)
	}
}

// longCall gives a check or an import the time a large directory needs:
// the deadlines of the listener are for ordinary calls.
func longCall(w http.ResponseWriter, now time.Time) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(now.Add(ImportTimeout))                   //nolint:errcheck // without it the listener deadline applies
	_ = rc.SetWriteDeadline(now.Add(ImportTimeout + 30*time.Second)) //nolint:errcheck // as above
}

// fileName keeps the printable start of the name of a file.
func fileName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == '/' || r == '\\' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > maxFileName {
		s = strings.ToValidUTF8(s[:maxFileName], "")
	}
	return s
}

// handleDirImportCheck checks a file, or the server of [migration], and
// keeps the check for its import.
func (s *Server) handleDirImportCheck(w http.ResponseWriter, r *http.Request, c *call) {
	im, ok := s.importer(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	o := migrate.Options{Format: q.Get("format"), Unit: q.Get("unit")}
	switch o.Format {
	case migrate.FormatLDIF, migrate.FormatCSV, migrate.FormatLDAP:
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "format is ldif, csv or ldap")
		return
	}
	if len(o.Unit) > maxIDLen || strings.ContainsAny(o.Unit, "/?#") {
		writeError(w, http.StatusBadRequest, "bad_request", "unit is the entryUUID of a unit")
		return
	}
	switch q.Get("update") {
	case "", "false":
	case "true":
		o.Update = true
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "update is true or false")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/octet-stream" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "the body must be application/octet-stream")
		return
	}
	now := s.o.Now()
	longCall(w, now)
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, migrate.MaxFile))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("the file exceeds %d bytes", migrate.MaxFile))
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "bad_request", "the file could not be read")
		return
	case o.Format == migrate.FormatLDAP && len(data) > 0:
		writeError(w, http.StatusBadRequest, "bad_request", "the server is checked without a file")
		return
	case o.Format != migrate.FormatLDAP && len(data) == 0:
		writeError(w, http.StatusBadRequest, "empty", "the file is empty")
		return
	}
	res, err := im.Check(r.Context(), data, o, c.sess.account)
	if err != nil {
		s.importError(w, err, nil)
		return
	}
	name := ""
	if o.Format != migrate.FormatLDAP {
		name = fileName(q.Get("name"))
	}
	p := &pendingImport{data: data, o: o, name: name, checked: now}
	out, err := s.keepCheck(c, p, res, now)
	if err != nil {
		s.importError(w, err, nil)
		return
	}
	writeJSON(w, out)
}

// keepCheck keeps a check for its page and its import, in place of an
// earlier check of the session, and returns it as the panel is sent it.
// A check that changes nothing is kept for ConfirmTTL without its file
// and its confirmation: there is nothing to import.
func (s *Server) keepCheck(c *call, p *pendingImport, res migrate.Result, now time.Time) (ImportCheck, error) {
	id := make([]byte, 16)
	if _, err := io.ReadFull(s.o.Rand, id); err != nil {
		return ImportCheck{}, fmt.Errorf("webapi: check id: %w", err)
	}
	p.id, p.expires = hex.EncodeToString(id), now.Add(migrate.ConfirmTTL)
	if res.Report == nil || res.Report.Empty() {
		res.Confirm, res.Expires = "", nil
	}
	if res.Confirm == "" || res.Expires == nil {
		p.data = nil
	} else {
		p.expires = *res.Expires
	}
	p.view = importView(p, res)
	p.view.ID = p.id
	if err := s.imports.put(c.sess.csrf, p, now); err != nil {
		return ImportCheck{}, err
	}
	return p.view, nil
}

// importView is a check as the panel is sent it.
func importView(p *pendingImport, res migrate.Result) ImportCheck {
	rep, omitted := shownReport(res.Report)
	return ImportCheck{Name: p.name, Format: p.o.Format, Unit: p.o.Unit, Update: p.o.Update, Checked: p.checked.UTC(),
		Confirm: res.Confirm, Expires: res.Expires, Applied: res.Applied, Report: rep, Omitted: omitted}
}

// shownReport returns a copy of rep whose lists hold at most maxListed
// items each, and how many each lost.
func shownReport(rep *migrate.Report) (*migrate.Report, ImportOmitted) {
	if rep == nil {
		return nil, ImportOmitted{}
	}
	out := *rep
	var o ImportOmitted
	out.Skipped, o.Skipped = first(rep.Skipped)
	out.Updated, o.Updated = firstItems(rep.Updated)
	out.Created, o.Created = firstItems(rep.Created)
	out.Matched, o.Matched = first(rep.Matched)
	out.Roles, o.Roles = first(rep.Roles)
	out.Notes, o.Notes = first(rep.Notes)
	out.NotMoved, o.NotMoved = first(rep.NotMoved)
	out.Passwords.Unsafe = make([]migrate.Unsafe, 0, min(len(rep.Passwords.Unsafe), maxListed))
	left := maxListed
	for _, u := range rep.Passwords.Unsafe {
		n := min(len(u.Accounts), left)
		o.Accounts += len(u.Accounts) - n
		left -= n
		if n == 0 {
			continue
		}
		u.Accounts = u.Accounts[:n:n]
		out.Passwords.Unsafe = append(out.Passwords.Unsafe, u)
	}
	return &out, o
}

// first returns at most maxListed items of a list and how many it
// leaves out.
func first[T any](items []T) ([]T, int) {
	if len(items) <= maxListed {
		return items, 0
	}
	return items[:maxListed:maxListed], len(items) - maxListed
}

// maxNames bounds the members of a group the panel is sent.
const maxNames = 100

// firstItems is first for items that name the members a group gets: at
// most maxNames of each.
func firstItems(items []migrate.Item) ([]migrate.Item, int) {
	items, left := first(items)
	items = slices.Clone(items)
	for i := range items {
		if n := len(items[i].Added); n > maxNames {
			items[i].Added, items[i].AddedMore = items[i].Added[:maxNames:maxNames], n-maxNames
		}
	}
	return items, left
}

// handleDirImportKept returns the check of the session the page names.
func (s *Server) handleDirImportKept(w http.ResponseWriter, _ *http.Request, c *call) {
	if _, ok := s.importer(w); !ok {
		return
	}
	p, found := s.imports.get(c.sess.csrf, c.params["id"], s.o.Now())
	if !found {
		writeError(w, http.StatusConflict, "expired", "the check is no longer kept: check again")
		return
	}
	writeJSON(w, p.view)
}

// handleDirImport runs the import of the check of the session. When the
// directory changed since the check, the answer is 409 changed with the
// new check; the file stays kept for it.
func (s *Server) handleDirImport(w http.ResponseWriter, r *http.Request, c *call) {
	im, ok := s.importer(w)
	if !ok {
		return
	}
	var in ImportRequest
	if !decode(w, r, &in) {
		return
	}
	if in.ID == "" || len(in.ID) > maxIDLen || in.Confirm == "" || len(in.Confirm) > 512 {
		writeError(w, http.StatusBadRequest, "bad_request", "id and confirm name the check to import")
		return
	}
	now := s.o.Now()
	p, found := s.imports.get(c.sess.csrf, in.ID, now)
	if !found || p.view.Confirm == "" {
		writeError(w, http.StatusConflict, "expired", "the check is no longer kept: check again")
		return
	}
	if !s.confirmed(w, c, in.Code) {
		return
	}
	longCall(w, now)
	res, err := im.Apply(r.Context(), p.data, p.o, c.sess.account, in.Confirm)
	if errors.Is(err, migrate.ErrConfirm) || errors.Is(err, migrate.ErrChanged) {
		again := &pendingImport{data: p.data, o: p.o, name: p.name, checked: now}
		check, kerr := s.keepCheck(c, again, res, now)
		if kerr != nil {
			s.importError(w, kerr, nil)
			return
		}
		s.importError(w, err, &check)
		return
	}
	if err != nil {
		s.importError(w, err, nil)
		return
	}
	s.imports.drop(c.sess.csrf)
	rep := res.Report
	created := rep.Units.Create + rep.Users.Create + rep.Groups.Create
	updated := rep.Units.Update + rep.Users.Update + rep.Groups.Update
	s.action(c, ActionDirImport, fmt.Sprintf("%s: %d created, %d updated", p.o.Format, created, updated))
	out := importView(p, res)
	out.ID = p.id
	writeJSON(w, out)
}

// importError writes the refusal of a check or an import.
func (s *Server) importError(w http.ResponseWriter, err error, check *ImportCheck) {
	var pe *migrate.ParseError
	switch {
	case errors.Is(err, migrate.ErrChanged):
		writeJSONStatus(w, http.StatusConflict, importRefusal{Error: "the directory changed since the check: check the new report", Code: "changed", Import: check})
	case errors.Is(err, migrate.ErrConfirm):
		writeJSONStatus(w, http.StatusConflict, importRefusal{Error: "the confirmation does not hold: check the new report", Code: "confirm", Import: check})
	case errors.As(err, &pe):
		writeJSONStatus(w, http.StatusBadRequest, importFormatError{Error: err.Error(), Code: "format", Line: pe.Line})
	case errors.Is(err, migrate.ErrTooMuch):
		writeError(w, http.StatusUnprocessableEntity, "too_many", err.Error())
	case errors.Is(err, errImportBusy):
		writeError(w, http.StatusServiceUnavailable, "busy", "too many imports are being checked: try again in a few minutes")
	case errors.Is(err, migrate.ErrNoSource):
		writeError(w, http.StatusConflict, "no_source", err.Error())
	case errors.Is(err, migrate.ErrSourceOptions):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, migrate.ErrSource):
		writeError(w, http.StatusBadGateway, "source_unavailable", err.Error())
	default:
		s.dirError(w, err)
	}
}
