package admin

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the Import page (standalone).
const (
	pathImport       = "/import"
	pathImportServer = "/import/server"
	pathImportFile   = "/import/file"
	pathImportCheck  = "/import/check"
	pathImportRun    = "/import/run"
	// pathImportCapture sets the last day passwords of moved users are
	// kept at sign-in.
	pathImportCapture = "/import/capture"
)

// Bounds of the forms of the Import page.
const (
	// maxImportFile is the largest file the page takes, as the core does.
	maxImportFile = 10 << 20
	// importSlack is the room the form of a file needs around the file.
	importSlack = 64 << 10
	// maxImportParts bounds the parts of the form of a file.
	maxImportParts = 16
	// maxImportField bounds a value of the form of a file other than the
	// file.
	maxImportField = 4 << 10
	// maxCheckID bounds the name of a check in an address or a form.
	maxCheckID = 64
	// maxConfirm bounds the confirmation a report carries.
	maxConfirm = 512
	// importRead is how long the upload of a file may take.
	importRead = 5 * time.Minute
	// importHold is how long the core keeps a check when it does not
	// say.
	importHold = 15 * time.Minute
	// importAnswer is how long the answer may take after the request:
	// the core checks or imports a file.
	importAnswer = core.ImportTimeout + 30*time.Second
)

// Choices of the units of an import from a file.
const (
	treeSame = "same"
	treeUnit = "unit"
)

// BodyLimits raise the bound of the body for the forms that carry a
// file; aldap-web passes them to web.Options.
var BodyLimits = map[string]int64{http.MethodPost + " " + pathImportFile: maxImportFile + importSlack}

// Refusals of the form of a file.
var (
	errImportToken    = errors.New("admin: the form of the file has no valid token")
	errImportTooLarge = errors.New("admin: the file is too large")
	errImportForm     = errors.New("admin: the form of the file is not valid")
)

func (h *Handler) importRoutes() {
	h.mux.HandleFunc("GET "+pathImport, h.importHome)
	h.mux.HandleFunc("POST "+pathImportServer, h.importServer)
	h.mux.HandleFunc("POST "+pathImportFile, h.importFile)
	h.mux.HandleFunc("GET "+pathImportCheck, h.importReport)
	h.mux.HandleFunc("POST "+pathImportRun, h.importRun)
	h.mux.HandleFunc("POST "+pathImportCapture, h.importCapture)
}

// importPanel starts a page of the import: outside standalone the page
// does not exist.
func (h *Handler) importPanel(w http.ResponseWriter, r *http.Request) (*panelPage, bool) {
	p, ok := h.panel(w, r, "import.title")
	if ok && !p.Standalone() {
		h.Fail(w, r, http.StatusNotFound)
		return nil, false
	}
	return p, ok
}

// importAction starts a form of the import the administrator role
// sends.
func (h *Handler) importAction(w http.ResponseWriter, r *http.Request) (*panelPage, bool) {
	p, ok := h.action(w, r, "import.title")
	switch {
	case !ok:
		return nil, false
	case !p.Standalone():
		h.Fail(w, r, http.StatusNotFound)
		return nil, false
	case !p.Admin():
		h.Fail(w, r, http.StatusForbidden)
		return nil, false
	}
	return p, true
}

// longAnswer gives a request that waits for a check or an import the
// time it needs: read is how long the rest of the request may take.
func longAnswer(w http.ResponseWriter, read time.Duration) {
	rc := http.NewResponseController(w)
	now := time.Now()
	if read > 0 {
		_ = rc.SetReadDeadline(now.Add(read)) //nolint:errcheck // without it the deadline of the server applies
	}
	_ = rc.SetWriteDeadline(now.Add(read + importAnswer)) //nolint:errcheck // as above
}

// importSourceView is the directory server of the configuration.
type importSourceView struct {
	URL, Kind, BaseDN, UserFilter, GroupFilter, TargetOU string
	KeepTree                                             bool
	// Hidden: the values are shown with the permission of the server.
	Hidden bool
}

// importState is what the forms of the Import page were sent with, and
// their refusals.
type importState struct {
	ServerUpdate, FileUpdate, OneUnit bool
	Unit                              string
	ServerError, FileError, UnitError string
	// CaptureDate is the day the form of the last day was sent with,
	// CaptureError its refusal.
	CaptureDate, CaptureError string
}

// movedView is the part of the Import page about the passwords of the
// users moved from another directory.
type movedView struct {
	Moved, Own, Without, MustChange string
	// ShowHref lists the moved users without a password; "" for none.
	ShowHref string
	// Capture: a server is set, so passwords can be kept at sign-in.
	Capture bool
	// Date is the value of the date field.
	Date, Hint string
	// Stored: the day was set here.
	Stored    bool
	DateError string
}

// importPage is the Import page.
type importPage struct {
	*panelPage
	importState
	Source *importSourceView
	// Moved is about the passwords of moved users; nil without any and
	// without a server.
	Moved    *movedView
	FileHint string
	// Units are the units a file may go into; empty without units.
	Units []option
}

// sourceKinds name the kinds of a directory server.
var sourceKinds = map[string]string{"ad": "import.kind_ad", "generic": "import.kind_generic"}

func (h *Handler) importHome(w http.ResponseWriter, r *http.Request) {
	p, ok := h.importPanel(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	switch q.Get("notice") {
	case "import-done":
		p.Notice = p.N("import.done", queryCount(q, "created"), "updated", queryCount(q, "updated"), "skipped", queryCount(q, "skipped"))
		if failed := queryCount(q, "failed"); failed > 0 {
			p.Error = p.N("import.failed", failed)
		}
	case "import-expired":
		p.Error = p.T("import.expired")
	}
	h.importForm(w, r, p, importState{}, http.StatusOK)
}

// queryCount reads a number of an address; 0 for anything else.
func queryCount(q url.Values, name string) int {
	n, err := strconv.Atoi(q.Get(name))
	if err != nil || n < 0 || n > 1e9 {
		return 0
	}
	return n
}

// importForm writes the Import page.
func (h *Handler) importForm(w http.ResponseWriter, r *http.Request, base *panelPage, st importState, status int) {
	info, err := h.core.AdminImportInfo(r.Context(), base.who)
	if err != nil {
		h.importRefused(w, r, err)
		return
	}
	p := importPage{panelPage: base, importState: st}
	mb := info.MaxBytes >> 20
	if mb < 1 {
		mb = maxImportFile >> 20
	}
	p.FileHint = p.T("import.file.hint", "mb", int(mb))
	if s := info.Source; s != nil {
		kind := s.Kind
		if key, ok := sourceKinds[s.Kind]; ok {
			kind = p.T(key)
		}
		p.Source = &importSourceView{URL: s.URL, Kind: kind, BaseDN: s.BaseDN, UserFilter: s.UserFilter, GroupFilter: s.GroupFilter,
			TargetOU: s.TargetOU, KeepTree: s.KeepTree, Hidden: s.Hidden}
	}
	if pw := info.Passwords; pw != nil && (pw.Moved > 0 || info.Source != nil) {
		p.Moved = p.moved(info, st)
	}
	if p.Admin() {
		t, err := h.tree(r, base)
		if err != nil {
			h.importRefused(w, r, err)
			return
		}
		// The top level is not a unit an import goes into: there the
		// tree of the file is kept.
		p.Units = t.places(st.Unit, "", "")[1:]
	}
	h.render.Render(w, status, "import", p)
}

// moved fills the part about the passwords of moved users.
func (p *importPage) moved(info core.ImportInfo, st importState) *movedView {
	pw := info.Passwords
	v := &movedView{Moved: p.Num(pw.Moved), Own: p.Num(pw.Own), Without: p.Num(pw.Without), MustChange: p.Num(pw.MustChange),
		Hint: p.T("import.moved.unset"), DateError: st.CaptureError}
	if pw.Without > 0 {
		v.ShowHref = usersHref("", core.FilterMovedNoPassword, "", 1)
	}
	s := info.Source
	if s == nil {
		return v
	}
	v.Capture, v.Stored = true, s.CaptureStored
	switch {
	case s.CaptureStored:
		v.Hint = p.T("import.moved.stored")
	case s.CaptureUntil != nil:
		v.Hint = p.T("import.moved.configured")
	}
	if s.CaptureUntil != nil {
		v.Date = dateValue(*s.CaptureUntil)
	}
	if st.CaptureError != "" {
		v.Date = st.CaptureDate
	}
	return v
}

// keyCapture is the key of the last day passwords are kept at sign-in.
const keyCapture = "migration.capture_until"

// importCapture sets the last day passwords of moved users are kept at
// sign-in, or returns it to the configuration file.
func (h *Handler) importCapture(w http.ResponseWriter, r *http.Request) {
	p, ok := h.importAction(w, r)
	if !ok {
		return
	}
	value := strings.TrimSpace(r.PostForm.Get("until"))
	refuse := func() {
		h.importForm(w, r, p, importState{CaptureDate: value, CaptureError: p.T("import.moved.error")}, http.StatusUnprocessableEntity)
	}
	// The second button of the form returns the day to the configuration.
	var until *time.Time
	if r.PostForm.Get("reset") == "" {
		t, ok := endOfDay(value)
		if !ok {
			refuse()
			return
		}
		until = &t
	}
	to := withNotice(pathImport, "capture")
	switch h.run(w, r, p, pathImport, func() error {
		_, err := h.core.AdminImportCapture(r.Context(), p.who, until)
		if refusalCode(err) != core.CodeChangeRequired {
			return err
		}
		// A later day is confirmed on the server: the draft carries it.
		to = withNotice(pathDraft, "capture")
		if until == nil {
			return h.core.AdminDraftReturn(r.Context(), p.who, keyCapture)
		}
		_, err = h.core.AdminDraftSave(r.Context(), p.who, keyCapture, strconv.Quote(until.UTC().Format(time.RFC3339)), false)
		return err
	}) {
	case done:
		web.Redirect(w, to)
	case invalid:
		refuse()
	case answered:
	}
}

// importRefused answers the refusals the forms of the import share.
func (h *Handler) importRefused(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, core.ErrForbidden):
		h.Fail(w, r, http.StatusForbidden)
	case errors.Is(err, core.ErrInvalid):
		h.Fail(w, r, http.StatusBadRequest)
	default:
		h.refused(w, r, err)
	}
}

// checkRefusal names the refusal of a check the page shows by its form;
// "" for another error.
func checkRefusal(p *panelPage, err error) (string, int) {
	var e *core.Error
	if errors.As(err, &e) {
		switch e.Code {
		case "format":
			if e.Line > 0 {
				return p.T("import.error.format_line", "line", e.Line), http.StatusUnprocessableEntity
			}
			return p.T("import.error.format"), http.StatusUnprocessableEntity
		case "too_large":
			return p.T("import.error.too_large", "mb", maxImportFile>>20), http.StatusRequestEntityTooLarge
		case "too_many":
			return p.T("import.error.too_many"), http.StatusUnprocessableEntity
		case "empty":
			return p.T("import.error.empty"), http.StatusUnprocessableEntity
		case "no_source":
			return p.T("import.server.none"), http.StatusConflict
		case "source_unavailable":
			return p.T("import.error.source"), http.StatusServiceUnavailable
		}
	}
	if errors.Is(err, core.ErrBusy) {
		return p.T("import.error.busy"), http.StatusServiceUnavailable
	}
	return "", 0
}

func (h *Handler) importServer(w http.ResponseWriter, r *http.Request) {
	p, ok := h.importAction(w, r)
	if !ok {
		return
	}
	update, ok := checkbox(r.PostForm.Get("update"))
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	longAnswer(w, 0)
	check, err := h.core.AdminImportCheck(r.Context(), p.who, core.ImportInput{Format: core.ImportServer, Update: update})
	if err != nil {
		st := importState{ServerUpdate: update}
		if msg, status := checkRefusal(p, err); msg != "" {
			st.ServerError = msg
			h.importForm(w, r, p, st, status)
			return
		}
		h.importRefused(w, r, err)
		return
	}
	web.Redirect(w, checkHref(check.ID, false))
}

// checkbox reads a box of a form: "" is off, "on" is on.
func checkbox(v string) (on, ok bool) {
	return v == "on", v == "" || v == "on"
}

// checkHref is the address of the report of a check; changed says the
// directory changed after the check before.
func checkHref(id string, changed bool) string {
	q := url.Values{"id": {id}}
	if changed {
		q.Set("changed", "1")
	}
	return pathImportCheck + "?" + q.Encode()
}

// importUpload is the form of a file.
type importUpload struct {
	file       bool
	name       string
	data       []byte
	tree, unit string
	update     bool
}

func (h *Handler) importFile(w http.ResponseWriter, r *http.Request) {
	if id, _ := h.cookies.Session(r); id == "" {
		web.Redirect(w, pathSignIn)
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	// The session and the role are checked before the file is read; the
	// token of the form comes first in it and is checked before the file.
	p, ok := h.importPanel(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	longAnswer(w, importRead)
	f, err := readUpload(mr, func(token string) bool { return h.cookies.CheckSessionToken(r, token) })
	switch {
	case errors.Is(err, errImportToken):
		h.Fail(w, r, http.StatusForbidden)
		return
	case errors.Is(err, errImportTooLarge):
		st := importState{FileError: p.T("import.error.too_large", "mb", maxImportFile>>20)}
		h.importForm(w, r, p, st, http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	st, format := f.state(p)
	if st.FileError != "" || st.UnitError != "" {
		h.importForm(w, r, p, st, http.StatusUnprocessableEntity)
		return
	}
	in := core.ImportInput{Format: format, Update: f.update, Name: f.name, Data: f.data}
	if st.OneUnit {
		in.Unit = f.unit
	}
	check, err := h.core.AdminImportCheck(r.Context(), p.who, in)
	if err != nil {
		h.fileRefused(w, r, p, st, err)
		return
	}
	web.Redirect(w, checkHref(check.ID, false))
}

// state returns the form of a file as the page shows it again, with the
// errors of its fields, and the format of the file.
func (f importUpload) state(p *panelPage) (importState, string) {
	st := importState{FileUpdate: f.update, OneUnit: f.tree == treeUnit, Unit: f.unit}
	format := uploadFormat(f.name)
	switch {
	case !f.file || (f.name == "" && len(f.data) == 0):
		st.FileError = p.T("import.error.no_file")
	case format == "":
		st.FileError = p.T("import.error.kind")
	case len(f.data) == 0:
		st.FileError = p.T("import.error.empty")
	}
	if st.OneUnit && f.unit == "" {
		st.UnitError = p.T("import.error.unit")
	}
	return st, format
}

// fileRefused shows the form of a file again with the refusal of its
// check, or the page of the refusal.
func (h *Handler) fileRefused(w http.ResponseWriter, r *http.Request, p *panelPage, st importState, err error) {
	if msg, status := checkRefusal(p, err); msg != "" {
		st.FileError = msg
		h.importForm(w, r, p, st, status)
		return
	}
	var e *core.Error
	if errors.As(err, &e) && e.Status == http.StatusNotFound {
		// The unit was deleted after the page was shown.
		st.UnitError = p.T("import.error.unit")
		h.importForm(w, r, p, st, http.StatusConflict)
		return
	}
	h.importRefused(w, r, err)
}

// readUpload reads the form of a file part by part: the token first,
// then the file and the choices. tokenOK checks the token.
func readUpload(mr *multipart.Reader, tokenOK func(string) bool) (importUpload, error) {
	var f importUpload
	seen := map[string]bool{}
	for i := 0; ; i++ {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return f, uploadError(err)
		}
		name := part.FormName()
		switch {
		case i == 0 && name != "csrf":
			return f, errImportToken
		case i >= maxImportParts || seen[name]:
			return f, errImportForm
		}
		seen[name] = true
		if name == "file" {
			f.file, f.name = true, part.FileName()
			if f.data, err = readPart(part, maxImportFile, errImportTooLarge); err != nil {
				return f, err
			}
			continue
		}
		raw, err := readPart(part, maxImportField, errImportForm)
		if err != nil {
			return f, err
		}
		if err := f.set(name, string(raw), tokenOK); err != nil {
			return f, err
		}
	}
	switch {
	case !seen["csrf"]:
		return f, errImportToken
	case f.tree != "" && f.tree != treeSame && f.tree != treeUnit, !idOK(f.unit):
		return f, errImportForm
	}
	return f, nil
}

// readPart reads a part of at most limit bytes; a longer part is tooLong.
func readPart(part *multipart.Part, limit int64, tooLong error) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(part, limit+1))
	switch {
	case err != nil:
		return nil, uploadError(err)
	case int64(len(b)) > limit:
		return nil, tooLong
	}
	return b, nil
}

// set takes a field of the form other than the file.
func (f *importUpload) set(name, v string, tokenOK func(string) bool) error {
	switch name {
	case "csrf":
		if !tokenOK(v) {
			return errImportToken
		}
	case "tree":
		f.tree = v
	case "unit":
		f.unit = v
	case "update":
		on, ok := checkbox(v)
		if !ok {
			return errImportForm
		}
		f.update = on
	default:
		return errImportForm
	}
	return nil
}

// uploadError is the refusal of a form that could not be read: too large
// when it passed the bound of the body.
func uploadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return errImportTooLarge
	}
	return errImportForm
}

// uploadFormat is the format of a file by its name; "" for a name the
// import does not read.
func uploadFormat(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".ldif", ".ldi":
		return core.ImportLDIF
	case ".csv":
		return core.ImportCSV
	}
	return ""
}

// checkID reports a name of a check the pages may carry.
func checkID(id string) bool {
	if id == "" || len(id) > maxCheckID {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (h *Handler) importReport(w http.ResponseWriter, r *http.Request) {
	p, ok := h.importPanel(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	id := q.Get("id")
	if !checkID(id) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	check, err := h.core.AdminImportKept(r.Context(), p.who, id)
	if err != nil {
		h.checkGone(w, r, err)
		return
	}
	if q.Get("changed") == "1" {
		p.Error = p.T("import.changed")
	}
	h.reportPage(w, r, p, check, "", http.StatusOK)
}

// checkGone answers a check the core no longer keeps by the Import page;
// anything else as the forms of the import do.
func (h *Handler) checkGone(w http.ResponseWriter, r *http.Request, err error) {
	var e *core.Error
	if errors.As(err, &e) && e.Code == "expired" {
		web.Redirect(w, withNotice(pathImport, "import-expired"))
		return
	}
	h.importRefused(w, r, err)
}

func (h *Handler) importRun(w http.ResponseWriter, r *http.Request) {
	p, ok := h.importAction(w, r)
	if !ok {
		return
	}
	id, confirm := r.PostForm.Get("id"), r.PostForm.Get("confirm")
	if !checkID(id) || confirm == "" || len(confirm) > maxConfirm {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	code, codeOK := codeField(r)
	if !codeOK {
		p.Timer = nil
		h.reportAgain(w, r, p, id, p.T("dir.code.refused"))
		return
	}
	longAnswer(w, 0)
	done, err := h.core.AdminImport(r.Context(), p.who, id, confirm, code)
	if err == nil {
		web.Redirect(w, doneHref(done))
		return
	}
	if msg := codeRefusal(p, err); msg != "" {
		h.reportAgain(w, r, p, id, msg)
		return
	}
	var e *core.Error
	if errors.As(err, &e) && (e.Code == "changed" || e.Code == "confirm") && e.Import != nil && checkID(e.Import.ID) {
		web.Redirect(w, checkHref(e.Import.ID, true))
		return
	}
	h.checkGone(w, r, err)
}

// doneHref is the address of the Import page after an import.
func doneHref(done core.ImportCheck) string {
	q := url.Values{"notice": {"import-done"}}
	if rep := done.Report; rep != nil {
		q.Set("created", strconv.Itoa(rep.Units.Create+rep.Users.Create+rep.Groups.Create))
		q.Set("updated", strconv.Itoa(rep.Units.Update+rep.Users.Update+rep.Groups.Update))
		q.Set("skipped", strconv.Itoa(rep.Units.Skip+rep.Users.Skip+rep.Groups.Skip))
		if rep.Passwords.Failed > 0 {
			q.Set("failed", strconv.Itoa(rep.Passwords.Failed))
		}
	}
	return pathImport + "?" + q.Encode()
}

// reportAgain shows the report of a check again with the refusal of the
// 2FA code.
func (h *Handler) reportAgain(w http.ResponseWriter, r *http.Request, p *panelPage, id, codeError string) {
	check, err := h.core.AdminImportKept(r.Context(), p.who, id)
	if err != nil {
		h.checkGone(w, r, err)
		return
	}
	h.reportPage(w, r, p, check, codeError, http.StatusForbidden)
}
