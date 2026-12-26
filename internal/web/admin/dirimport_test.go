package admin

import (
	"bytes"
	"errors"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// uploadPart is one part of the form of a file, in the order a browser
// sends it; file names the file of a part that carries one.
type uploadPart struct{ name, file, value string }

// upload sends the form of a file as a browser does.
func (e *env) upload(parts []uploadPart) resp {
	e.t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for _, p := range parts {
		var w io.Writer
		var err error
		if p.name == "file" {
			w, err = mw.CreateFormFile(p.name, p.file)
		} else {
			w, err = mw.CreateFormField(p.name)
		}
		if err == nil {
			_, err = io.WriteString(w, p.value)
		}
		if err != nil {
			e.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		e.t.Fatal(err)
	}
	return e.send(http.MethodPost, pathImportFile, mw.FormDataContentType(), &b)
}

// fileParts is the form of a file with the token of the session first.
func (e *env) fileParts(name, data string, more ...uploadPart) []uploadPart {
	return append([]uploadPart{{name: "csrf", value: e.cookies[cookieCSRF]}, {name: "file", file: name, value: data}}, more...)
}

const sampleFile = "dn: uid=n.melnyk,ou=sales,dc=old,dc=example,dc=org\nobjectClass: person\nuid: n.melnyk\nsn: Melnyk\n"

// TestImport_FileCheckAndRun: a file is checked, its report is shown at
// an address of its own, and the import runs with the 2FA code.
func TestImport_FileCheckAndRun(t *testing.T) {
	t.Parallel()
	e := importEnv(t, "en")
	r := e.upload(e.fileParts("people.ldif", sampleFile, uploadPart{name: "tree", value: treeUnit},
		uploadPart{name: "unit", value: ouPeople}, uploadPart{name: "update", value: "on"}))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != checkHref(testCheckID, false) {
		t.Fatalf("check: %d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
	}
	e.core.mu.Lock()
	in := e.core.imp.in
	e.core.mu.Unlock()
	if in.Format != core.ImportLDIF || in.Unit != ouPeople || !in.Update || in.Name != "people.ldif" || string(in.Data) != sampleFile {
		t.Errorf("the core was asked %+v", in)
	}
	r = e.get(checkHref(testCheckID, false))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="confirm" value="`+testConfirm+`"`) || !strings.Contains(r.body, `name="code"`) {
		t.Fatalf("report: %d\n%s", r.Code, r.body)
	}
	e.has(r, "import.check")
	if !strings.Contains(r.body, template.HTMLEscapeString(e.text("import.run_both", "created", 398, "updated", 4))) {
		t.Error("the button does not say what the import does")
	}
	r = e.act(pathImportRun, url.Values{"id": {testCheckID}, "confirm": {testConfirm}, "code": {testCode}})
	want := pathImport + "?created=398&notice=import-done&skipped=5&updated=3"
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != want {
		t.Fatalf("run: %d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
	}
	r = e.get(want)
	cat := e.h.Renderer().Bundle().Catalog("en")
	if !strings.Contains(r.body, cat.N("import.done", 398, "updated", 3, "skipped", 5)) {
		t.Errorf("the page does not say what was imported:\n%s", r.body)
	}
	// The report is gone once imported: a second press, Back or a
	// refresh leads to the Import page.
	r = e.act(pathImportRun, url.Values{"id": {testCheckID}, "confirm": {testConfirm}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != withNotice(pathImport, "import-expired") {
		t.Errorf("a second import: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(checkHref(testCheckID, false))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != withNotice(pathImport, "import-expired") {
		t.Errorf("the report after the import: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(withNotice(pathImport, "import-expired")), "import.expired")
	e.core.mu.Lock()
	ran := e.core.imp.ran
	e.core.mu.Unlock()
	if ran != 1 {
		t.Errorf("%d imports", ran)
	}
}

// TestImport_FileRefusals: what the form of a file refuses, and that the
// core is not asked then.
func TestImport_FileRefusals(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("a", maxImportFile+1)
	cases := []struct {
		name   string
		parts  func(e *env) []uploadPart
		status int
		key    string
	}{
		{"file before the token", func(e *env) []uploadPart {
			return []uploadPart{{name: "file", file: "a.ldif", value: sampleFile}, {name: "csrf", value: e.cookies[cookieCSRF]}}
		}, http.StatusForbidden, ""},
		{"wrong token", func(*env) []uploadPart {
			return []uploadPart{{name: "csrf", value: "nope"}, {name: "file", file: "a.ldif", value: sampleFile}}
		}, http.StatusForbidden, ""},
		{"no token", func(*env) []uploadPart { return nil }, http.StatusForbidden, ""},
		{"no file", func(e *env) []uploadPart { return e.fileParts("", "") }, http.StatusUnprocessableEntity, "import.error.no_file"},
		{"no file part", func(e *env) []uploadPart { return []uploadPart{{name: "csrf", value: e.cookies[cookieCSRF]}} },
			http.StatusUnprocessableEntity, "import.error.no_file"},
		{"other kind", func(e *env) []uploadPart { return e.fileParts("people.xlsx", sampleFile) },
			http.StatusUnprocessableEntity, "import.error.kind"},
		{"empty", func(e *env) []uploadPart { return e.fileParts("people.csv", "") }, http.StatusUnprocessableEntity, "import.error.empty"},
		{"too large", func(e *env) []uploadPart { return e.fileParts("people.ldif", big) }, http.StatusRequestEntityTooLarge, ""},
		{"one unit without a unit", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "tree", value: treeUnit}, uploadPart{name: "unit", value: ""})
		}, http.StatusUnprocessableEntity, "import.error.unit"},
		{"bad tree", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "tree", value: "all"})
		}, http.StatusBadRequest, ""},
		{"bad unit", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "tree", value: treeUnit}, uploadPart{name: "unit", value: "a/b"})
		}, http.StatusBadRequest, ""},
		{"bad box", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "update", value: "yes"})
		}, http.StatusBadRequest, ""},
		{"unknown field", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "format", value: "ldif"})
		}, http.StatusBadRequest, ""},
		{"a field twice", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "file", file: "b.ldif", value: sampleFile})
		}, http.StatusBadRequest, ""},
		{"long field", func(e *env) []uploadPart {
			return e.fileParts("people.ldif", sampleFile, uploadPart{name: "unit", value: strings.Repeat("a", maxImportField+1)})
		}, http.StatusBadRequest, ""},
		{"too many parts", func(e *env) []uploadPart {
			parts := e.fileParts("people.ldif", sampleFile)
			for i := range maxImportParts {
				parts = append(parts, uploadPart{name: "x" + strings.Repeat("y", i)})
			}
			return parts
		}, http.StatusBadRequest, ""},
	}
	for _, c := range cases {
		e := importEnv(t, "en")
		r := e.upload(c.parts(e))
		if r.Code != c.status {
			t.Errorf("%s: %d, want %d", c.name, r.Code, c.status)
		}
		if c.key != "" {
			e.has(r, c.key)
		}
		if c.status == http.StatusRequestEntityTooLarge && !strings.Contains(r.body, e.text("import.error.too_large", "mb", 10)) {
			t.Errorf("%s: no refusal on the page", c.name)
		}
		if n := e.core.called("import-check"); n != 0 {
			t.Errorf("%s: the core was asked", c.name)
		}
	}
	// Not a form of a file at all.
	e := importEnv(t, "en")
	if r := e.act(pathImportFile, url.Values{}); r.Code != http.StatusBadRequest {
		t.Errorf("a plain form: %d", r.Code)
	}
}

// TestImport_CheckRefusals: the refusals of the core are shown by the
// form that asked.
func TestImport_CheckRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		err    error
		server bool
		status int
		text   func(e *env) string
	}{
		{"format", &core.Error{Status: http.StatusBadRequest, Code: "format", Line: 7}, false, http.StatusUnprocessableEntity,
			func(e *env) string { return e.text("import.error.format_line", "line", 7) }},
		{"format without a line", &core.Error{Status: http.StatusBadRequest, Code: "format"}, false, http.StatusUnprocessableEntity,
			func(e *env) string { return e.text("import.error.format") }},
		{"busy", &core.Error{Status: http.StatusServiceUnavailable, Code: "busy"}, false, http.StatusServiceUnavailable,
			func(e *env) string { return e.text("import.error.busy") }},
		{"too many", &core.Error{Status: http.StatusUnprocessableEntity, Code: "too_many"}, false, http.StatusUnprocessableEntity,
			func(e *env) string { return e.text("import.error.too_many") }},
		{"unit gone", &core.Error{Status: http.StatusNotFound, Code: "not_found"}, false, http.StatusConflict,
			func(e *env) string { return e.text("import.error.unit") }},
		{"server down", &core.Error{Status: http.StatusBadGateway, Code: "source_unavailable"}, true, http.StatusServiceUnavailable,
			func(e *env) string { return e.text("import.error.source") }},
		{"no server", &core.Error{Status: http.StatusConflict, Code: "no_source"}, true, http.StatusConflict,
			func(e *env) string { return e.text("import.server.none") }},
	}
	for _, c := range cases {
		e := importEnv(t, "en")
		e.core.set(func(f *fakeCore) { f.imp.checkErr = c.err })
		var r resp
		if c.server {
			r = e.act(pathImportServer, url.Values{"update": {"on"}})
		} else {
			r = e.upload(e.fileParts("people.ldif", sampleFile, uploadPart{name: "update", value: "on"}))
		}
		if r.Code != c.status || !strings.Contains(r.body, template.HTMLEscapeString(c.text(e))) {
			t.Errorf("%s: %d, want %d with %q", c.name, r.Code, c.status, c.text(e))
		}
		if !strings.Contains(r.body, `id="`+map[bool]string{false: "file-update", true: "src-update"}[c.server]+`" name="update" type="checkbox" value="on" aria-describedby`) ||
			!strings.Contains(r.body, `-update-hint" checked>`) {
			t.Errorf("%s: the box is not kept", c.name)
		}
	}
}

// TestImport_Server: the server is checked without a file, with the
// choice of the box.
func TestImport_Server(t *testing.T) {
	t.Parallel()
	e := importEnv(t, "en")
	r := e.get(pathImport)
	for _, s := range []string{"ldaps://dc1.corp.example.org", "dc=corp,dc=example,dc=org", "(&amp;(objectCategory=person)(objectClass=user))"} {
		if !strings.Contains(r.body, s) {
			t.Errorf("the page lacks %q", s)
		}
	}
	e.has(r, "import.kind_ad", "import.server.units_same", "import.server.submit", "import.file.submit")
	r = e.act(pathImportServer, url.Values{})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != checkHref(testCheckID, false) {
		t.Fatalf("check: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.core.mu.Lock()
	in := e.core.imp.in
	e.core.mu.Unlock()
	if in.Format != core.ImportServer || in.Update || len(in.Data) != 0 || in.Unit != "" {
		t.Errorf("the core was asked %+v", in)
	}
	if r := e.act(pathImportServer, url.Values{"update": {"1"}}); r.Code != http.StatusBadRequest {
		t.Errorf("a bad box: %d", r.Code)
	}
	if r := e.act(pathImportServer, url.Values{"csrf": {"nope"}}); r.Code != http.StatusForbidden {
		t.Errorf("a wrong token: %d", r.Code)
	}
	// Without a server of the configuration the section says so and has
	// no form.
	e.core.set(func(f *fakeCore) { f.imp.info.Source = nil })
	r = e.get(pathImport)
	e.has(r, "import.server.none")
	if strings.Contains(r.body, `action="/import/server"`) {
		t.Error("a form of the server without a server")
	}
	// A server whose units go into one unit names it.
	e.core.set(func(f *fakeCore) {
		f.imp.info.Source = &core.ImportSource{URL: "ldap://ldap.example.org", Kind: "generic", TargetOU: "ou=moved,dc=example,dc=org"}
	})
	r = e.get(pathImport)
	e.has(r, "import.kind_generic")
	e.hasNot(r, "import.server.units_same")
	if !strings.Contains(r.body, "ou=moved,dc=example,dc=org") {
		t.Error("the unit of the server is not shown")
	}
}

// TestImport_Roles: only the role Administrator opens the page, checks
// and imports (SPEC §42.1).
func TestImport_Roles(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleViewer, core.RoleOperator} {
		e := importEnv(t, "en")
		e.core.set(func(f *fakeCore) { f.role = role; f.imp.kept = true })
		r := e.get(pathImport)
		if r.Code != http.StatusForbidden || strings.Contains(r.body, "<form class=\"form-stack\"") {
			t.Errorf("%s: %d, or forms shown", role, r.Code)
		}
		e.hasNot(r, "import.server.title", "import.moved.title")
		if r := e.act(pathImportServer, url.Values{}); r.Code != http.StatusForbidden {
			t.Errorf("%s: server check %d", role, r.Code)
		}
		if r := e.upload(e.fileParts("people.ldif", sampleFile)); r.Code != http.StatusForbidden {
			t.Errorf("%s: file check %d", role, r.Code)
		}
		if r := e.get(checkHref(testCheckID, false)); r.Code != http.StatusForbidden {
			t.Errorf("%s: report %d", role, r.Code)
		}
		if r := e.act(pathImportRun, url.Values{"id": {testCheckID}, "confirm": {testConfirm}, "code": {testCode}}); r.Code != http.StatusForbidden {
			t.Errorf("%s: import %d", role, r.Code)
		}
		if n := e.core.called("import-check") + e.core.called("import "); n != 0 {
			t.Errorf("%s: the core was asked %d times", role, n)
		}
	}
}

// TestImport_OutsideStandalone: the page and its menu entry exist in
// standalone only.
func TestImport_OutsideStandalone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	if strings.Contains(r.body, `href="/import"`) {
		t.Error("the menu has the import outside standalone")
	}
	for _, target := range []string{pathImport, checkHref(testCheckID, false)} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
	if r := e.act(pathImportServer, url.Values{}); r.Code != http.StatusNotFound {
		t.Errorf("server check: %d", r.Code)
	}
	if r := e.upload(e.fileParts("people.ldif", sampleFile)); r.Code != http.StatusNotFound {
		t.Errorf("file check: %d", r.Code)
	}
	// Signed out, a file is not read.
	e = importEnv(t, "en")
	parts := e.fileParts("people.ldif", sampleFile)
	delete(e.cookies, cookieSession)
	if r := e.upload(parts); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Errorf("signed out: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestImport_RunRefusals: a refused code shows the report again; a check
// that no longer holds shows the new report.
func TestImport_RunRefusals(t *testing.T) {
	t.Parallel()
	e := importEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.imp.kept = true })
	run := url.Values{"id": {testCheckID}, "confirm": {testConfirm}}
	for _, code := range []string{"", "12345a", "654321"} {
		form := url.Values{"id": run["id"], "confirm": run["confirm"], "code": {code}}
		r := e.act(pathImportRun, form)
		key := "dir.code.refused"
		if code == "" {
			key = "dir.code.expired"
		}
		if r.Code != http.StatusForbidden || !strings.Contains(r.body, `name="confirm" value="`+testConfirm+`"`) {
			t.Errorf("code %q: %d", code, r.Code)
		}
		e.has(r, key)
	}
	for _, form := range []url.Values{{"id": {"x/y"}, "confirm": run["confirm"]}, {"id": run["id"]},
		{"id": run["id"], "confirm": {strings.Repeat("c", maxConfirm+1)}}} {
		if r := e.act(pathImportRun, form); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", form, r.Code)
		}
	}
	// The directory changed: the new check is shown at its own address.
	r := e.act(pathImportRun, url.Values{"id": run["id"], "confirm": {"old"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != checkHref(newCheckID, true) {
		t.Fatalf("changed: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(checkHref(newCheckID, true))
	e.has(r, "import.changed")
	if !strings.Contains(r.body, `name="id" value="`+newCheckID+`"`) {
		t.Error("the new report does not import the new check")
	}
	// Another failure of the core.
	e.core.set(func(f *fakeCore) { f.imp.runErr = errors.Join(core.ErrUnavailable, errors.New("down")) })
	if r := e.act(pathImportRun, url.Values{"id": {newCheckID}, "confirm": {"confirm-2"}, "code": {testCode}}); r.Code != http.StatusServiceUnavailable {
		t.Errorf("core down: %d", r.Code)
	}
	if r := e.get(pathImportCheck + "?id=XYZ"); r.Code != http.StatusBadRequest {
		t.Errorf("a bad id: %d", r.Code)
	}
}

// TestImport_ReportTexts: every reason of a report has its text, the
// lists say how many they leave out, and a check that changes nothing
// has no button.
func TestImport_ReportTexts(t *testing.T) {
	t.Parallel()
	e := importEnv(t, "en")
	user, group := core.ImportUser, core.ImportGroup
	items := []struct {
		it   core.ImportItem
		key  string
		args []any
	}{
		{core.ImportItem{Kind: group, Name: "g", Reason: "exists", Field: "cn", Value: "g"}, "import.why.exists_cn", []any{"value", "g"}},
		{core.ImportItem{Kind: user, Name: "u", Reason: "exists", Field: "employeeNumber", Value: "7"}, "import.why.exists",
			[]any{"field", e.text("dir.form.emp"), "value", "7"}},
		{core.ImportItem{Kind: user, Name: "u", Reason: "invalid", Field: "mail", Value: "x"}, "import.why.invalid",
			[]any{"field", e.text("dir.form.mail"), "value", "x"}},
		{core.ImportItem{Kind: user, Name: "u", Reason: "invalid", Field: "telephoneNumber"}, "import.why.invalid_any",
			[]any{"field", e.text("dir.form.phones")}},
		{core.ImportItem{Kind: user, Name: "u", Reason: "required", Field: "uid"}, "import.why.required_uid", nil},
		{core.ImportItem{Kind: group, Name: "", Reason: "required", Field: "cn"}, "import.why.required_cn", nil},
		{core.ImportItem{Kind: user, Name: "u", Reason: "required", Field: "badge"}, "import.why.required", []any{"field", "badge"}},
		{core.ImportItem{Kind: user, Name: "u", Reason: "duplicate", Field: "uid", Value: "u"}, "import.why.duplicate_uid", []any{"value", "u"}},
		{core.ImportItem{Kind: group, Name: "g", Reason: "duplicate", Field: "cn", Value: "g"}, "import.why.duplicate_cn", []any{"value", "g"}},
		{core.ImportItem{Kind: core.ImportUnit, Name: "x", Reason: "duplicate"}, "import.why.duplicate", nil},
		{core.ImportItem{Kind: group, Name: "old", Reason: "marked", Field: "cn"}, "import.why.marked_cn", []any{"name", "old"}},
		{core.ImportItem{Kind: user, Name: "u", Reason: "marked"}, "import.why.marked", nil},
		{core.ImportItem{Kind: user, Name: "u", Reason: "differs", Fields: []string{"title", "mail"}}, "import.why.differs",
			[]any{"fields", e.text("dir.form.title") + ", " + e.text("dir.form.mail")}},
		{core.ImportItem{Kind: user, Name: "pc", Reason: "computer"}, "import.why.computer", nil},
		{core.ImportItem{Kind: user, Name: "u", Reason: "unit"}, "import.why.unit", nil},
		{core.ImportItem{Kind: user, Name: "u", Reason: "kind"}, "import.why.kind", nil},
		{core.ImportItem{Kind: core.ImportUnit, Name: "x", Reason: "in_use"}, "import.why.in_use", nil},
		{core.ImportItem{Kind: core.ImportUnit, Name: "a/b", Reason: "depth"}, "import.why.depth", nil},
		{core.ImportItem{Kind: user, Name: "u", Reason: "refused", Message: "a message of the core"}, "import.why.refused", nil},
	}
	e.core.set(func(f *fakeCore) {
		f.imp.kept = true
		rep := *f.imp.check.Report
		rep.Skipped = nil
		for _, c := range items {
			rep.Skipped = append(rep.Skipped, c.it)
		}
		rep.NotMoved = []core.ImportNotMoved{{Kind: core.ImportGroup, Attr: "info", Entries: 2, Reason: "more_values"},
			{Kind: core.ImportUnit, Attr: "st", Entries: 1, Reason: "bad_value"},
			{Kind: user, Attr: "pwdAccountLockedTime", Entries: 1, Reason: "lockout"}}
		rep.Notes = []core.ImportItem{{Kind: group, Name: "team", DN: "uid=gone,dc=old,dc=example,dc=org", Reason: "member_missing"},
			{Kind: group, Name: "team", DN: "uid=pc,dc=old,dc=example,dc=org", Reason: "member_skipped"},
			{Kind: group, Name: "ops", Reason: "members"}}
		rep.Passwords = core.ImportPasswords{Moved: 1, Kept: 2, Without: 3, Unsafe: []core.ImportUnsafe{
			{Scheme: "{PBKDF2}", Reason: "unknown", Accounts: []string{"p.user"}}, {Scheme: "other", Reason: "unknown", Accounts: []string{"o.user"}},
			{Scheme: "{CRYPT}", Reason: "cost", Accounts: []string{"c.user"}}}}
		rep.Matched = []core.ImportItem{{Kind: user, Name: "ann", Reason: "same_login"}, {Kind: user, Name: "bob", Reason: "later"},
			{Kind: user, Name: "eve", Reason: "password_left"}, {Kind: user, Name: "mia", Reason: "password_moved"}}
		rep.Roles = []core.ImportItem{{Kind: user, Name: "cid", Reason: "role_lost", Field: "cn=it,dc=example,dc=org"}, {Kind: user, Name: "dee", Reason: "later"}}
		rep.Updated = []core.ImportItem{{Kind: user, Name: "eve", Fields: []string{"disabled"}, State: "disabled"}, {Kind: user, Name: "fay", Fields: []string{"expires"}, State: "expired"},
			{Kind: group, Name: "team", Fields: []string{"member"}, Added: []string{"eve", "fay"}, AddedMore: 7}}
		f.imp.check.Report = &rep
		f.imp.check.Omitted = core.ImportOmitted{Skipped: 3, NotMoved: 4, Accounts: 5, Matched: 6, Roles: 8}
		f.imp.info.Source = nil
	})
	r := e.get(checkHref(testCheckID, false))
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	for _, c := range items {
		if want := template.HTMLEscapeString(e.text(c.key, c.args...)); !strings.Contains(r.body, want) {
			t.Errorf("%s: the page lacks %q", c.key, want)
		}
	}
	if strings.Contains(r.body, "a message of the core") {
		t.Error("the page shows a message of the core")
	}
	cat := e.h.Renderer().Bundle().Catalog("en")
	for _, want := range []string{
		cat.T("import.skipped", "n", len(items)+3), cat.N("import.more", 3), cat.N("import.more_fields", 4), cat.N("import.more_users", 5),
		cat.N("import.entries.group", 2), cat.N("import.entries.ou", 1), cat.T("import.nm.more_values"), cat.T("import.nm.bad_value"), cat.T("import.nm.lockout"),
		cat.T("import.note.member_missing"), cat.T("import.note.member_skipped"), cat.T("import.note.members"), "uid=gone,dc=old,dc=example,dc=org",
		cat.T("import.pw.kept"), cat.T("import.pw.no_capture"), cat.T("import.pw.unsafe_lead_other"), cat.T("import.pw.unsupported"),
		cat.T("import.matched.title", "n", 10), cat.T("import.matched.same_login"), cat.T("import.matched.any"), cat.T("import.matched.password_left"), cat.T("import.matched.password_moved"), cat.N("import.more", 6),
		cat.T("import.roles.title", "n", 10), cat.T("import.roles.lost"), cat.T("import.roles.any"), "cn=it,dc=example,dc=org", cat.N("import.more", 8),
		cat.T("import.state.disabled"), cat.T("import.state.expired"), cat.N("import.members_more", 7, "names", "eve, fay"),
		cat.T("import.pw.cost"), cat.T("import.pw.unknown"), "{PBKDF2}", cat.T("import.heading_file", "name", "people.ldif"),
	} {
		if !strings.Contains(r.body, template.HTMLEscapeString(want)) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// 3 unsafe and 5 left out: 8 not moved, 11 without a password.
	if !strings.Contains(r.body, "<dd>8</dd>") || !strings.Contains(r.body, "<dd>11</dd>") {
		t.Error("the counts of the passwords are wrong")
	}
	// A check of the server that changes nothing.
	e.core.set(func(f *fakeCore) {
		f.imp.check.Format, f.imp.check.Name, f.imp.check.Confirm = core.ImportServer, "", ""
		f.imp.check.Omitted = core.ImportOmitted{}
		rep := core.ImportReport{Format: core.ImportServer, Users: core.ImportCounts{Unchanged: 4}}
		f.imp.check.Report = &rep
	})
	r = e.get(checkHref(testCheckID, false))
	e.has(r, "import.nothing", "import.back", "import.heading_server_any", "import.tree.server_same", "import.update_on")
	if strings.Contains(r.body, `action="/import/run"`) || strings.Contains(r.body, `id="pw-h"`) {
		t.Error("a check that changes nothing can be imported or counts passwords")
	}
	// The state of the accounts: absent for a table and without users, a
	// warning when no account has one.
	for _, c := range []struct {
		state       *core.ImportState
		shown, none bool
	}{{nil, false, false}, {&core.ImportState{}, false, false}, {&core.ImportState{Users: 5, Ends: 2}, true, true}, {&core.ImportState{Users: 5, Known: 1}, true, false}} {
		e.core.set(func(f *fakeCore) {
			rep := *f.imp.check.Report
			rep.State = c.state
			f.imp.check.Report = &rep
		})
		r = e.get(checkHref(testCheckID, false))
		if got := strings.Contains(r.body, `id="st-h"`); got != c.shown {
			t.Errorf("%+v: the section is shown: %v", c.state, got)
		}
		if got := strings.Contains(r.body, template.HTMLEscapeString(cat.T("import.access.none"))); got != c.none {
			t.Errorf("%+v: the warning is shown: %v", c.state, got)
		}
	}
}

// TestImport_DoneNotice: the Import page after an import says what it did
// and which passwords failed; a forged count reads as nothing.
func TestImport_DoneNotice(t *testing.T) {
	t.Parallel()
	e := importEnv(t, "en")
	cat := e.h.Renderer().Bundle().Catalog("en")
	r := e.get(pathImport + "?notice=import-done&created=1&updated=0&skipped=0&failed=2")
	if !strings.Contains(r.body, cat.N("import.done", 1, "updated", 0, "skipped", 0)) || !strings.Contains(r.body, cat.N("import.failed", 2)) {
		t.Errorf("the notice:\n%s", r.body)
	}
	r = e.get(pathImport + "?notice=import-done&created=-4&updated=x&skipped=99999999999")
	if !strings.Contains(r.body, cat.N("import.done", 0, "updated", 0, "skipped", 0)) {
		t.Errorf("forged counts:\n%s", r.body)
	}
}

// TestImport_Capture: the administrator sets the last day passwords of
// moved users are kept at sign-in and returns it to the configuration
// file; a day that does not parse is refused before the core is asked.
func TestImport_Capture(t *testing.T) {
	t.Parallel()
	e := importEnv(t, "en")
	r := e.get(pathImport)
	e.has(r, "import.moved.title", "import.moved.lead", "import.moved.stored", "import.moved.later", "import.moved.save", "import.moved.reset", "import.moved.note")
	if !strings.Contains(r.body, `href="/users?filter=moved_no_password"`) || !strings.Contains(r.body, `value="2027-01-31"`) {
		t.Error("the page lacks the list of users without a password or the day")
	}
	day, _ := endOfDay("2027-02-15")
	r = e.act(pathImportCapture, url.Values{"until": {" 2027-02-15 "}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/import?notice=capture" {
		t.Fatalf("set: %d %q", r.Code, r.Header().Get("Location"))
	}
	if e.core.called("import-capture "+untilText(&day)) != 1 {
		t.Errorf("the core was not asked; calls: %v", e.core.calls)
	}
	e.has(e.get("/import?notice=capture"), "done.capture", "import.moved.stored")
	r = e.act(pathImportCapture, url.Values{"until": {"2027-02-15"}, "reset": {"1"}})
	if r.Code != http.StatusSeeOther || e.core.called("import-capture reset") != 1 {
		t.Fatalf("reset: %d %v", r.Code, e.core.calls)
	}
	r = e.get(pathImport)
	e.has(r, "import.moved.configured")
	if strings.Contains(r.body, `name="reset"`) || !strings.Contains(r.body, `value="2027-01-15"`) {
		t.Error("the day of the configuration file offers to return to it, or is not shown")
	}
	for _, value := range []string{"", "15.02.2027", "2027-02-30", strings.Repeat("9", 600)} {
		r := e.act(pathImportCapture, url.Values{"until": {value}})
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="cu-error"`) || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%q: %d", value, r.Code)
		}
		e.has(r, "import.moved.error")
	}
	if n := e.core.called("import-capture"); n != 2 {
		t.Errorf("%d calls of the core, want 2", n)
	}
	// A sensitive action: an old 2FA check asks for a code first.
	e.core.set(func(f *fakeCore) { f.stale = true })
	if r := e.act(pathImportCapture, url.Values{"until": {"2027-02-15"}}); r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) {
		t.Errorf("stale: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) { f.stale = false })
	// A later day is confirmed on the server: the draft carries it, and
	// the return to a later day of the configuration file as well.
	e.core.set(func(f *fakeCore) {
		f.imp.confirm = true
		f.drafts.keys = map[string]core.KeyInfo{keyCapture: {Key: keyCapture, Type: "string", Critical: true}}
	})
	for i, form := range []url.Values{{"until": {"2027-02-15"}}, {"until": {"2027-02-15"}, "reset": {"1"}}} {
		if r := e.act(pathImportCapture, form); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice=capture" {
			t.Fatalf("%d: %d %q", i, r.Code, r.Header().Get("Location"))
		}
	}
	if got := e.core.drafts.values[keyCapture]; got != strconv.Quote(untilText(&day)) || len(e.core.drafts.returned) != 1 {
		t.Errorf("the draft: %v, returned %v", got, e.core.drafts.returned)
	}
	e.has(e.get(pathDraft+"?notice=capture"), "draft.done.capture")
	e.core.set(func(f *fakeCore) { f.imp.confirm = false })
	// The server left the configuration meanwhile.
	e.core.set(func(f *fakeCore) { f.imp.info.Source = nil })
	if r := e.act(pathImportCapture, url.Values{"until": {"2027-02-15"}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/import?notice=changed" {
		t.Errorf("no server: %d %q", r.Code, r.Header().Get("Location"))
	}
	// Without a server the page counts the moved users only.
	r = e.get(pathImport)
	e.has(r, "import.moved.title", "import.moved.moved")
	e.hasNot(r, "import.moved.lead", "import.moved.note")
	if strings.Contains(r.body, `action="/import/capture"`) {
		t.Error("a form of the day without a server")
	}
	// Nobody moved and no server: no section; nobody without a password:
	// nothing to show.
	e.core.set(func(f *fakeCore) { f.imp.info.Passwords = &core.MovedPasswords{} })
	e.hasNot(e.get(pathImport), "import.moved.title")
	e.core.set(func(f *fakeCore) { f.imp.info.Passwords = &core.MovedPasswords{Moved: 3, Own: 3} })
	if r := e.get(pathImport); strings.Contains(r.body, "moved_no_password") {
		t.Error("a list of nobody")
	}
}

// TestImport_CaptureRoles: other roles do not change the day; outside
// standalone the form does not exist.
func TestImport_CaptureRoles(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleViewer, core.RoleOperator} {
		e := importEnv(t, "en")
		e.core.set(func(f *fakeCore) { f.role = role })
		if r := e.act(pathImportCapture, url.Values{"until": {"2027-02-15"}}); r.Code != http.StatusForbidden || e.core.called("import-capture") != 0 {
			t.Errorf("%s: %d", role, r.Code)
		}
	}
	e := newEnv(t)
	e.signIn()
	if r := e.act(pathImportCapture, url.Values{"until": {"2027-02-15"}}); r.Code != http.StatusNotFound {
		t.Errorf("outside standalone: %d", r.Code)
	}
}
