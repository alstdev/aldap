package main

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// t28dFile is a file of a unit and two users of an older directory.
const t28dFile = `dn: ou=staff,dc=example,dc=org
objectClass: organizationalUnit
ou: staff

dn: uid=o.koval,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: o.koval
givenName: Olena
sn: Koval
mail: o.koval@example.org

dn: uid=p.marchenko,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: p.marchenko
givenName: Petro
sn: Marchenko
`

// upload sends the file form of the Import page as a browser does: the
// token first, then the file and the other fields.
func (p *ownPanel) upload(name, data string, fields ...string) answer {
	p.t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	if err := mw.WriteField("csrf", p.cookies["__Host-aldap-admin-csrf"]); err != nil {
		p.t.Fatal(err)
	}
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := fw.Write([]byte(data)); err != nil {
		p.t.Fatal(err)
	}
	for i := 0; i+1 < len(fields); i += 2 {
		if err := mw.WriteField(fields[i], fields[i+1]); err != nil {
			p.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		p.t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, tPanelOrigin+"/import/file", &b)
	r.RemoteAddr = tBrowserAddr + ":40000"
	r.Header.Set("Accept-Language", "en")
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Origin", tPanelOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range p.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := httptest.NewRecorder()
	p.srv.ServeHTTP(w, r)
	return answer{status: w.Code, location: w.Header().Get("Location"), body: w.Body.String()}
}

// TestStage28d_ImportPage is TESTING 118 and 119 on the Import page of a
// real core: the emergency administrator checks a file, reads the report,
// imports it with the confirmation of the check, and checks the same
// file again, which changes nothing. A file of the size limit passes the
// web container and the core; a larger one is refused before the core.
func TestStage28d_ImportPage(t *testing.T) {
	p := startOwnPanel(t)
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)

	page := p.must("import", p.do(http.MethodGet, "/import", nil), http.StatusOK)
	if !strings.Contains(page.body, `enctype="multipart/form-data"`) || !strings.Contains(page.body, `action="/import/file"`) {
		t.Fatalf("the Import page:\n%s", page.body)
	}

	a := p.must("check", p.upload("staff.ldif", t28dFile, "tree", "same"), http.StatusSeeOther)
	if !strings.HasPrefix(a.location, "/import/check?id=") {
		t.Fatalf("the check: %s", a.location)
	}
	report := p.must("report", p.do(http.MethodGet, a.location, nil), http.StatusOK)
	for _, want := range []string{"Import from the file staff.ldif?", "o.koval", "p.marchenko", "Import: create 3"} {
		if !strings.Contains(report.body, want) {
			t.Fatalf("the report lacks %q:\n%s", want, report.body)
		}
	}
	run := formOf(t, report.body, "/import/run")
	if run.Get("id") == "" || run.Get("confirm") == "" {
		t.Fatalf("the form of the import: %v", run)
	}

	done := p.must("import", p.post("/import/run", run), http.StatusSeeOther)
	if u, err := url.Parse(done.location); err != nil || u.Path != "/import" || u.Query().Get("notice") != "import-done" || u.Query().Get("created") != "3" {
		t.Fatalf("the import: %s", done.location)
	}
	notice := p.must("done", p.do(http.MethodGet, done.location, nil), http.StatusOK)
	if !strings.Contains(notice.body, "Import done: 3 entries created, 0 updated, 0 skipped.") {
		t.Fatalf("the notice:\n%s", notice.body)
	}
	dir := p.must("directory", p.do(http.MethodGet, "/directory", nil), http.StatusOK)
	if !strings.Contains(dir.body, "staff") {
		t.Fatalf("the imported unit is not in the directory:\n%s", dir.body)
	}
	// The form again: the check is gone with the import.
	again := p.post("/import/run", run)
	if again.status != http.StatusSeeOther || again.location != "/import?notice=import-expired" {
		t.Fatalf("the import again: %d %s", again.status, again.location)
	}

	// The same file changes nothing: the report has no form.
	a = p.must("check again", p.upload("staff.ldif", t28dFile, "tree", "same"), http.StatusSeeOther)
	same := p.must("report again", p.do(http.MethodGet, a.location, nil), http.StatusOK)
	if !strings.Contains(same.body, "This import changes nothing here.") || strings.Contains(same.body, `action="/import/run"`) {
		t.Fatalf("the report of the same file:\n%s", same.body)
	}

	// A file larger than the forms of the panel, within the limit of the
	// Import page, reaches the core.
	padding := strings.Repeat("# "+strings.Repeat("x", 76)+"\n", 3000)
	large := padding + strings.ReplaceAll(t28dFile, "o.koval", "o.kovalenko")
	if len(large) < 200<<10 {
		t.Fatalf("the padding is %d bytes", len(large))
	}
	a = p.must("large file", p.upload("staff.ldif", large, "tree", "same"), http.StatusSeeOther)
	big := p.must("report of the large file", p.do(http.MethodGet, a.location, nil), http.StatusOK)
	if !strings.Contains(big.body, "o.kovalenko") {
		t.Fatalf("the report of the large file:\n%s", big.body)
	}
	// A file over the limit is refused by the web container.
	over := p.upload("staff.ldif", strings.Repeat("#", 10<<20+1), "tree", "same")
	if over.status != http.StatusRequestEntityTooLarge || !strings.Contains(over.body, "The file is larger than 10 MB.") {
		t.Fatalf("a file over the limit: %d\n%s", over.status, over.body)
	}
}
