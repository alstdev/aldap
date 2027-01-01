package main

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// reRequestID is the id of a request in an address of a page.
var reRequestID = regexp.MustCompile(`/requests/request\?id=([0-9a-f]+)`)

// TestStage30d_Standalone is TESTING 141 on a real core: the person asks
// for a copy, the administrator forms it with a 2FA code, the person
// downloads it once with the password; the copy holds the record and the
// facts of the processing and no secret; a written request's copy is
// downloaded in the console, each time in the log, and is deleted when
// its term passes.
func TestStage30d_Standalone(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "page-token")
	if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := startOwnPanelWith(t, fmt.Sprintf(`
[privacy]
controller_name = "Example Org"
controller_address = "1 Example Street, Kyiv"
contact = "privacy@example.org"

[[web.client]]
name = "page"
role = "portal"
token_file = %q
`, tokenFile))
	signIn := func() {
		p.do(http.MethodGet, "/sign-in?account=emergency", nil)
		p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
			"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)
	}
	signIn()
	tree := p.must("directory", p.do(http.MethodGet, "/directory", nil), http.StatusOK)
	unit := unitOf(t, tree.body, "people")
	p.must("user", p.post("/directory/user/new", url.Values{"unit": {unit}, "uid": {"o.koval"}, "given": {"Olena"}, "cn": {"Olena Koval"},
		"sn": {"Koval"}, "mobiles": {"+1 555 0101"}, "state": {"enabled"}}), http.StatusSeeOther)
	p.r.setOwnPassword(t, "o.koval", kovalOwn)

	// The person asks for a copy on the user page.
	u := openUserPage(t, p.r, p.core, tPageToken)
	if in := u.submit(u.get("/sign-in"), url.Values{"username": {"o.koval"}, "password": {kovalOwn}}); in.status != http.StatusSeeOther {
		t.Fatalf("sign-in: %d\n%s", in.status, in.body)
	}
	sent := u.submitTo(u.get("/requests/new"), "/requests/new", url.Values{"type": {"copy"}})
	if sent.status != http.StatusSeeOther || !strings.HasPrefix(sent.location, "/request?id=") {
		t.Fatalf("send: %d %q\n%s", sent.status, sent.location, sent.body)
	}
	reqURL, err := url.Parse(sent.location)
	if err != nil {
		t.Fatal(err)
	}
	pageID := reqURL.Query().Get("id")

	// The administrator forms it in Ukrainian: a wrong code changes
	// nothing.
	reqPath := "/privacy/requests/request?id=" + url.QueryEscape(pageID)
	open := p.must("request", p.do(http.MethodGet, reqPath, nil), http.StatusOK)
	for _, want := range []string{"Form the copy", "Refuse: identity not confirmed", "within 7 days"} {
		if !strings.Contains(open.body, want) {
			t.Fatalf("the request page lacks %q:\n%s", want, open.body)
		}
	}
	p.must("wrong code", p.post("/privacy/requests/copy", url.Values{"id": {pageID}, "lang": {"uk"}, "code": {"000000"}}), http.StatusForbidden)
	formed := p.must("form", p.post("/privacy/requests/copy", url.Values{"id": {pageID}, "lang": {"uk"}, "code": {p.code()}}), http.StatusSeeOther)
	if !strings.Contains(formed.location, "notice=copy-formed") {
		t.Fatalf("form: %q", formed.location)
	}
	if page := p.must("formed", p.do(http.MethodGet, reqPath, nil), http.StatusOK); !strings.Contains(page.body, "The person can download it on their page until") {
		t.Errorf("the formed request:\n%s", page.body)
	}
	if file := p.post("/privacy/requests/copy/file", url.Values{"id": {pageID}, "code": {p.code()}}); file.status != http.StatusSeeOther {
		t.Errorf("the admin panel downloads a page copy: %d", file.status)
	}

	// The person downloads it once with the password.
	ready := u.get("/request?id=" + url.QueryEscape(pageID))
	for _, want := range []string{"The copy is ready", "Download the copy", "The copy can be downloaded once."} {
		if !strings.Contains(ready.body, want) {
			t.Fatalf("the request page of the person lacks %q:\n%s", want, ready.body)
		}
	}
	if wrong := u.submitTo(ready, "/request/copy", url.Values{"current": {"not-the-password"}}); wrong.status != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", wrong.status)
	}
	doc := u.submitTo(u.get("/request?id="+url.QueryEscape(pageID)), "/request/copy", url.Values{"current": {kovalOwn}})
	if doc.status != http.StatusOK || !strings.HasPrefix(doc.body, "<!doctype html>") {
		t.Fatalf("download: %d\n%.300s", doc.status, doc.body)
	}
	text := html.UnescapeString(doc.body)
	for _, want := range []string{`lang="uk"`, "Копія ваших даних", "Olena Koval", "o.koval", "+1 555 0101", "Example Org", "Копія моїх даних", "Сформовано копію даних", "Остання дія з обліковим записом", "Автоматичні рішення"} {
		if !strings.Contains(text, want) {
			t.Errorf("the copy lacks %q\n%s", want, doc.body)
		}
	}
	for _, s := range []string{kovalOwn, tRescueUser, totp.EncodeSecret(p.secret), "<script", "<style", "http://", "https://"} {
		if strings.Contains(doc.body, s) {
			t.Errorf("the copy holds %q", s)
		}
	}
	again := u.submitTo(ready, "/request/copy", url.Values{"current": {kovalOwn}})
	if again.status != http.StatusSeeOther {
		t.Fatalf("second download: %d", again.status)
	}
	if gone := u.get(again.location); !strings.Contains(gone.body, "You downloaded the copy; it is deleted.") {
		t.Errorf("after the download:\n%s", gone.body)
	}
	entries := entriesOf(t, p.r, "o.koval")
	if countEntries(entries, privacy.ActExport, tRescueUser) != 1 {
		t.Errorf("the forming is not in the log: %+v", entries)
	}
	for _, e := range entries {
		if e.By == "o.koval" {
			t.Errorf("the download of the person is in the log: %+v", e)
		}
	}

	// A written request: the copy is downloaded in the console, twice,
	// and deleted when its term passes.
	today := p.clk.now().In(time.Local).Format("2006-01-02")
	reg := p.must("letter", p.post("/privacy/requests/new", url.Values{"account": {"o.koval"}, "type": {"copy"}, "note": {"Letter No. 16"},
		"received": {today}}), http.StatusSeeOther)
	m := reRequestID.FindStringSubmatch(reg.location)
	if m == nil {
		t.Fatalf("register: %q", reg.location)
	}
	letterID := m[1]
	p.must("form letter", p.post("/privacy/requests/copy", url.Values{"id": {letterID}, "lang": {"en"}, "code": {p.code()}}), http.StatusSeeOther)
	for range 2 {
		file := p.must("file", p.post("/privacy/requests/copy/file", url.Values{"id": {letterID}, "code": {p.code()}}), http.StatusOK)
		if !strings.HasPrefix(file.body, "<!doctype html>") || !strings.Contains(file.body, `lang="en"`) || !strings.Contains(file.body, "Copy of your data") {
			t.Fatalf("file: %.300s", file.body)
		}
	}
	entries = entriesOf(t, p.r, "o.koval")
	downloads := 0
	for _, e := range entries {
		if e.Action == privacy.ActExport && len(e.What) == 1 && e.What[0] == privacy.ExportCopyDownload && e.By == tRescueUser {
			downloads++
		}
	}
	if downloads != 2 {
		t.Errorf("downloads in the log: %d\n%+v", downloads, entries)
	}
	p.clk.add(8 * 24 * time.Hour)
	if n, err := p.r.d.state.vault.priv.PruneCopies(); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	// The session of the console ended meanwhile.
	signIn()
	letterPath := "/privacy/requests/request?id=" + url.QueryEscape(letterID)
	if page := p.must("expired", p.do(http.MethodGet, letterPath, nil), http.StatusOK); !strings.Contains(page.body, "The term to download it passed; the copy is deleted.") {
		t.Errorf("the expired copy:\n%s", page.body)
	}
	if file := p.post("/privacy/requests/copy/file", url.Values{"id": {letterID}, "code": {p.code()}}); file.status != http.StatusSeeOther ||
		!strings.Contains(file.location, "notice=changed") {
		t.Errorf("file after the term: %d %q", file.status, file.location)
	}

	p.r.d.state.bus.Flush()
	logs := p.r.logs.String()
	for _, want := range []string{`"event":"data_copy_prepared"`, `"event":"data_copy_downloaded"`, `"rule":"downloaded"`,
		`"rule":"copy_available_days"`, `"action":"copy_form"`, `"action":"copy_download"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events in the output")
	}
	for _, s := range []string{tRescuePass, kovalOwn, totp.EncodeSecret(p.secret), "+1 555 0101", "Letter No. 16", "<!doctype"} {
		if strings.Contains(logs, s) || strings.Contains(p.logs.String(), s) {
			t.Errorf("the logs hold %q", s)
		}
	}
}

// TestStage30d_Vault is TESTING 141 in vault: the copy of a written
// request holds the account and what the profiles take from the
// directory; the CLI routes of the API form and read it.
func TestStage30d_Vault(t *testing.T) {
	p := startPanel(t, "vault", "")
	sess := p.rescue(t)
	code := func() string {
		p.b.clk.add(totp.Period)
		return totp.Code(p.b.secret, totp.Step(p.b.clk.now()))
	}
	var created api.DataRequest
	status, raw := p.do(t, http.MethodPost, "privacy/requests", sess, webapi.RequestNewRequest{Account: "kate.king", Type: privacy.ReqCopy, Note: "post"}, &created)
	want(t, "register", status, raw, http.StatusCreated, "")
	status, raw = p.do(t, http.MethodPost, "privacy/requests/"+created.ID+"/copy", sess, webapi.CopyFormRequest{Lang: "en", Code: "000000"}, nil)
	want(t, "wrong code", status, raw, http.StatusForbidden, "invalid_code")
	var formed api.DataRequest
	status, raw = p.do(t, http.MethodPost, "privacy/requests/"+created.ID+"/copy", sess, webapi.CopyFormRequest{Lang: "en", Code: code()}, &formed)
	want(t, "form", status, raw, http.StatusOK, "")
	if formed.Copy != privacy.CopyReady || formed.CopyUntil == nil || formed.Outcome != privacy.OutcomeDone {
		t.Fatalf("formed: %+v", formed)
	}
	status, doc := p.do(t, http.MethodPost, "privacy/requests/"+created.ID+"/copy/file", sess, webapi.CopyFileRequest{Code: code()}, nil)
	want(t, "file", status, doc, http.StatusOK, "")
	for _, want := range []string{"<!doctype html>", "kate.king", "User name", "Copy of your data", "Not connected"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the vault copy lacks %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, tRescueUser) || strings.Contains(doc, totp.EncodeSecret(p.b.secret)) {
		t.Error("the vault copy names the administrator or holds a secret")
	}
	entries := entriesOf(t, p.r, "kate.king")
	if countEntries(entries, privacy.ActExport, sess.Account) != 2 {
		t.Errorf("the log of the copy: %+v", entries)
	}
}
