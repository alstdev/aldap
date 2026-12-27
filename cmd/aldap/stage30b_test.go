package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/totp"
)

// TestStage30b_Notice is TESTING 169, 170 and 239 on a real core: before
// the first version the user page has no notice; the administrator saves
// the texts and publishes version 1; the person reads it after signing in
// and before the account page; the acknowledgement is exported with a 2FA
// code; a changed term makes the notice out of date.
func TestStage30b_Notice(t *testing.T) {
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
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)
	tree := p.must("directory", p.do(http.MethodGet, "/directory", nil), http.StatusOK)
	p.must("user", p.post("/directory/user/new", url.Values{"unit": {unitOf(t, tree.body, "people")}, "uid": {"o.koval"}, "sn": {"Koval"},
		"state": {"enabled"}}), http.StatusSeeOther)
	p.r.setOwnPassword(t, "o.koval", kovalOwn)
	// signIn opens the user page and signs o.koval in; it returns the
	// page and where the sign-in leads.
	signIn := func() (*userPage, string) {
		t.Helper()
		u := openUserPage(t, p.r, p.core, tPageToken)
		in := u.submit(u.get("/sign-in"), url.Values{"username": {"o.koval"}, "password": {kovalOwn}})
		if in.status != http.StatusSeeOther {
			t.Fatalf("sign-in: %d %q\n%s", in.status, in.location, in.body)
		}
		return u, in.location
	}

	// No version yet: no step, no page, no link.
	u, next := signIn()
	if next != "/" {
		t.Fatalf("sign-in before the first version leads to %q", next)
	}
	if a := u.get("/"); a.status != http.StatusOK || strings.Contains(a.body, `href="/notice"`) {
		t.Fatalf("the account page before the first version: %d", a.status)
	}
	if a := u.get("/notice"); a.status != http.StatusNotFound {
		t.Errorf("/notice before the first version: %d", a.status)
	}

	// The editor names the channels and the default of the transfer; the
	// administrator saves the texts and publishes version 1.
	page := p.must("notice", p.do(http.MethodGet, "/privacy/notice", nil), http.StatusOK)
	for _, want := range []string{"The notice is not published yet", `name="version" value="1"`} {
		if !strings.Contains(page.body, want) {
			t.Fatalf("the editor lacks %q:\n%s", want, page.body)
		}
	}
	// Without a text of the administrator the transfer says the default.
	preview := p.must("preview", p.do(http.MethodGet, "/privacy/notice/preview?lang=en", nil), http.StatusOK)
	if !strings.Contains(preview.body, "Transfer abroad") || !strings.Contains(preview.body, "Not transferred.") {
		t.Errorf("the preview without texts:\n%s", preview.body)
	}
	draft := url.Values{"intro-uk": {"Вступ організації."}, "intro-en": {"The introduction of the organization."},
		"where-uk": {"В Україні."}, "where-en": {"In Ukraine."}, "abroad-uk": {"Не передаються."}, "abroad-en": {"Not transferred."}}
	p.must("draft", p.post("/privacy/notice/draft", draft), http.StatusSeeOther)
	refused := p.must("publish without a code", p.post("/privacy/notice/publish", url.Values{"version": {"1"}, "code": {"000000"}}), http.StatusForbidden)
	if !strings.Contains(refused.body, "2FA code is not correct") {
		t.Errorf("the refusal without a valid code:\n%s", refused.body)
	}
	p.must("publish", p.post("/privacy/notice/publish", url.Values{"version": {"1"}, "code": {p.code()}}), http.StatusSeeOther)
	page = p.must("notice", p.do(http.MethodGet, "/privacy/notice", nil), http.StatusOK)
	if !strings.Contains(page.body, "The published version matches the settings and the text.") || !strings.Contains(page.body, "0 of 1") {
		t.Fatalf("the editor after publishing:\n%s", page.body)
	}
	preview = p.must("preview", p.do(http.MethodGet, "/privacy/notice/preview?lang=en", nil), http.StatusOK)
	for _, want := range []string{"Purpose and legal ground", "legitimate interest", "Transfer abroad", "The introduction of the organization."} {
		if !strings.Contains(preview.body, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}

	// The person reads it after signing in, before the account page.
	u, next = signIn()
	if next != "/sign-in/notice" {
		t.Fatalf("sign-in with a version to read leads to %q", next)
	}
	if a := u.get("/"); a.status != http.StatusSeeOther || a.location != "/sign-in/notice" {
		t.Errorf("the account page before reading: %d %q", a.status, a.location)
	}
	step := u.get("/sign-in/notice")
	if step.status != http.StatusOK || !strings.Contains(step.body, "The introduction of the organization.") {
		t.Fatalf("the notice step: %d\n%s", step.status, step.body)
	}
	if done := u.submit(step, nil); done.status != http.StatusSeeOther || done.location != "/" {
		t.Fatalf("reading: %d %q\n%s", done.status, done.location, done.body)
	}
	if a := u.get("/"); a.status != http.StatusOK || !strings.Contains(a.body, `href="/notice"`) {
		t.Errorf("the account page after reading: %d", a.status)
	}
	if a := u.get("/notice"); a.status != http.StatusOK || !strings.Contains(a.body, "Version 1 of") {
		t.Errorf("/notice: %d", a.status)
	}
	// Signing in again asks nothing.
	if _, next := signIn(); next != "/" {
		t.Errorf("sign-in after reading leads to %q", next)
	}

	// The export: one version and one person, each with a code.
	for _, form := range []url.Values{{"ack": {"version"}, "ver": {"1"}}, {"ack": {"person"}, "user": {"o.koval"}}} {
		form.Set("code", p.code())
		a := p.post("/privacy/notice/acknowledgements", form)
		if a.status != http.StatusOK || !strings.Contains(a.body, "o.koval") {
			t.Errorf("export %v: %d\n%s", form, a.status, a.body)
		}
	}
	if a := p.post("/privacy/notice/acknowledgements", url.Values{"ack": {"version"}, "ver": {"1"}, "code": {"000000"}}); a.status != http.StatusForbidden {
		t.Errorf("export with a wrong code: %d", a.status)
	}

	// A changed term: the notice is out of date and version 2 is offered.
	if _, _, err := p.r.controller().SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"grace_days": 45}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	page = p.must("notice", p.do(http.MethodGet, "/privacy/notice", nil), http.StatusOK)
	if !strings.Contains(page.body, "The grace period was changed.") || !strings.Contains(page.body, `name="version" value="2"`) {
		t.Fatalf("the editor after a changed term:\n%s", page.body)
	}

	p.r.d.state.bus.Flush()
	logs := p.r.logs.String()
	for _, want := range []string{`"event":"notice_published"`, `"event":"notice_acknowledged"`, `"action":"acks_export"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events in the output")
	}
	for _, s := range []string{tRescuePass, kovalOwn, totp.EncodeSecret(p.secret)} {
		if strings.Contains(logs, s) || strings.Contains(p.logs.String(), s) {
			t.Fatal("a secret in the logs")
		}
	}
}

// TestStage30b_Vault: vault has the section, names the attributes the
// applications receive, and refuses to publish a notice that does not say
// who processes the data (SPEC §27.2, §47.4).
func TestStage30b_Vault(t *testing.T) {
	p := startPanel(t, "vault", "")
	sess := p.rescue(t)
	if !sess.Privacy {
		t.Error("vault: the session does not offer the section")
	}
	var st api.PrivacyNotice
	status, raw := p.do(t, http.MethodGet, "privacy/notice", sess, nil, &st)
	if status != http.StatusOK || st.Current != nil || st.Next != 1 {
		t.Fatalf("vault: %d %s", status, raw)
	}
	data := ""
	for _, s := range st.Preview["en"].Sections {
		if s.ID == "data" {
			data = fmt.Sprint(s.Blocks)
		}
	}
	if !strings.Contains(data, "mail") && !strings.Contains(data, "e-mail") {
		t.Errorf("vault: the data of the notice do not name the attributes of the applications: %s", data)
	}
	p.b.clk.add(totp.Period)
	code := totp.Code(p.b.secret, totp.Step(p.b.clk.now()))
	status, raw = p.do(t, http.MethodPost, "privacy/notice/publish", sess, map[string]any{"version": 1, "code": code}, nil)
	want(t, "publish without a controller", status, raw, http.StatusConflict, "notice_incomplete")
	if missing := []string{privacy.MissingController, privacy.MissingAddress, privacy.MissingContact}; !slices.Equal(st.Missing, missing) {
		t.Errorf("vault: the state says that %v is missing, want %v", st.Missing, missing)
	}
}

// TestStage30b_Proxy: proxy with a store has neither the section nor its
// routes, and opens nothing of it (SPEC §27, prohibition 8).
func TestStage30b_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "")
	sess := p.rescue(t)
	if sess.Privacy {
		t.Error("proxy: the session offers the section")
	}
	if status, raw := p.do(t, http.MethodGet, "privacy/notice", sess, nil, nil); status != http.StatusNotFound {
		t.Errorf("proxy: GET privacy/notice: %d %s", status, raw)
	}
	if status, raw := p.do(t, http.MethodPost, "privacy/notice/publish", sess, map[string]any{"version": 1, "code": "000000"}, nil); status != http.StatusNotFound {
		t.Errorf("proxy: POST privacy/notice/publish: %d %s", status, raw)
	}
	if p.r.d.state.vault.section() != nil {
		t.Error("proxy: the section is open")
	}
}
