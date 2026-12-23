package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/migrate"
)

// TestStage28e_MovedPasswords covers SPEC §26.3 on the panel of a real
// core: the Import page counts the moved users by their passwords and
// changes the last day passwords are kept at sign-in, which takes
// precedence over capture_until until it is returned to the
// configuration file; the card of a moved user says where the password
// came from and that it must be changed; the list filters the moved
// users without a password; the settings show the NT hashes.
func TestStage28e_MovedPasswords(t *testing.T) {
	dc := sourceFixture(t)
	p := startOwnPanelWith(t, migrationExtra(t, dc, time.Now().Add(-time.Minute)))
	importFromSource(t, p.r)
	capture := p.r.d.captureOf()
	if capture.Running() {
		t.Fatal("the capture runs after capture_until")
	}
	// bob.brown signs in with the password of the server, which breaks
	// the rules: it is kept, marked for a change.
	end := time.Now().Add(time.Hour)
	if err := p.r.d.state.vault.pw.SetCaptureUntil(end); err != nil {
		t.Fatal(err)
	}
	bob, err := p.r.d.findCopyAccount("bob.brown")
	if err != nil {
		t.Fatal(err)
	}
	if must, err := capture.Check(context.Background(), bob.acct.ID, vaultAccount(bob.acct), []byte(bobKept), migrate.CaptureViaLDAP, "test"); err != nil || !must {
		t.Fatalf("bob.brown: %v %v", must, err)
	}
	if err := p.r.d.state.vault.pw.ResetCaptureUntil(); err != nil {
		t.Fatal(err)
	}
	counts, err := p.r.controller().movedPasswords()
	if err != nil || counts.Moved < 2 || counts.Own != 1 || counts.MustChange != 1 || counts.Without != counts.Moved-1 {
		t.Fatalf("counts: %+v %v", counts, err)
	}

	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)

	page := p.must("import", p.do(http.MethodGet, "/import", nil), http.StatusOK)
	for _, want := range []string{"Passwords of moved users", fmt.Sprintf("<dd>%d</dd>", counts.Moved), "<dd>1</dd>",
		"From the configuration file.", `href="/users?filter=moved_no_password"`} {
		if !strings.Contains(page.body, want) {
			t.Fatalf("the Import page lacks %q:\n%s", want, page.body)
		}
	}
	if strings.Contains(page.body, `name="reset"`) {
		t.Error("the day of the configuration file offers to return to it")
	}

	// A later day goes into the draft and is confirmed on the server
	// (SPEC §42.8); an earlier one applies at once.
	set := func(days int) (string, answer) {
		t.Helper()
		day := time.Now().AddDate(0, 0, days).Format("2006-01-02")
		return day, p.must("set", p.post("/import/capture", url.Values{"until": {day}}), http.StatusSeeOther)
	}
	if _, a := set(20); a.location != "/settings/draft?notice=capture" || capture.Running() {
		t.Fatalf("a later day: %s, running %v", a.location, capture.Running())
	}
	if err := p.r.d.state.vault.pw.SetCaptureUntil(time.Now().AddDate(0, 0, 20)); err != nil {
		t.Fatal(err)
	}
	day, a := set(10)
	if a.location != "/import?notice=capture" || !capture.Running() {
		t.Fatalf("set: %s, running %v", a.location, capture.Running())
	}
	page = p.must("import", p.do(http.MethodGet, a.location, nil), http.StatusOK)
	for _, want := range []string{"The last day is changed.", "Set here.", `value="` + day + `"`, `name="reset"`} {
		if !strings.Contains(page.body, want) {
			t.Fatalf("after the change the page lacks %q", want)
		}
	}
	alice, err := p.r.d.findCopyAccount("alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	card := p.must("alice", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(alice.acct.ID), nil), http.StatusOK)
	if !strings.Contains(card.body, "signing in with the password of the directory server keeps it here.") {
		t.Errorf("the card of alice.adams:\n%s", card.body)
	}
	card = p.must("bob", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(bob.acct.ID), nil), http.StatusOK)
	for _, want := range []string{"Must be changed", "Kept at sign-in with the password of the directory server. It does not meet the password rules"} {
		if !strings.Contains(card.body, want) {
			t.Errorf("the card of bob.brown lacks %q", want)
		}
	}
	list := p.must("list", p.do(http.MethodGet, "/users?filter=moved_no_password", nil), http.StatusOK)
	if !strings.Contains(list.body, fmt.Sprintf("Moved, no password · %d", counts.Without)) || !strings.Contains(list.body, "alice.adams") ||
		strings.Contains(list.body, ">bob.brown<") {
		t.Errorf("the list of moved users without a password:\n%s", list.body)
	}

	// Back to the configuration file: the day has passed.
	p.must("reset", p.post("/import/capture", url.Values{"until": {day}, "reset": {"1"}}), http.StatusSeeOther)
	if capture.Running() {
		t.Fatal("the capture runs after the return to capture_until")
	}
	if p.r.d.importSource().CaptureStored {
		t.Fatal("the day is still kept")
	}

	// The same day through /v1 over the control channel, as aldapctl dir
	// capture sends it.
	ipc := api.New(apiOptions(p.r.d, p.r.controller(), nil)).IPCHandler()
	apiCapture := func(method, body string) int {
		t.Helper()
		w := httptest.NewRecorder()
		ipc.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), method, "/v1/dir/import/capture", strings.NewReader(body)))
		return w.Code
	}
	if code := apiCapture(http.MethodPut, `{"until":"`+time.Now().AddDate(0, 0, 3).UTC().Format(time.RFC3339)+`"}`); code != http.StatusConflict || capture.Running() {
		t.Fatalf("PUT of a later day: %d", code)
	}
	if err := p.r.d.state.vault.pw.SetCaptureUntil(time.Now().AddDate(0, 0, 20)); err != nil {
		t.Fatal(err)
	}
	until := time.Now().AddDate(0, 0, 3).UTC().Truncate(time.Second)
	if code := apiCapture(http.MethodPut, `{"until":"`+until.Format(time.RFC3339)+`"}`); code != http.StatusNoContent {
		t.Fatalf("PUT /v1/dir/import/capture: %d", code)
	}
	if !capture.Running() || !p.r.d.importSource().CaptureStored {
		t.Fatal("the day set through /v1 does not run the capture")
	}
	if code := apiCapture(http.MethodPut, `{}`); code != http.StatusBadRequest {
		t.Fatalf("PUT without a day: %d", code)
	}
	if code := apiCapture(http.MethodDelete, ""); code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/dir/import/capture: %d", code)
	}
	if capture.Running() || p.r.d.importSource().CaptureStored {
		t.Fatal("the capture runs after the return to capture_until through /v1")
	}
	settings := p.must("settings", p.do(http.MethodGet, "/settings", nil), http.StatusOK)
	if !strings.Contains(settings.body, "NT hashes") || !strings.Contains(settings.body, "It is set in the configuration file.") {
		t.Errorf("the settings lack the NT hashes")
	}
	logs := p.r.logs.String()
	for _, action := range []string{`"action":"dir_capture_set"`, `"action":"dir_capture_reset"`} {
		if !strings.Contains(logs, action) {
			t.Errorf("no audit of %s", action)
		}
	}
	if n := validateEvents(t, logs); n == 0 {
		t.Error("no events checked")
	}
	for _, secret := range []string{bobKept, aliceKept} {
		if strings.Contains(logs+p.logs.String(), secret) {
			t.Error("a password is in the output")
		}
	}
}
