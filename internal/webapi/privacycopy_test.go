package webapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/totp"
)

// The copies of fakePrivacy follow the rules of internal/privacy that the
// web API relies on: a copy is formed for an open request for a copy; a
// written request's copy is downloaded in the console, a page request's
// copy once by its person.

func (f *fakePrivacy) FormCopy(_ context.Context, id, lang, by string) (api.DataRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reqs()[id]
	switch {
	case !ok:
		return api.DataRequest{}, privacy.ErrNotFound
	case !r.Open():
		return api.DataRequest{}, privacy.ErrRequestClosed
	case r.Type != privacy.ReqCopy || (lang != privacy.LangEN && lang != privacy.LangUK):
		return api.DataRequest{}, privacy.ErrInvalid
	}
	now := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	until := now.Add(7 * 24 * time.Hour)
	r.Closed, r.Outcome, r.ClosedBy = &now, privacy.OutcomeDone, by
	r.Copy, r.CopyUntil, r.CopyLang = privacy.CopyReady, &until, lang
	return api.DataRequest{Request: r.Request}, nil
}

func (f *fakePrivacy) copyHTML(r *fakeRequest) []byte {
	return fmt.Appendf(nil, "<!doctype html><title>%s</title><p>%s</p>", r.CopyLang, r.Account)
}

func (f *fakePrivacy) CopyFile(_ context.Context, id, _ string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reqs()[id]
	if !ok || r.Source != privacy.SourceLetter || r.Copy != privacy.CopyReady {
		return nil, privacy.ErrNoCopy
	}
	return f.copyHTML(r), nil
}

func (f *fakePrivacy) PortalCopy(_ context.Context, key, id, password, code string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reqs()[id]
	if !ok || r.Key != key || r.Source != privacy.SourcePage || r.Copy != privacy.CopyReady {
		return nil, privacy.ErrNoCopy
	}
	confirm, err := f.confirm(key, password, code)
	if err != nil {
		return nil, err
	}
	if err := confirm(); err != nil {
		return nil, err
	}
	r.Copy = privacy.CopyDownloaded
	return f.copyHTML(r), nil
}

// isCopyFile reports whether r is a copy to save, under a policy that
// lets nothing in it run.
func isCopyFile(r resp) bool {
	return r.status == http.StatusOK &&
		strings.HasPrefix(r.header.Get("Content-Type"), "text/html") &&
		strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment;") &&
		strings.HasPrefix(r.header.Get("Content-Security-Policy"), "sandbox") &&
		r.header.Get("Cache-Control") == "no-store" &&
		strings.HasPrefix(string(r.body), "<!doctype html>")
}

// TestCopy_Console is scenario 141 on the web API: the copy is formed and
// a written request's copy downloaded by the role admin, each time with
// a 2FA code; the actions name the request, never the person.
func TestCopy_Console(t *testing.T) {
	p := newFakePrivacy(0)
	e, dir := dirEnv(t, withPrivacy(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	dir.add(op)
	l := e.login()
	var letter api.DataRequest
	r := e.as(l, "POST", "privacy/requests", RequestNewRequest{Account: "uma", Type: privacy.ReqCopy, Note: "post, No. 245"})
	if r.status != http.StatusCreated || json.Unmarshal(r.body, &letter) != nil {
		t.Fatalf("register: %d %s", r.status, r.body)
	}
	path := "privacy/requests/" + letter.ID + "/copy"
	for _, q := range []struct{ path, body string }{{path, "form"}, {path + "/file", "file"}} {
		if r := e.as(e.sessionOf(op), "POST", q.path, CopyFormRequest{Lang: privacy.LangUK}); r.status != http.StatusForbidden || r.code() != "forbidden" {
			t.Errorf("operator %s: %d %s", q.body, r.status, r.body)
		}
	}
	if r := e.as(l, "POST", path, CopyFormRequest{Lang: privacy.LangUK, Code: "000000"}); r.code() != "invalid_code" || !p.reqs()[letter.ID].Open() {
		t.Fatalf("a wrong code: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonStepUpInvalid) != 1 {
		t.Error("a wrong code is not a failed sign-in")
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", path+"/file", CopyFileRequest{Code: e.code()}); r.status != http.StatusNotFound || r.code() != "no_copy" {
		t.Errorf("file before the copy: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", path, CopyFormRequest{Lang: "de", Code: e.code()}); r.status != http.StatusBadRequest {
		t.Errorf("unknown language: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	var formed api.DataRequest
	r = e.as(l, "POST", path, CopyFormRequest{Lang: privacy.LangUK, Code: e.code()})
	if r.status != http.StatusOK || json.Unmarshal(r.body, &formed) != nil || formed.Copy != privacy.CopyReady || formed.CopyUntil == nil || formed.Open() {
		t.Fatalf("form: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", path, CopyFormRequest{Lang: privacy.LangUK, Code: e.code()}); r.status != http.StatusConflict || r.code() != "request_closed" {
		t.Errorf("second form: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", path+"/file", CopyFileRequest{Code: "000000"}); r.code() != "invalid_code" {
		t.Errorf("file with a wrong code: %d %s", r.status, r.body)
	}
	for range 2 {
		e.clk.add(totp.Period)
		if r := e.as(l, "POST", path+"/file", CopyFileRequest{Code: e.code()}); !isCopyFile(r) || !strings.Contains(string(r.body), "uma") {
			t.Fatalf("file: %d %v %s", r.status, r.header, r.body)
		}
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "privacy/requests/ffffffffffffffff/copy", CopyFormRequest{Lang: privacy.LangUK, Code: e.code()}); r.status != http.StatusNotFound || r.code() != "not_found" {
		t.Errorf("unknown request: %d %s", r.status, r.body)
	}
	got := map[string]int{}
	for _, rec := range e.ev.all() {
		action, _ := rec.Data["action"].(string)
		if action == ActionCopyForm || action == ActionCopyDownload {
			got[action]++
			if rec.Data["target"] != letter.ID {
				t.Errorf("admin_action names %v", rec.Data["target"])
			}
		}
	}
	if got[ActionCopyForm] != 1 || got[ActionCopyDownload] != 2 {
		t.Errorf("admin_action events: %v", got)
	}
}

// TestCopy_Portal is scenario 141 on the user page: the person downloads
// its copy once, after the password and, with 2FA, the code; a wrong one
// counts like a failed sign-in, and the answer does not tell which was
// wrong.
func TestCopy_Portal(t *testing.T) {
	p := newFakePrivacy(0)
	e, page := pageEnv(t, withPrivacy(p))
	p.confirm = func(key, password, code string) (func() error, error) {
		page.mu.Lock()
		defer page.mu.Unlock()
		_, confirm, err := page.selfStep(key, password, code)
		return confirm, err
	}
	uma := e.userSession(page.users["k-uma"], "")
	victor := e.userSession(page.users["k-victor"], "")
	send := func(l PortalLogin) PortalRequest {
		t.Helper()
		var out PortalRequest
		if r := e.page(l, "POST", "requests", PortalRequestNew{Type: privacy.ReqCopy, Lang: "uk"}); r.status != http.StatusCreated || json.Unmarshal(r.body, &out) != nil {
			t.Fatalf("send: %d %s", r.status, r.body)
		}
		return out
	}
	mine := send(uma)
	path := "requests/" + mine.ID + "/copy"
	if r := e.page(uma, "POST", path, PortalCopyRequest{Password: umaPass}); r.status != http.StatusNotFound || r.code() != "no_copy" {
		t.Errorf("before the copy: %d %s", r.status, r.body)
	}
	if _, err := p.FormCopy(context.Background(), mine.ID, privacy.LangUK, "alice"); err != nil {
		t.Fatal(err)
	}
	var seen PortalRequest
	if r := e.page(uma, "GET", "requests/"+mine.ID, nil); json.Unmarshal(r.body, &seen) != nil || seen.Copy != privacy.CopyReady || seen.CopyUntil == nil || strings.Contains(string(r.body), "alice") {
		t.Fatalf("request: %s", r.body)
	}
	if r := e.page(victor, "POST", path, PortalCopyRequest{Password: victorPass}); r.status != http.StatusNotFound || r.code() != "no_copy" {
		t.Errorf("another person's copy: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "POST", path, PortalCopyRequest{Password: umaPass}); r.status != http.StatusUnauthorized {
		t.Errorf("without a session: %d", r.status)
	}
	wrong := e.page(uma, "POST", path, PortalCopyRequest{Password: "not-the-password"})
	if wrong.status != http.StatusForbidden || wrong.code() != ReasonInvalid || e.ev.count(events.WebLoginFail, ReasonInvalid) != 1 {
		t.Fatalf("a wrong password: %d %s", wrong.status, wrong.body)
	}
	if r := e.page(uma, "POST", path, PortalCopyRequest{Password: umaPass}); !isCopyFile(r) || !strings.Contains(string(r.body), "uma") {
		t.Fatalf("download: %d %v %s", r.status, r.header, r.body)
	}
	if r := e.page(uma, "POST", path, PortalCopyRequest{Password: umaPass}); r.status != http.StatusNotFound || r.code() != "no_copy" {
		t.Errorf("second download: %d %s", r.status, r.body)
	}

	// With 2FA a wrong code is answered as a wrong password.
	theirs := send(victor)
	if _, err := p.FormCopy(context.Background(), theirs.ID, privacy.LangEN, "alice"); err != nil {
		t.Fatal(err)
	}
	path = "requests/" + theirs.ID + "/copy"
	bad := e.page(victor, "POST", path, PortalCopyRequest{Password: victorPass, Code: "000000"})
	if bad.status != http.StatusForbidden || bad.code() != wrong.code() || e.ev.count(events.WebLoginFail, ReasonTOTPInvalid) != 1 {
		t.Fatalf("a wrong code: %d %s", bad.status, bad.body)
	}
	if r := e.page(victor, "POST", path, PortalCopyRequest{Password: victorPass, Code: e.codeOf(victorSecret)}); !isCopyFile(r) {
		t.Fatalf("download with 2FA: %d %s", r.status, r.body)
	}
	admin := e.login()
	e.clk.add(totp.Period)
	if r := e.as(admin, "POST", "privacy/requests/"+theirs.ID+"/copy/file", CopyFileRequest{Code: e.code()}); r.status != http.StatusNotFound || r.code() != "no_copy" {
		t.Errorf("the admin panel downloads a page copy: %d %s", r.status, r.body)
	}
}

// TestCopy_NotChecked: a password the directory could not check is no
// wrong password: the answer is 503, no sign-in failed and the copy
// stays; a refused account gets the answer of a wrong password.
func TestCopy_NotChecked(t *testing.T) {
	p := newFakePrivacy(0)
	e, _ := codesEnv(t, withPrivacy(p), inProxy)
	r, l := e.codeLogin("victor", victorPass, e.codeOf(victorSecret))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	var mine PortalRequest
	if r := e.page(l, "POST", "requests", PortalRequestNew{Type: privacy.ReqCopy}); r.status != http.StatusCreated || json.Unmarshal(r.body, &mine) != nil {
		t.Fatalf("request: %d %s", r.status, r.body)
	}
	if _, err := p.FormCopy(context.Background(), mine.ID, privacy.LangEN, "alice"); err != nil {
		t.Fatal(err)
	}
	refusal := ErrDirectoryDown
	p.confirm = func(string, string, string) (func() error, error) { return func() error { return refusal }, nil }
	path := "requests/" + mine.ID + "/copy"
	r = e.page(l, "POST", path, PortalCopyRequest{Password: victorPass, Code: "123456"})
	if r.status != http.StatusServiceUnavailable || r.code() != "directory_unavailable" || r.header.Get("Retry-After") == "" || e.ev.count(events.WebLoginFail, "") != 0 {
		t.Errorf("no answer of the directory: %d %s", r.status, r.body)
	}
	refusal = ErrLocked
	if r := e.page(l, "POST", path, PortalCopyRequest{Password: victorPass, Code: "123456"}); r.status != http.StatusForbidden || r.code() != ReasonInvalid {
		t.Errorf("a blocked account: %d %s", r.status, r.body)
	}
	refusal = nil
	if r := e.page(l, "POST", path, PortalCopyRequest{Password: victorPass, Code: "123456"}); !isCopyFile(r) {
		t.Errorf("the copy after it: %d %s", r.status, r.body)
	}
}
