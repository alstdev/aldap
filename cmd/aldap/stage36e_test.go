//go:build integration

package main

// Integration tests of the personal data section in server.mode = proxy
// (SPEC.md §27.1, §35.5): it works while a profile checks a 2FA code
// before the password of the directory, and only then.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// dataTerms are the settings of the personal data section of the tests.
const dataTerms = `[privacy]
controller_name = "Example Org"
controller_address = "1 Example Street, Kyiv"
contact = "privacy@example.org"
grace_days = 7
anonymise_after_days = 90
`

// freshCode returns a new code of the emergency administrator.
func (p *panelRun) freshCode() string {
	p.b.clk.add(totp.Period)
	return totp.Code(p.b.secret, totp.Step(p.b.clk.now()))
}

// publishNotice publishes the next version of the notice.
func (p *panelRun) publishNotice(t *testing.T, sess webapi.Login, version int) {
	t.Helper()
	status, raw := p.do(t, http.MethodPost, "privacy/notice/publish", sess, webapi.PublishRequest{Version: version, Code: p.freshCode()}, nil)
	want(t, "publish the notice", status, raw, http.StatusOK, "")
}

// TestStage36e_Page: in proxy a person reads the notice before anything of
// theirs is kept or shown, sends a request about their data and takes the
// copy with a code and the password of the directory: a wrong code does
// not reach the directory, and one copy costs one bind.
func TestStage36e_Page(t *testing.T) {
	p := &pageRun{panelRun: startPanelProfile(t, "proxy", pageGroups+consoleEdit, pageClient(t)+"base_url = \"https://portal.example.org\"\n"+dataTerms, codeApp)}
	sess := p.rescue(t)
	if !sess.Privacy {
		t.Fatal("the session of the admin panel does not offer the section")
	}
	var st api.PrivacyNotice
	status, raw := p.do(t, http.MethodGet, "privacy/notice", sess, nil, &st)
	want(t, "notice", status, raw, http.StatusOK, "")
	if st.Current != nil || st.Next != 1 || len(st.Missing) != 0 {
		t.Fatalf("notice: %s", raw)
	}
	p.publishNotice(t, sess, 1)

	// The link: the notice comes before the password.
	link := p.appLink(t, "bob.brown")
	status, body, _, binds := p.linkStart(t, "bob.brown", link, bobPass)
	want(t, "start before the notice", status, body, http.StatusConflict, "notice_required")
	if binds != 0 {
		t.Errorf("before the notice: %d binds", binds)
	}
	status, body = p.page(t, http.MethodPost, "link/notice", webapi.PortalLogin{},
		webapi.LinkNoticeRequest{Username: "bob.brown", Link: link, Version: 1, Purpose: "totp"}, nil)
	want(t, "notice of the link", status, body, http.StatusNoContent, "")
	status, body, secret, _ := p.linkStart(t, "bob.brown", link, bobPass)
	want(t, "start after the notice", status, body, http.StatusOK, "")
	status, body = p.linkConfirm(t, "bob.brown", link, p.stepCode(secret, -1))
	want(t, "confirm", status, body, http.StatusNoContent, "")

	// A new version comes before the account.
	if _, _, err := p.ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"grace_days": 8}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	p.publishNotice(t, sess, 2)
	status, body, l, _ := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
	want(t, "sign-in", status, body, http.StatusOK, "")
	if l.Step != webapi.StepNotice || !l.DirectoryPassword {
		t.Fatalf("sign-in with a version to read: %+v", l.PortalSession)
	}
	for _, path := range []string{"account", "requests"} {
		method := http.MethodGet
		if path == "requests" {
			method = http.MethodPost
		}
		status, body = p.page(t, method, path, l, webapi.PortalRequestNew{Type: privacy.ReqCopy}, nil)
		want(t, path+" before the notice", status, body, http.StatusForbidden, "wrong_step")
	}
	status, body = p.page(t, http.MethodPost, "notice", l, webapi.NoticeAckRequest{Version: 2}, nil)
	want(t, "read the notice", status, body, http.StatusOK, "")
	var acc webapi.PortalAccount
	status, body = p.page(t, http.MethodGet, "account", l, nil, &acc)
	want(t, "account", status, body, http.StatusOK, "")
	if acc.Privacy == nil || !acc.DirectoryPassword || !acc.TOTP {
		t.Fatalf("account: %s", body)
	}

	// The request and its copy.
	var req webapi.PortalRequest
	status, body = p.page(t, http.MethodPost, "requests", l, webapi.PortalRequestNew{Type: privacy.ReqCopy, Lang: "en"}, &req)
	want(t, "request", status, body, http.StatusCreated, "")
	status, raw = p.do(t, http.MethodPost, "privacy/requests/"+req.ID+"/copy", sess, webapi.CopyFormRequest{Lang: "en", Code: p.freshCode()}, nil)
	want(t, "form the copy", status, raw, http.StatusOK, "")
	take := func(password, code string) (int, string, int64) {
		before := p.r.dc.Calls().UserBinds()
		status, body := p.page(t, http.MethodPost, "requests/"+req.ID+"/copy", l, webapi.PortalCopyRequest{Password: password, Code: code}, nil)
		return status, body, p.r.dc.Calls().UserBinds() - before
	}
	p.b.clk.add(totp.Period)
	// Two refusals: the third one of an account ends its sessions.
	for _, c := range []struct {
		what, password, code string
		binds                int64
	}{
		{"wrong code", bobPass, p.badCode(secret), 0},
		{"wrong password", "not-the-password", p.stepCode(secret, 0), 1},
	} {
		status, body, binds := take(c.password, c.code)
		if status != http.StatusForbidden || binds != c.binds || strings.Contains(body, "bob.brown") {
			t.Errorf("%s: %d %s, %d binds, want %d", c.what, status, body, binds, c.binds)
		}
	}
	code := p.stepCode(secret, 0) // a wrong password left it unused
	status, body, binds = take(bobPass, code)
	want(t, "copy", status, body, http.StatusOK, "")
	if binds != 1 {
		t.Errorf("copy: %d binds, want 1", binds)
	}
	for _, s := range []string{"<!doctype html>", "bob.brown", "Copy of your data", "Connected"} {
		if !strings.Contains(body, s) {
			t.Errorf("the copy lacks %q:\n%s", s, body)
		}
	}
	if strings.Contains(body, totp.EncodeSecret(secret)) || strings.Contains(body, bobPass) {
		t.Error("the copy holds a secret")
	}
	status, body, binds = take(bobPass, p.stepCode(secret, 1))
	want(t, "the copy again", status, body, http.StatusNotFound, "no_copy")
	if binds != 0 {
		t.Errorf("a copy already taken: %d binds", binds)
	}
	p.wantEvent(t, events.NoticeAcknowledged, "bob.brown", nil)
	schematest.Check(t, p.events("", nil)...)
	if logs := p.r.logs.String(); strings.Contains(logs, bobPass) || strings.Contains(logs, totp.EncodeSecret(secret)) {
		t.Error("a secret in the output")
	}
}

// TestStage36e_Lost: the deletion terms in proxy. An account that the
// directory disabled loses its 2FA after the grace period; one with
// access and an administrator keep everything; a block stays while the
// account is in the directory, and the copy of the directory is not
// written to the disk.
func TestStage36e_Lost(t *testing.T) {
	p := startCodePage(t, "proxy", dataTerms)
	ctx := context.Background()
	v := p.r.d.state.vault
	// The clock of the core starts in the past, so that the copies read
	// now are current at the end of the grace period too.
	p.b.clk.add(-10 * 24 * time.Hour)
	p.connect(t, "bob.brown", bobPass)
	p.connect(t, "dan.davis", "dan.davis-pass")
	p.connect2FA(t, "alice.adams")
	keys := map[string]string{}
	for _, name := range []string{"bob.brown", "dan.davis", "alice.adams", "kate.king", "olga.owens"} {
		keys[name] = p.r.ownAccount(t, name).Key
	}
	for _, name := range []string{"kate.king", "olga.owens"} {
		if _, err := p.ctl.BlockSet(ctx, api.BlockRequest{Account: name, Reason: "test"}, "test", api.BlockSourceAPI, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	pass := func() {
		t.Helper()
		v.passMu.Lock()
		v.passAt = time.Time{}
		v.passMu.Unlock()
		v.plannedTick(ctx)
	}
	secrets := func() map[string]bool {
		t.Helper()
		out, err := v.secretKeys()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	pass()
	if view, err := p.ctl.PlannedDeletion(ctx); err != nil || len(view.Items) != 0 || view.Held != nil {
		t.Fatalf("planned while everybody has access: %+v, %v", view, err)
	}

	p.r.setDirAttr(t, bobDN, "userAccountControl", "514")
	p.r.setDirAttr(t, "CN=Kate King,OU=Office,DC=test,DC=aldap", "userAccountControl", "514")
	p.r.syncCopy(t)
	eventually(t, "record of lost access", func() bool {
		rec, ok, err := dirstate.LoadLost(v.st, keys["bob.brown"])
		return err == nil && ok && rec.State == dirstate.StateDisabled
	})
	p.later()
	status, body, _, binds := p.codeLogin(t, "bob.brown", bobPass, "123456")
	want(t, "sign-in of a disabled account", status, body, http.StatusUnauthorized, "invalid_credentials")
	if binds != 0 {
		t.Errorf("a disabled account: %d binds", binds)
	}
	pass()
	if got := secrets(); !got[keys["bob.brown"]] {
		t.Error("the 2FA went before the end of the grace period")
	}
	p.b.clk.add(8 * 24 * time.Hour)
	pass()
	got := secrets()
	if got[keys["bob.brown"]] {
		t.Error("the 2FA outlived the grace period")
	}
	if !got[keys["dan.davis"]] || !got[keys["alice.adams"]] {
		t.Errorf("an account with access lost its 2FA: %v", got)
	}
	eventually(t, "event of the deletion", func() bool {
		return hasDeleted(p.r.logs.String(), privacy.DeletedSecrets, privacy.RuleGrace)
	})
	// The block of an anonymised account goes only when the account left
	// the directory: until then the person may use a profile without a copy.
	if err := dirstate.SaveLost(v.st, keys["olga.owens"], dirstate.LostAccount{Upstream: "ad", Apps: true, State: dirstate.StateGone}); err != nil {
		t.Fatal(err)
	}
	for name, stays := range map[string]bool{"kate.king": true, "olga.owens": false} {
		if err := (eraser{v: v}).Anonymise(ctx, privacy.Planned{ID: keys[name], Account: name}); err != nil {
			t.Fatal(err)
		}
		if _, ok := v.blocks.Find(keys[name]); ok != stays {
			t.Errorf("the block of %s after its anonymisation: %v, want %v", name, ok, stays)
		}
	}
	copies, err := v.st.Keys(store.BucketReplica)
	if err != nil || len(copies) != 0 {
		t.Errorf("copies of the directory on the disk: %v, %v", copies, err)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage36e_Reload: the section follows the configuration in force.
// Without a profile that checks a code it is off, its calls do not exist
// and nothing is deleted; it comes back with its records.
func TestStage36e_Reload(t *testing.T) {
	const code = "second_factor = \"totp\"\n"
	p := startCodePage(t, "proxy", dataTerms)
	p.serveReloads(t)
	sess := p.rescue(t)
	p.publishNotice(t, sess, 1)
	v := p.r.d.state.vault
	secretsBefore, err := v.secretKeys()
	if err != nil {
		t.Fatal(err)
	}
	var terms string
	p.reloadFile(t, func(s string) string {
		terms = s
		// The user page needs a profile with a code too: it goes with it.
		from, to := strings.Index(s, "[[web.client]]\nname = \"page\""), strings.Index(s, dataTerms)
		if from < 0 || to < from {
			t.Fatal("the configuration of the test has no user page")
		}
		return strings.Replace(s[:from]+s[to+len(dataTerms):], code, "", 1)
	})
	for _, path := range []string{"privacy/notice", "privacy/requests", "privacy/planned", "privacy/compliance"} {
		if status, raw := p.do(t, http.MethodGet, path, sess, nil, nil); status != http.StatusNotFound {
			t.Errorf("the section is off: GET %s: %d %s", path, status, raw)
		}
	}
	var info webapi.SessionInfo
	status, raw := p.do(t, http.MethodGet, "session", sess, nil, &info)
	want(t, "session", status, raw, http.StatusOK, "")
	if info.Privacy {
		t.Error("the section is off, and the session offers it")
	}
	if !strings.Contains(p.r.logs.String(), "the personal data section is off") {
		t.Error("nothing in the log tells that the section went off")
	}
	v.plannedTick(context.Background())
	if after, err := v.secretKeys(); err != nil || len(after) != len(secretsBefore) {
		t.Errorf("secrets after the section went off: %v, %v, before %v", after, err, secretsBefore)
	}
	p.reloadFile(t, func(string) string { return terms })
	var st api.PrivacyNotice
	status, raw = p.do(t, http.MethodGet, "privacy/notice", sess, nil, &st)
	want(t, "the section is back", status, raw, http.StatusOK, "")
	if st.Current == nil || st.Current.N != 1 {
		t.Errorf("the published notice is gone: %s", raw)
	}
}

// TestStage36e_LogTerm: where the section does not work the pass of
// deletion still removes the entries of the log of actions with personal
// data past their term (SPEC §27.1, §27.6).
func TestStage36e_LogTerm(t *testing.T) {
	r := startDaemon(t, newStoreKeys(t).fileTOML())
	v := r.d.state.vault
	if v.section() != nil {
		t.Fatal("the section works without a profile that checks a code")
	}
	const key = "uuid-of-alice"
	if err := v.plog.Record(key, privacy.LogEntry{Action: privacy.ActView, By: "carol", Purpose: privacy.PurposeRecords}); err != nil {
		t.Fatal(err)
	}
	entries, err := v.plog.Entries(key)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries: %+v, %v", entries, err)
	}
	year := entries[0].Time.Local().Year()
	pass := func(at time.Time) int {
		v.passMu.Lock()
		defer v.passMu.Unlock()
		v.signinPass(at)
		left, err := v.plog.Entries(key)
		if err != nil {
			t.Fatal(err)
		}
		return len(left)
	}
	if n := pass(time.Date(year+1, time.December, 31, 12, 0, 0, 0, time.Local)); n != 1 {
		t.Error("the entry was deleted within the term")
	}
	if n := pass(time.Date(year+2, time.January, 2, 12, 0, 0, 0, time.Local)); n != 0 {
		t.Error("the entry is kept past the term")
	}
	waitEvents(t, r, "data_deleted", events.DataDeleted, func(e events.Record) bool {
		return e.Data["kind"] == privacy.DeletedLog && e.Data["rule"] == privacy.RuleRetention && e.Data["count"] == float64(1)
	})
}
