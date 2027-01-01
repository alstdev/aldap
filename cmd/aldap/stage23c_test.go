package main

// Tests of stage 23c: the calls of the user page over the web listener
// of a running daemon in vault mode.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// tPageToken is the token of the web client of the user page.
const tPageToken = "S3CR3T-web-page-0123456789abcdef0123456789"

// Own passwords the tests of the page set; they meet the default policy.
const (
	kateOwn  = "S3CR3T-own-Passw0rd-k74"
	kateNew  = "S3CR3T-new-Passw0rd-k75"
	graceOwn = "S3CR3T-own-Passw0rd-g76"
)

// pageRun is a panelRun with a web client of the role portal.
type pageRun struct {
	*panelRun
}

// pageGroups gives the console roles of the user page tests: only the
// members of Directors (alice.adams, frank.foster) hold one, so the other
// accounts of the fixture are users of the page without a role, whose
// sign-in needs no authenticator app connected with a link (SPEC §32.1).
const pageGroups = `admin_group = "CN=Directors,CN=Users,DC=test,DC=aldap"
`

// startPage starts a vault-mode daemon with the user page; appExtra
// continues [profile.app] (the transition period).
func startPage(t *testing.T, appExtra string) *pageRun {
	t.Helper()
	return startPageWith(t, appExtra, "")
}

// startPageWith is startPage with further keys of [web.portal].
func startPageWith(t *testing.T, appExtra, portalExtra string) *pageRun {
	t.Helper()
	return &pageRun{panelRun: startPanelGroups(t, "vault", pageGroups+consoleEdit, pageClient(t)+portalExtra, appExtra)}
}

// pageClient is the [[web.client]] of the user page and its [web.portal].
func pageClient(t *testing.T) string {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "page-token")
	if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`[[web.client]]
name = "page"
role = "portal"
token_file = %q
[web.portal]
session_idle = "5m"
session_max = "30m"
org_name = "Example Org"
support_contacts = "Help desk\nroom 12"
`, tokenFile)
}

// page calls the user page and decodes a 2xx answer into out.
func (p *pageRun) page(t *testing.T, method, path string, sess webapi.PortalLogin, body, out any) (int, string) {
	t.Helper()
	status, raw := p.call(t, method, "/v1/web/portal/"+path, webCall{token: tPageToken, session: sess.Session, csrf: sess.CSRF, body: body})
	if out != nil && status/100 == 2 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: answer %q: %v", method, path, raw, err)
		}
	}
	return status, string(raw)
}

// pageLogin runs the first step of a sign-in.
func (p *pageRun) pageLogin(t *testing.T, name, password string) (int, string, webapi.PortalLogin) {
	t.Helper()
	var l webapi.PortalLogin
	status, body := p.page(t, http.MethodPost, "login", webapi.PortalLogin{}, webapi.PortalLoginRequest{Username: name, Password: password}, &l)
	return status, body, l
}

// pageSignIn signs a user without 2FA in.
func (p *pageRun) pageSignIn(t *testing.T, name, password string) webapi.PortalLogin {
	t.Helper()
	status, body, l := p.pageLogin(t, name, password)
	want(t, "sign-in of "+name, status, body, http.StatusOK, "")
	return l
}

// alive reports whether a session of the page still answers.
func (p *pageRun) alive(t *testing.T, l webapi.PortalLogin) bool {
	t.Helper()
	status, _ := p.page(t, http.MethodGet, "session", l, nil, nil)
	return status == http.StatusOK
}

// pageRefused fails unless the last sign-in of name was refused with reason.
func (p *pageRun) pageRefused(t *testing.T, what, name string, status int, body, reason string) {
	t.Helper()
	want(t, what, status, body, http.StatusUnauthorized, "invalid_credentials")
	p.refused(t, what, name, status, reason)
}

// wantEvent waits for an event of a kind about an account.
func (p *pageRun) wantEvent(t *testing.T, kind, account string, match func(events.Record) bool) events.Record {
	t.Helper()
	var found events.Record
	waitFor(t, func() bool {
		evs := p.events(kind, func(e events.Record) bool { return e.Account == account && (match == nil || match(e)) })
		if len(evs) == 0 {
			return false
		}
		found = evs[len(evs)-1]
		return true
	})
	if found.Event != kind {
		t.Fatalf("no %s event of %s", kind, account)
	}
	return found
}

// storeDump returns every record of the store, keys and values, as text.
func storeDump(t *testing.T, st *store.Store) string {
	t.Helper()
	var b strings.Builder
	for _, bucket := range []string{store.BucketBlocks, store.BucketAdmins, store.BucketPasswords, store.BucketLinks, store.BucketTOTP, store.BucketTOTPLinks, store.BucketSettings, store.BucketWebCounters} {
		if err := st.ForEach(bucket, func(k string, v []byte) error {
			b.WriteString(k)
			b.Write(v)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// routePath fills the {name} segments of a route.
func routePath(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") {
			segs[i] = "x"
		}
	}
	return strings.Join(segs, "/")
}

// TestStage23c_TokenRoles is TESTING.md 83 on the daemon: the token of
// the role portal opens no call of the panel and the token of the panel
// no call of the page; the test walks every route.
func TestStage23c_TokenRoles(t *testing.T) {
	p := startPage(t, "")
	em := p.rescue(t)
	n := map[string]int{}
	for _, rt := range webapi.Routes() {
		n[rt.App]++
		other := tPageToken
		if rt.App == webapi.AppPortal {
			other = tWebToken
		}
		path := routePath(rt.Path)
		// With a live session of the other application too: the role of the
		// token decides before the session is looked at.
		for _, c := range []webCall{{token: other}, {token: other, session: em.Session, csrf: em.CSRF}} {
			if rt.Method != http.MethodGet {
				c.body = map[string]string{}
			}
			status, raw := p.call(t, rt.Method, path, c)
			want(t, rt.Method+" "+rt.Path+" with the token of the other role", status, string(raw), http.StatusForbidden, "wrong_role")
		}
		status, raw := p.call(t, rt.Method, path, webCall{token: "S3CR3T-unknown-token-0123456789abcdef0123"})
		want(t, rt.Method+" "+rt.Path+" with an unknown token", status, string(raw), http.StatusUnauthorized, "unauthorized")
	}
	if n[webapi.AppAdmin] == 0 || n[webapi.AppPortal] == 0 {
		t.Fatalf("routes of both roles must be walked: %v", n)
	}
	// The session of the panel is still there: nothing ended it.
	status, body := p.do(t, http.MethodGet, "session", em, nil, nil)
	want(t, "session of the admin panel", status, body, http.StatusOK, "")
	// A session of the page does not open the panel with the right token.
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	l := p.pageSignIn(t, "kate.king", kateOwn)
	status, raw := p.call(t, http.MethodGet, "/v1/web/admin/users", webCall{session: l.Session, csrf: l.CSRF})
	want(t, "the admin panel with a session of the page", status, string(raw), http.StatusUnauthorized, "session_required")
}

// TestStage23c_UserPage walks the user page of SPEC §22 on the daemon:
// the first own password in the transition period, the sign-in, the
// change of the password, 2FA, the link, and the end of the sessions
// after a change of the password and a block (TESTING.md 84).
func TestStage23c_UserPage(t *testing.T) {
	until := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	p := startPage(t, "transition_until = \""+until+"\"\nconsole = \"edit\"\n")
	ctx := context.Background()
	st := p.r.d.state.vault.st
	var seen []string
	page := func(method, path string, sess webapi.PortalLogin, body, out any) (int, string) {
		status, raw := p.page(t, method, path, sess, body, out)
		seen = append(seen, raw)
		return status, raw
	}

	var info webapi.PortalInfo
	status, body := page(http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.OrgName != "Example Org" || info.SupportContacts != "Help desk\nroom 12" || !info.Transition || info.Symbols != vault.Symbols ||
		info.Policy.MinLength != vault.RecommendedMinLength || info.Generator != (vault.Generator{Kind: vault.GeneratorWords, Words: 4, Length: 20}) {
		t.Fatalf("info: %+v", info)
	}

	// An account without an own password signs in with the password of
	// the directory (one bind there) and may only set its own.
	binds := p.r.dc.Calls().UserBinds()
	status, body, bob := p.pageLogin(t, `TEST\bob.brown`, "bob.brown-pass")
	seen = append(seen, body)
	want(t, "sign-in with the password of the directory", status, body, http.StatusOK, "")
	if bob.Step != webapi.StepSetPassword || bob.Account != "bob.brown" || bob.Session == "" || bob.CSRF == "" {
		t.Fatalf("session: %+v", bob.PortalSession)
	}
	if got := p.r.dc.Calls().UserBinds() - binds; got != 1 {
		t.Fatalf("%d binds to the directory for one sign-in, want 1", got)
	}
	for _, c := range []struct{ method, path string }{{http.MethodGet, "account"}, {http.MethodPost, "password/change"}, {http.MethodPost, "totp/start"}, {http.MethodPost, "login/code"}} {
		var b any
		if c.method == http.MethodPost {
			b = map[string]string{}
		}
		status, body = page(c.method, c.path, bob, b, nil)
		want(t, c.path+" before the own password", status, body, http.StatusForbidden, "wrong_step")
	}
	status, body = page(http.MethodPost, "password/set", bob, webapi.SetPasswordRequest{Current: "bob.brown-pass", Password: "bob.brown-Short1"}, nil)
	want(t, "a password with the account name", status, body, http.StatusBadRequest, "policy")
	var refusal webapi.PolicyRefusal
	if err := json.Unmarshal([]byte(body), &refusal); err != nil || len(refusal.Rules) != 1 || refusal.Rules[0] != vault.RuleUsername {
		t.Fatalf("policy refusal: %s", body)
	}
	status, body = page(http.MethodPost, "password/set", bob, webapi.SetPasswordRequest{Password: bobOwn}, nil)
	want(t, "password/set without the current password", status, body, http.StatusForbidden, webapi.ReasonInvalid)
	second := p.pageSignIn(t, "bob.brown", "bob.brown-pass")
	status, body = page(http.MethodPost, "password/set", bob, webapi.SetPasswordRequest{Current: "bob.brown-pass", Password: bobOwn}, nil)
	want(t, "password/set", status, body, http.StatusNoContent, "")
	p.wantEvent(t, events.PasswordSet, "bob.brown", func(e events.Record) bool { return e.Data["via"] == vault.ViaSelfEnroll })
	if e := p.wantEvent(t, events.SelfEnrolled, "bob.brown", nil); e.Data["profile"] != "app" || e.Level != events.LevelMedium {
		t.Fatalf("self_enrolled: %+v", e)
	}
	if p.alive(t, bob) || p.alive(t, second) {
		t.Fatal("the sessions of the account must end after the password is set")
	}
	// The password of the directory is kept nowhere, and it opens nothing
	// any more; the directory is not even asked.
	if dump := storeDump(t, st); strings.Contains(dump, "bob.brown-pass") || strings.Contains(dump, bobOwn) {
		t.Fatal("the store holds a password as it was typed")
	}
	binds = p.r.dc.Calls().UserBinds()
	status, body, _ = p.pageLogin(t, "bob.brown", "bob.brown-pass")
	p.pageRefused(t, "the password of the directory after the own one", "bob.brown", status, body, webapi.ReasonInvalid)
	if got := p.r.dc.Calls().UserBinds(); got != binds {
		t.Fatal("the directory was asked for an account with an own password")
	}
	refusedBody := body
	bob = p.pageSignIn(t, "bob.brown@test.aldap", bobOwn)
	if bob.Step != "" {
		t.Fatalf("sign-in with the own password: %+v", bob.PortalSession)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("LDAP bind with the password set on the page: %v", err)
	}

	// Every refusal answers alike: an unknown name, a wrong password of
	// the directory, a disabled account (not in the copy).
	for _, tc := range []struct{ name, pass, reason string }{
		{"nobody.at.all", "bob.brown-pass", webapi.ReasonInvalid},
		{"kate.king", "not-the-password", webapi.ReasonInvalid},
		{"carol.clark", "carol.clark-pass", webapi.ReasonInvalid},
		{p.r.ownAccount(t, "bob.brown").Key, bobOwn, webapi.ReasonInvalid},
	} {
		status, body, _ = p.pageLogin(t, tc.name, tc.pass)
		p.pageRefused(t, "sign-in of "+tc.name, tc.name, status, body, tc.reason)
		if body != refusedBody {
			t.Fatalf("the refusal of %s differs: %s", tc.name, body)
		}
	}

	// The account screen and the change of the password.
	var acct webapi.PortalAccount
	status, body = page(http.MethodGet, "account", bob, nil, &acct)
	want(t, "account", status, body, http.StatusOK, "")
	if acct.Account != "bob.brown" || acct.Access != api.AccessOK || acct.PasswordSet == nil || acct.TOTP {
		t.Fatalf("account: %+v", acct)
	}
	status, body = page(http.MethodPost, "password/change", bob, webapi.ChangePasswordRequest{Current: "bob.brown-pass", Password: kateNew}, nil)
	want(t, "change with the password of the directory", status, body, http.StatusForbidden, "invalid_credentials")
	status, body = page(http.MethodPost, "password/change", bob, webapi.ChangePasswordRequest{Current: bobOwn, Password: bobOwn}, nil)
	want(t, "change to the same password", status, body, http.StatusBadRequest, "policy")

	// 2FA: the secret is shown once, a code and the password connect it.
	var en webapi.Enrolment
	status, body = p.page(t, http.MethodPost, "totp/start", bob, map[string]string{}, &en)
	want(t, "totp/start", status, body, http.StatusOK, "")
	sec, err := totp.DecodeSecret(en.Secret)
	if err != nil || en.Account != "bob.brown" || !strings.HasPrefix(en.URI, "otpauth://totp/") {
		t.Fatalf("enrolment: %v", err)
	}
	code := func() string {
		p.b.clk.add(totp.Period)
		return totp.Code(sec, totp.Step(p.b.clk.now()))
	}
	status, body = page(http.MethodPost, "totp/confirm", bob, webapi.TOTPConfirmRequest{Password: "bob.brown-pass", Code: code()}, nil)
	want(t, "totp/confirm with a wrong password", status, body, http.StatusForbidden, "invalid_credentials")
	wrong := "000000"
	if now := totp.Step(p.b.clk.now()); totp.Code(sec, now) == wrong || totp.Code(sec, now+1) == wrong || totp.Code(sec, now-1) == wrong {
		wrong = "000001"
	}
	// A sign-in clears the failures counted so far: the test is about the
	// answers, not about the lock. The secret keeps waiting.
	bob = p.pageSignIn(t, "bob.brown", bobOwn)
	status, body = page(http.MethodPost, "totp/confirm", bob, webapi.TOTPConfirmRequest{Password: bobOwn, Code: wrong}, nil)
	want(t, "totp/confirm with a wrong code", status, body, http.StatusForbidden, "invalid_code")
	status, body = page(http.MethodPost, "totp/confirm", bob, webapi.TOTPConfirmRequest{Password: bobOwn, Code: code()}, nil)
	want(t, "totp/confirm", status, body, http.StatusNoContent, "")
	p.wantEvent(t, events.TOTPEnrolled, "bob.brown", func(e events.Record) bool { return e.Data["by"] == "bob.brown" })
	status, body = page(http.MethodPost, "totp/start", bob, map[string]string{}, nil)
	want(t, "totp/start with 2FA connected", status, body, http.StatusConflict, "exists")

	// With 2FA the sign-in has a second step, and the change of the
	// password needs a code; a refused new password does not use it up.
	status, body, first := p.pageLogin(t, "bob.brown", bobOwn)
	seen = append(seen, body)
	want(t, "first step", status, body, http.StatusOK, "")
	if first.Step != webapi.StepTOTP {
		t.Fatalf("first step: %+v", first.PortalSession)
	}
	status, body = page(http.MethodGet, "account", first, nil, nil)
	want(t, "account before the code", status, body, http.StatusForbidden, "wrong_step")
	var full webapi.PortalLogin
	status, body = p.page(t, http.MethodPost, "login/code", first, webapi.CodeRequest{Code: code()}, &full)
	want(t, "login/code", status, body, http.StatusOK, "")
	if full.Step != "" || full.Session == first.Session || p.alive(t, first) || !p.alive(t, full) {
		t.Fatalf("after the code: %+v", full.PortalSession)
	}
	c := code()
	status, body = page(http.MethodPost, "password/change", full, webapi.ChangePasswordRequest{Current: bobOwn, Code: c, Password: "short"}, nil)
	want(t, "a refused new password", status, body, http.StatusBadRequest, "policy")
	status, body = page(http.MethodPost, "password/change", full, webapi.ChangePasswordRequest{Current: bobOwn, Code: wrong, Password: kateNew}, nil)
	want(t, "change with a wrong code", status, body, http.StatusForbidden, "invalid_credentials")
	// Without the code the answer does not tell that the current password
	// was right, whatever the new one is: a refused new password included.
	status, body = page(http.MethodPost, "password/change", full, webapi.ChangePasswordRequest{Current: bobOwn, Password: "short"}, nil)
	want(t, "a right password without the code", status, body, http.StatusForbidden, "invalid_credentials")
	status, body = page(http.MethodPost, "password/change", full, webapi.ChangePasswordRequest{Current: bobOwn, Code: c, Password: kateNew}, nil)
	want(t, "password/change", status, body, http.StatusNoContent, "")
	p.wantEvent(t, events.PasswordChanged, "bob.brown", func(e events.Record) bool { return e.Data["via"] == vault.ViaChange })
	if p.alive(t, full) || p.alive(t, bob) {
		t.Fatal("the sessions of the account must end after the change of the password")
	}
	status, body, _ = p.pageLogin(t, "bob.brown", bobOwn)
	want(t, "the old password after the change", status, body, http.StatusUnauthorized, "invalid_credentials")

	// A link of an administrator: the pair of name and code is checked on
	// the first screen and sets the password on the second.
	link, err := p.ctl.UserLinkAs(ctx, "grace.green", "test", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	status, body = page(http.MethodPost, "link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: "grace.green", Link: "0000-0000-0000"}, nil)
	want(t, "a wrong code of the link", status, body, http.StatusForbidden, "invalid_link")
	status, body = page(http.MethodPost, "link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: "kate.king", Link: link.Code}, nil)
	want(t, "the link of another account", status, body, http.StatusForbidden, "invalid_link")
	status, body = page(http.MethodPost, "link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: "grace.green", Link: strings.ToLower(link.Code)}, nil)
	// No version of the notice is published: nothing to read first.
	want(t, "link/check", status, body, http.StatusOK, "")
	if !strings.Contains(body, `"notice":0`) {
		t.Fatalf("link/check: %s", body)
	}
	status, body = page(http.MethodPost, "link/password", webapi.PortalLogin{}, webapi.LinkPasswordRequest{Username: "grace.green", Link: link.Code, Password: "short"}, nil)
	want(t, "a refused password with a link", status, body, http.StatusBadRequest, "policy")
	status, body = page(http.MethodPost, "link/password", webapi.PortalLogin{}, webapi.LinkPasswordRequest{Username: "grace.green", Link: link.Code, Password: graceOwn}, nil)
	want(t, "link/password", status, body, http.StatusNoContent, "")
	p.wantEvent(t, events.PasswordLinkUsed, "grace.green", nil)
	status, body = page(http.MethodPost, "link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: "grace.green", Link: link.Code}, nil)
	want(t, "a used link", status, body, http.StatusForbidden, "invalid_link")
	grace := p.pageSignIn(t, "grace.green", graceOwn)

	// A block here ends the sessions of the account and refuses its
	// sign-in, its link and its password; another account is not touched.
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	kate := p.pageSignIn(t, "kate.king", kateOwn)
	if _, err := p.ctl.UserBlock(ctx, "grace.green", webapi.BlockRequest{Reason: "test"}, "test", "admin"); err != nil {
		t.Fatal(err)
	}
	status, body = page(http.MethodGet, "account", grace, nil, nil)
	want(t, "a call of a blocked account", status, body, http.StatusUnauthorized, "session_required")
	status, body, _ = p.pageLogin(t, "grace.green", graceOwn)
	p.pageRefused(t, "sign-in of a blocked account", "grace.green", status, body, webapi.ReasonNoAccess)
	if body != refusedBody {
		t.Fatalf("the refusal of a blocked account differs: %s", body)
	}
	blockedLink, err := p.ctl.UserLinkAs(ctx, "grace.green", "test", config.RoleAdmin)
	if err == nil {
		status, body = page(http.MethodPost, "link/password", webapi.PortalLogin{}, webapi.LinkPasswordRequest{Username: "grace.green", Link: blockedLink.Code, Password: kateNew}, nil)
		want(t, "a link of a blocked account", status, body, http.StatusForbidden, "invalid_link")
	}
	if !p.alive(t, kate) {
		t.Fatal("the block of one account ended the session of another")
	}
	if err := p.ctl.UserUnblock(ctx, "grace.green", "test", "admin"); err != nil {
		t.Fatal(err)
	}
	if p.alive(t, grace) {
		t.Fatal("a session ended by a block came back")
	}

	// The idle time of [web.portal].
	p.b.clk.add(5 * time.Minute)
	if p.alive(t, kate) {
		t.Fatal("the session outlived session_idle of [web.portal]")
	}

	// After the transition period: no sign-in with the password of the
	// directory, the directory is not asked, and an open step closes.
	status, body, dan := p.pageLogin(t, "dan.davis", "dan.davis-pass")
	want(t, "sign-in of dan.davis in the transition period", status, body, http.StatusOK, "")
	if err := p.r.d.state.vault.pw.SetTransition("app", p.b.clk.now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	status, body = page(http.MethodPost, "password/set", dan, webapi.SetPasswordRequest{Current: "dan.davis-pass", Password: danOwn}, nil)
	want(t, "password/set after the transition period", status, body, http.StatusUnauthorized, "session_required")
	if has, err := p.r.d.state.vault.pw.Has(p.r.ownAccount(t, "dan.davis").Key); err != nil || has {
		t.Fatalf("a password was set after the transition period: %v %v", has, err)
	}
	binds = p.r.dc.Calls().UserBinds()
	status, body, _ = p.pageLogin(t, "dan.davis", "dan.davis-pass")
	p.pageRefused(t, "the password of the directory after the transition period", "dan.davis", status, body, webapi.ReasonNoPassword)
	if got := p.r.dc.Calls().UserBinds(); got != binds || body != refusedBody {
		t.Fatalf("after the transition period: %d binds, answer %s", got-binds, body)
	}
	status, body = page(http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.Transition {
		t.Fatal("info reports a transition period that ended")
	}

	// TESTING.md 88: the failed sign-ins of the page locked nothing for LDAP.
	if locks := p.ctl.Locks(); len(locks) != 0 {
		t.Fatalf("failed sign-ins of the page created LDAP locks: %+v", locks)
	}

	// TESTING.md 90: no answer of the page holds a hash, a password, the
	// code of a link or a 2FA secret (the secret appears once, where the
	// user connects it: that answer is not in seen).
	hashes, err := storeValues(st)
	if err != nil {
		t.Fatal(err)
	}
	secrets := append([]string{link.Code, bobOwn, kateOwn, kateNew, graceOwn, "bob.brown-pass", "dan.davis-pass", en.Secret, "otpauth://", "argon2"}, hashes...)
	if len(hashes) < 3 || len(seen) < 30 {
		t.Fatalf("%d hashes, %d answers: the check covers too little", len(hashes), len(seen))
	}
	for _, body := range seen {
		for _, s := range secrets {
			if strings.Contains(body, s) {
				t.Fatalf("an answer of the page carries a secret:\n%s", body)
			}
		}
	}
	p.b.noWebSecrets(t, link.Code, bobOwn, kateOwn, kateNew, graceOwn, "bob.brown-pass", "dan.davis-pass", en.Secret, tPageToken)
	for _, e := range p.events(events.WebLoginOK, func(e events.Record) bool { return e.Data["app"] == webapi.AppPortal }) {
		if e.Data["kind"] != webapi.KindUser || e.ClientIP != tBrowserAddr {
			t.Fatalf("web_login_ok of the page: %+v", e)
		}
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage23c_PageSettings: the settings of the user page are changed
// in the panel, kept in the store and shown by the page.
func TestStage23c_PageSettings(t *testing.T) {
	p := startPage(t, "")
	em := p.rescue(t)
	var s webapi.Settings
	status, body := p.do(t, http.MethodGet, "settings", em, nil, &s)
	want(t, "settings", status, body, http.StatusOK, "")
	if s.Page == nil || s.Page.Configured.OrgName != "Example Org" || !s.Page.Stored.Empty() || s.Page.Effective != s.Page.Configured ||
		s.Page.Configured.Generator != (vault.Generator{Kind: vault.GeneratorWords, Words: 4, Length: 20}) {
		t.Fatalf("settings: %s", body)
	}
	kind, words, length, org, contacts, minLen := vault.GeneratorChars, 6, 16, "Example Org, branch", "", 24
	req := webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen},
		Page: &vault.PageOverride{Generator: vault.GeneratorOverride{Kind: &kind, Words: &words, Length: &length}, OrgName: &org, SupportContacts: &contacts}}
	s = webapi.Settings{}
	status, body = p.do(t, http.MethodPut, "settings", em, req, &s)
	want(t, "settings with the page", status, body, http.StatusOK, "")
	if s.Page.Effective != (vault.Page{Generator: vault.Generator{Kind: kind, Words: words, Length: length}, OrgName: org, Password: config.PortalPasswordAldap,
		Style: "plain", Color: "blue", Background: "soft", DirectoryPasswordName: "work", UsernameHint: config.UsernameHintComputer}) || s.Page.Configured.OrgName != "Example Org" {
		t.Fatalf("settings after the change: %s", body)
	}
	var changed events.Record
	waitFor(t, func() bool {
		evs := p.events(events.SettingsChanged, nil)
		if len(evs) == 0 {
			return false
		}
		changed = evs[len(evs)-1]
		return true
	})
	keys := fmt.Sprint(changed.Data["keys"])
	for _, k := range []string{"vault.policy.min_length", "vault.generator.kind", "vault.generator.words", "vault.generator.length", "web.portal.org_name", "web.portal.support_contacts"} {
		if !strings.Contains(keys, k) {
			t.Fatalf("settings_changed lacks %s: %s", k, keys)
		}
	}
	if raw, _ := json.Marshal(changed); strings.Contains(string(raw), "branch") {
		t.Fatalf("settings_changed carries a value: %s", raw)
	}
	// The page shows the values in force; the length of a password of
	// random characters is never below the policy.
	var info webapi.PortalInfo
	status, body = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.OrgName != org || info.SupportContacts != "" || info.Policy.MinLength != minLen ||
		info.Generator != (vault.Generator{Kind: kind, Words: words, Length: minLen}) {
		t.Fatalf("info: %s", body)
	}
	// A value out of bounds changes nothing.
	bad := 99
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{Generator: vault.GeneratorOverride{Words: &bad}}}, nil)
	want(t, "generator out of bounds", status, body, http.StatusBadRequest, "bad_request")
	newline := "Example\nOrg"
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{OrgName: &newline}}, nil)
	want(t, "a name with a line break", status, body, http.StatusBadRequest, "bad_request")
	status, body = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.OrgName != org || info.Policy.MinLength != minLen {
		t.Fatalf("a refused change was applied: %s", body)
	}
	// The values survive a restart of the web API over the same store,
	// and an absent value goes back to the configuration.
	p.stopWeb()
	p.serveWeb(t)
	status, body = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info after a restart", status, body, http.StatusOK, "")
	if info.OrgName != org {
		t.Fatalf("after a restart: %s", body)
	}
	em = p.rescue(t)
	s = webapi.Settings{}
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{}, &s)
	want(t, "reset", status, body, http.StatusOK, "")
	if !s.Page.Stored.Empty() || s.Page.Effective != s.Page.Configured {
		t.Fatalf("after the reset: %s", body)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage23c_Proxy: in proxy mode there is no user page: its calls
// refuse, and the settings of the page cannot be kept.
func TestStage23c_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "")
	if _, err := p.ctl.PortalInfo(); err == nil {
		t.Fatal("the user page answers in proxy mode")
	}
	if res, err := p.ctl.PortalSignIn(context.Background(), webapi.UserCredentials{Name: "alice.adams", Password: "alice.adams-pass"}); err == nil || res.User.Key != "" {
		t.Fatalf("sign-in in proxy mode: %+v %v", res, err)
	}
	if p.ctl.PortalAccess("x", false) {
		t.Fatal("an account has access to the page in proxy mode")
	}
	em := p.rescue(t)
	var s webapi.Settings
	status, body := p.do(t, http.MethodGet, "settings", em, nil, &s)
	want(t, "settings", status, body, http.StatusOK, "")
	if s.Page != nil {
		t.Fatalf("settings of the page in proxy mode: %s", body)
	}
	org := "Example Org"
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{OrgName: &org}}, nil)
	want(t, "settings of the page in proxy mode", status, body, http.StatusConflict, "not_vault")
}

// TestStage23c_NameForms: failed sign-ins are counted per account, not
// per spelling of its name. No spelling has a counter of its own, and a
// sign-in of one account never clears the failures of another, in the
// page and in the panel.
func TestStage23c_NameForms(t *testing.T) {
	p := startPage(t, "")
	limit := p.r.d.cfg.Ratelimit.Account.MaxFailures
	if limit < 3 {
		t.Fatalf("account.max_failures = %d, the test needs at least 3", limit)
	}
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	p.r.setOwnPassword(t, "grace.green", graceOwn)

	// The user page. A name that reads like kate.king and denotes
	// grace.green is a sign-in of grace.green.
	for i := 0; i < limit-1; i++ {
		status, body, _ := p.pageLogin(t, "kate.king", "S3CR3T-wrong-guess")
		want(t, "wrong password", status, body, http.StatusUnauthorized, "invalid_credentials")
	}
	status, body, other := p.pageLogin(t, `kate.king@x\grace.green`, graceOwn)
	want(t, "sign-in under a prefixed name", status, body, http.StatusOK, "")
	if other.Account != "grace.green" {
		t.Fatalf("signed in as %q", other.Account)
	}
	status, body, _ = p.pageLogin(t, `one=\kate.king`, "S3CR3T-wrong-guess")
	want(t, "wrong password under a prefixed name", status, body, http.StatusUnauthorized, "invalid_credentials")
	for _, name := range []string{"kate.king", `two=\kate.king`, "kate.king@test.aldap", `TEST\Kate.King`} {
		status, body, _ = p.pageLogin(t, name, kateOwn)
		want(t, "a locked account as "+name, status, body, http.StatusUnauthorized, "invalid_credentials")
		p.refused(t, "a locked account as "+name, name, status, webapi.ReasonBlocked)
	}

	// The panel: the same with two administrators.
	p.connect2FA(t, "alice.adams")
	p.connect2FA(t, "frank.foster")
	panel := func(name, password, account string) int {
		status, _ := p.call(t, http.MethodPost, "/v1/web/admin/login", webCall{
			body: webapi.LoginRequest{Kind: webapi.KindDirectory, Username: name, Password: password, Code: p.code(account), Key: consoleKey.text}})
		return status
	}
	for i := 0; i < limit-1; i++ {
		if status := panel("alice.adams", "S3CR3T-wrong-guess", "alice.adams"); status != http.StatusUnauthorized {
			t.Fatalf("wrong password in the admin panel: %d", status)
		}
	}
	if status := panel(`alice.adams@x\frank.foster`, consolePass("frank.foster"), "frank.foster"); status != http.StatusOK {
		t.Fatalf("sign-in to the admin panel under a prefixed name: %d", status)
	}
	if status := panel(`one=\alice.adams`, "S3CR3T-wrong-guess", "alice.adams"); status != http.StatusUnauthorized {
		t.Fatalf("wrong password in the admin panel under a prefixed name: %d", status)
	}
	for _, name := range []string{"alice.adams", `two=\alice.adams`, "alice.adams@test.aldap"} {
		status := panel(name, consolePass("alice.adams"), "alice.adams")
		p.refused(t, "a locked administrator as "+name, name, status, webapi.ReasonBlocked)
	}
}
