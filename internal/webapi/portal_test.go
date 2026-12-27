package webapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/totp"
	"aldap/internal/vault"
)

// Example values of the user page tests (never real credentials).
const (
	umaPass    = "Own-Password-of-Uma-1"
	victorPass = "Own-Password-of-Victor-2"
	wendyDir   = "Directory-Password-of-Wendy-3"
	newPass    = "A-New-Own-Password-4"
	linkCode   = "AAAA-BBBB-CCCC"
)

var victorSecret = []byte("victor-2fa-secret-00")

// pageEnv is a server with a fake user page: uma has an own password,
// victor has one and 2FA, wendy has none yet (transition period), xavier
// lost the access, yuri has no password and no transition period.
func pageEnv(t *testing.T, opts ...envOpt) (*env, *fakePortal) {
	t.Helper()
	var page *fakePortal
	opts = append([]envOpt{func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		page = newFakePortal(o.Now)
		o.Portal, o.Mode = page, "vault"
	}}, opts...)
	e := newEnv(t, opts...)
	page.add(&fakeUser{key: "k-uma", name: "uma", password: umaPass})
	page.add(&fakeUser{key: "k-victor", name: "victor", password: victorPass, secret: victorSecret, enrolled: true})
	page.add(&fakeUser{key: "k-wendy", name: "wendy", dirPassword: wendyDir, transition: true})
	page.add(&fakeUser{key: "k-xavier", name: "xavier", password: "Own-Password-of-Xavier-5", noAccess: true})
	page.add(&fakeUser{key: "k-yuri", name: "yuri"})
	return e, page
}

func (e *env) pageLogin(name, password string) resp {
	e.t.Helper()
	return e.page(PortalLogin{}, "POST", "login", PortalLoginRequest{Username: name, Password: password})
}

// signIn runs the first step and returns the session.
func (e *env) signIn(name, password string) PortalLogin {
	e.t.Helper()
	r := e.pageLogin(name, password)
	if r.status != http.StatusOK {
		e.t.Fatalf("sign-in of %s: %d %s", name, r.status, r.body)
	}
	var l PortalLogin
	if err := json.Unmarshal(r.body, &l); err != nil {
		e.t.Fatal(err)
	}
	return l
}

func (e *env) alive(l PortalLogin) bool {
	e.t.Helper()
	return e.page(l, "GET", "session", nil).status == http.StatusOK
}

// TestPortal_SignIn: the answer to every refusal is the same (SPEC
// §22.2); the reason goes to the audit only.
func TestPortal_SignIn(t *testing.T) {
	e, page := pageEnv(t)
	r := e.page(PortalLogin{}, "GET", "info", nil)
	var info PortalInfo
	if err := json.Unmarshal(r.body, &info); err != nil || r.status != http.StatusOK || info.OrgName != "Example Org" ||
		info.Symbols != vault.Symbols || info.Policy.MinLength != vault.RecommendedMinLength || !info.Transition || info.Generator.Words != 4 {
		t.Fatalf("info: %d %s", r.status, r.body)
	}
	var first []byte
	for _, tc := range []struct{ name, user, pass, reason string }{
		{"unknown account", "nobody", umaPass, ReasonInvalid},
		{"wrong password", "uma", "Not-the-Password-0", ReasonInvalid},
		{"empty password", "uma", "", ReasonInvalid},
		{"huge password", "uma", strings.Repeat("a", maxPasswordBytes+1), ReasonInvalid},
		{"no access", "xavier", "Own-Password-of-Xavier-5", ReasonNoAccess},
		{"no own password, no transition period", "yuri", "Any-Password-123", ReasonNoPassword},
		{"wrong password of the directory", "wendy", "Not-the-Password-0", ReasonInvalid},
	} {
		before := e.ev.count(events.WebLoginFail, tc.reason)
		r := e.pageLogin(tc.user, tc.pass)
		if r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" {
			t.Fatalf("%s: %d %s", tc.name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if !bytes.Equal(first, r.body) {
			t.Errorf("%s: the answer differs: %s", tc.name, r.body)
		}
		if got := e.ev.count(events.WebLoginFail, tc.reason); got != before+1 {
			t.Errorf("%s: web_login_fail{%s}: %d, want %d", tc.name, tc.reason, got, before+1)
		}
		// One account does not lock the address in this table.
		e.s.counters = newCounters("", nil, e.s.log)
	}
	for _, ev := range e.ev.all() {
		if ev.Data["kind"] != KindUser || ev.Data["app"] != AppPortal {
			t.Errorf("event %s{%s}: %v", ev.Event, ev.Reason, ev.Data)
		}
	}
	if e.s.sessions.len() != 0 {
		t.Fatal("a refused sign-in left a session")
	}

	// A refusal takes at least as long as a password check of the page
	// (the check of this very call moved the average a quarter down).
	e.s.userFloor.Store(int64(time.Hour))
	e.slept = nil
	e.pageLogin("uma", "Not-the-Password-0")
	if len(e.slept) != 1 || e.slept[0] < 44*time.Minute {
		t.Errorf("refusal not padded to the password check: %v", e.slept)
	}
	e.s.userFloor.Store(0)
	e.s.counters = newCounters("", nil, e.s.log)

	// The right password of an account without 2FA signs in at once.
	l := e.signIn("uma", umaPass)
	for _, ev := range e.ev.all() {
		if ev.Event == events.WebLoginOK && (ev.Account != "uma" || ev.Key == "") {
			t.Errorf("web_login_ok without the key of the account: %+v", ev)
		}
	}
	if l.Step != "" || l.Account != "uma" || e.ev.count(events.WebLoginOK, "") != 1 {
		t.Fatalf("session = %+v", l.PortalSession)
	}
	if want := e.clk.now().Add(e.web.Portal.SessionIdle.D()); !l.Expires.Equal(want) {
		t.Errorf("expires %v, want %v", l.Expires, want)
	}
	var acct PortalAccount
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &acct) != nil || acct.Account != "uma" || acct.TOTP {
		t.Fatalf("account: %d %s", r.status, r.body)
	}
	if r := e.page(l, "POST", "logout", nil); r.status != http.StatusNoContent || e.alive(l) {
		t.Fatalf("sign-out: %d", r.status)
	}

	// The store or the directory cannot be asked: the same answer, not
	// counted against the account.
	page.down = true
	for i := 0; i < e.rl.Account.MaxFailures+2; i++ {
		if r := e.pageLogin("uma", umaPass); r.status != http.StatusUnauthorized || !bytes.Equal(first, r.body) {
			t.Fatalf("store locked: %d %s", r.status, r.body)
		}
	}
	if r := e.page(PortalLogin{}, "GET", "info", nil); r.status != http.StatusServiceUnavailable || r.code() != "store_locked" {
		t.Errorf("info, store locked: %d %s", r.status, r.code())
	}
	page.down = false
	if e.ev.count(events.WebBlocked, "") != 0 {
		t.Error("a failure of the service locked the account")
	}
	e.signIn("uma", umaPass)
}

// TestPortal_Limits: failed sign-ins lock the account and the address
// like in the panel, counted apart from it; the answer does not change.
func TestPortal_Limits(t *testing.T) {
	e, page := pageEnv(t)
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		e.pageLogin(`EXAMPLE\Uma`, "Not-the-Password-0")
	}
	checks := page.checks
	if r := e.pageLogin("uma@example.org", umaPass); r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" {
		t.Fatalf("locked account: %d %s", r.status, r.body)
	}
	if page.checks != checks || e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Error("a locked account reached the password check")
	}
	blocked := 0
	for _, ev := range e.ev.all() {
		if ev.Event == events.WebBlocked {
			blocked++
			if ev.Data["app"] != AppPortal || ev.Data["target"] != TargetAccount || ev.Data["key"] != "uma/k-uma" {
				t.Errorf("web_blocked: %v", ev.Data)
			}
		}
	}
	if blocked != 1 {
		t.Fatalf("%d web_blocked events", blocked)
	}
	// The lock of the page does not stop the panel, and the other way round.
	if e.s.counters.blocked(AppAdmin, browserIP, "uma", e.s.state.Load().lim, e.clk.now()) {
		t.Error("a lock of the user page locked the panel")
	}
	e.clk.add(e.rl.Account.LockDuration.D() + time.Second)
	e.signIn("uma", umaPass)
}

// TestPortal_TwoSteps: with 2FA the code is asked after the right
// password; until then the session opens only that step.
func TestPortal_TwoSteps(t *testing.T) {
	e, _ := pageEnv(t)
	first := e.signIn("victor", victorPass)
	if first.Step != StepTOTP || e.ev.count(events.WebLoginOK, "") != 0 {
		t.Fatalf("first step: %+v, %d web_login_ok", first.PortalSession, e.ev.count(events.WebLoginOK, ""))
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "account"}, {"POST", "password/change"}, {"POST", "password/set"}, {"POST", "totp/start"}, {"POST", "totp/confirm"},
	} {
		if r := e.page(first, c.method, c.path, nil); r.status != http.StatusForbidden || r.code() != "wrong_step" {
			t.Errorf("%s %s before the code: %d %s", c.method, c.path, r.status, r.code())
		}
	}
	if !e.alive(first) {
		t.Fatal("the session of the first step must answer session")
	}
	if r := e.page(first, "POST", "login/code", CodeRequest{Code: "000000"}); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonTOTPInvalid) != 1 {
		t.Error("a wrong code is not in the audit")
	}
	code := e.codeOf(victorSecret)
	r := e.page(first, "POST", "login/code", CodeRequest{Code: code})
	var l PortalLogin
	if err := json.Unmarshal(r.body, &l); err != nil || r.status != http.StatusOK || l.Step != "" || l.Account != "victor" {
		t.Fatalf("right code: %d %s", r.status, r.body)
	}
	// A new identifier: the one issued before the code opens nothing.
	if l.Session == first.Session || l.CSRF == first.CSRF || e.alive(first) || !e.alive(l) {
		t.Fatal("the session of the first step must end once the code is accepted")
	}
	if e.ev.count(events.WebLoginOK, "") != 1 {
		t.Errorf("%d web_login_ok", e.ev.count(events.WebLoginOK, ""))
	}
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK {
		t.Fatalf("account after the code: %d", r.status)
	}
	if r := e.page(l, "POST", "login/code", CodeRequest{Code: code}); r.status != http.StatusForbidden || r.code() != "wrong_step" {
		t.Errorf("the code step of a signed-in session: %d %s", r.status, r.code())
	}
	// A used code does not open a second session.
	second := e.signIn("victor", victorPass)
	if r := e.page(second, "POST", "login/code", CodeRequest{Code: code}); r.status != http.StatusForbidden {
		t.Fatalf("a used code was accepted: %d", r.status)
	}
	// Wrong codes count like wrong passwords; the lock ends the sessions
	// of the account, the signed-in one too.
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		e.page(second, "POST", "login/code", CodeRequest{Code: "000000"})
	}
	if e.alive(second) || e.alive(l) || e.ev.count(events.WebBlocked, "") != 1 {
		t.Error("the lock after wrong codes must end the sessions of the account")
	}
	e.clk.add(totp.Period)
	if r := e.pageLogin("victor", victorPass); r.status != http.StatusUnauthorized {
		t.Fatalf("sign-in of a locked account: %d", r.status)
	}
}

// TestPortal_SetPassword: an account without an own password signs in
// with the password of the directory and may only set its own (SPEC
// §22.2); then it signs in again.
func TestPortal_SetPassword(t *testing.T) {
	e, page := pageEnv(t)
	wendy := page.users["k-wendy"]
	l := e.signIn("wendy", wendyDir)
	if l.Step != StepSetPassword || e.ev.count(events.WebLoginOK, "") != 1 {
		t.Fatalf("session = %+v", l.PortalSession)
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "account"}, {"POST", "password/change"}, {"POST", "login/code"}, {"POST", "totp/start"}, {"POST", "totp/confirm"},
	} {
		if r := e.page(l, c.method, c.path, nil); r.status != http.StatusForbidden || r.code() != "wrong_step" {
			t.Errorf("%s %s before the own password: %d %s", c.method, c.path, r.status, r.code())
		}
	}
	r := e.page(l, "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: "short"})
	var refusal PolicyRefusal
	if err := json.Unmarshal(r.body, &refusal); err != nil || r.status != http.StatusBadRequest || refusal.Code != "policy" ||
		!slices.Equal(refusal.Rules, []vault.Rule{vault.RuleMinLength}) || bytes.Contains(r.body, []byte("short")) {
		t.Fatalf("policy refusal: %d %s", r.status, r.body)
	}
	if !e.alive(l) || wendy.password != "" {
		t.Fatal("a refused password must leave the step open")
	}
	// The password the person signed in with confirms the step, and the
	// new one must differ from it.
	for what, req := range map[string]SetPasswordRequest{"without the current password": {Password: newPass}, "a wrong current password": {Current: "Not-The-Password-7", Password: newPass}} {
		if r := e.page(l, "POST", "password/set", req); r.status != http.StatusForbidden || r.code() != ReasonInvalid || wendy.password != "" || !e.alive(l) {
			t.Fatalf("%s: %d %s", what, r.status, r.body)
		}
	}
	r = e.page(l, "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: wendyDir})
	if err := json.Unmarshal(r.body, &refusal); err != nil || r.status != http.StatusBadRequest || !slices.Equal(refusal.Rules, []vault.Rule{vault.RuleDirectoryPassword}) || wendy.password != "" {
		t.Fatalf("the password of the directory again: %d %s", r.status, r.body)
	}
	// A session carried to another address sets nothing; it goes on where
	// it was opened.
	if r := e.pageFrom(l, "203.0.113.200", "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: newPass}); r.status != http.StatusConflict || r.code() != EndAddressChanged || wendy.password != "" || !e.alive(l) {
		t.Fatalf("another address: %d %s", r.status, r.body)
	}
	other := e.signIn("wendy", wendyDir)
	panel := e.sessionOf(&fakeAdmin{key: "k-wendy", name: "wendy", role: config.RoleViewer})
	if r := e.page(l, "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: newPass}); r.status != http.StatusNoContent || wendy.password != newPass {
		t.Fatalf("set password: %d %s", r.status, r.body)
	}
	// Every web session of the account ends: the person signs in again.
	if e.alive(l) || e.alive(other) {
		t.Error("the sessions of the page must end after the password is set")
	}
	if e.s.sessions.get(AppAdmin, panel.Session, browserIP, e.clk.now(), true).ok {
		t.Error("the panel session of the account must end after the password is set")
	}
	if got := e.signIn("wendy", newPass); got.Step != "" {
		t.Fatalf("sign-in with the own password: %+v", got.PortalSession)
	}
	if r := e.pageLogin("wendy", wendyDir); r.status != http.StatusUnauthorized {
		t.Fatalf("the password of the directory still signs in: %d", r.status)
	}
	// The step closed meanwhile (a password exists): the session ends.
	stale := e.userSession(wendy, StepSetPassword)
	if r := e.page(stale, "POST", "password/set", SetPasswordRequest{Password: "Another-Own-Password-6"}); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("closed step: %d %s", r.status, r.code())
	}
	if e.alive(stale) || wendy.password != newPass {
		t.Error("a closed step changed the password or kept its session")
	}
}

// TestPortal_Link: setting a password with a link needs no session; the
// answer to every wrong pair of name and code is the same and counted.
func TestPortal_Link(t *testing.T) {
	e, page := pageEnv(t, withLimits(4, 50))
	uma := page.users["k-uma"]
	uma.link = linkCode
	page.users["k-xavier"].link = linkCode
	check := func(name, link string) resp {
		return e.page(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: name, Link: link})
	}
	var first []byte
	for i, tc := range []struct{ name, link string }{{"nobody", linkCode}, {"uma", "ZZZZ-ZZZZ-ZZZZ"}, {"xavier", linkCode}, {"victor", linkCode}} {
		r := check(tc.name, tc.link)
		if r.status != http.StatusForbidden || r.code() != "invalid_link" {
			t.Fatalf("%s: %d %s", tc.name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if !bytes.Equal(first, r.body) {
			t.Errorf("%s: the answer differs", tc.name)
		}
		if got := e.ev.count(events.WebLoginFail, ReasonLinkInvalid); got != i+1 {
			t.Errorf("%s: %d web_login_fail{link_invalid}", tc.name, got)
		}
	}
	if r := check("uma", linkCode); r.status != http.StatusOK || uma.link != linkCode {
		t.Fatalf("right pair: %d %s", r.status, r.body)
	}
	set := func(name, link, password string) resp {
		return e.page(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: name, Link: link, Password: password})
	}
	// A refused password costs neither the link nor a counted failure.
	for i := 0; i < 6; i++ {
		if r := set("uma", linkCode, "short"); r.status != http.StatusBadRequest || r.code() != "policy" {
			t.Fatalf("policy refusal: %d %s", r.status, r.body)
		}
	}
	if uma.link != linkCode || uma.password != umaPass {
		t.Fatal("a refused password used the link up")
	}
	page.add(&fakeUser{key: "k-zoe", name: "zoe", password: "Own-Password-of-Zoe-7"})
	l := e.signIn("uma", umaPass)
	panel := e.sessionOf(&fakeAdmin{key: "k-uma", name: "uma", role: config.RoleAdmin})
	bystander := e.signIn("zoe", "Own-Password-of-Zoe-7")
	if r := set("uma", linkCode, newPass); r.status != http.StatusNoContent || uma.password != newPass || uma.link != "" {
		t.Fatalf("set with the link: %d %s", r.status, r.body)
	}
	if e.alive(l) || !e.alive(bystander) {
		t.Error("exactly the sessions of the account must end after the password is set")
	}
	if e.s.sessions.get(AppAdmin, panel.Session, browserIP, e.clk.now(), true).ok {
		t.Error("the panel session of the account must end after the password is set")
	}
	if r := set("uma", linkCode, "Another-Own-Password-6"); r.status != http.StatusForbidden || !bytes.Equal(first, r.body) {
		t.Fatalf("a used link: %d %s", r.status, r.body)
	}
	// Wrong pairs lock the name; then the right pair is refused alike.
	// (victor has one counted failure from the table above.)
	page.users["k-victor"].link = linkCode
	for i := 0; i < 3; i++ {
		check("victor", "ZZZZ-ZZZZ-ZZZZ")
	}
	if r := check("victor", linkCode); r.status != http.StatusForbidden || !bytes.Equal(first, r.body) || e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Fatalf("locked name: %d %s", r.status, r.body)
	}
	// The store cannot be read: the same answer, not counted.
	page.down = true
	before := e.ev.count(events.WebBlocked, "")
	for i := 0; i < 6; i++ {
		if r := check("zoe", linkCode); r.status != http.StatusForbidden || !bytes.Equal(first, r.body) {
			t.Fatalf("store locked: %d %s", r.status, r.body)
		}
	}
	if e.ev.count(events.WebBlocked, "") != before {
		t.Error("a failure of the service locked the name")
	}
}

// TestPortal_ChangePassword: the current password and, with 2FA, a code;
// then every web session of the account ends (SPEC §18.6).
func TestPortal_ChangePassword(t *testing.T) {
	e, page := pageEnv(t)
	uma, victor := page.users["k-uma"], page.users["k-victor"]
	l, other := e.signIn("uma", umaPass), e.signIn("uma", umaPass)
	panel := e.sessionOf(&fakeAdmin{key: "k-uma", name: "uma", role: config.RoleViewer})
	change := func(l PortalLogin, current, code, password string) resp {
		return e.page(l, "POST", "password/change", ChangePasswordRequest{Current: current, Code: code, Password: password})
	}
	wrong := change(l, "Not-the-Password-0", "", newPass)
	if wrong.status != http.StatusForbidden || wrong.code() != "invalid_credentials" || uma.password != umaPass {
		t.Fatalf("wrong current password: %d %s", wrong.status, wrong.body)
	}
	if r := change(l, strings.Repeat("a", maxPasswordBytes+1), "", newPass); r.status != http.StatusForbidden {
		t.Fatalf("huge current password: %d", r.status)
	}
	if r := change(l, umaPass, "", "short"); r.status != http.StatusBadRequest || r.code() != "policy" || !e.alive(l) {
		t.Fatalf("policy refusal: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonInvalid) != 2 {
		t.Errorf("%d web_login_fail{invalid_credentials}", e.ev.count(events.WebLoginFail, ReasonInvalid))
	}
	if r := change(l, umaPass, "", newPass); r.status != http.StatusNoContent || uma.password != newPass {
		t.Fatalf("change: %d %s", r.status, r.body)
	}
	if e.alive(l) || e.alive(other) {
		t.Error("the sessions of the page must end after the change")
	}
	if e.s.sessions.get(AppAdmin, panel.Session, browserIP, e.clk.now(), true).ok {
		t.Error("the panel session of the account must end after the change")
	}
	e.signIn("uma", newPass)

	// With 2FA: a wrong code answers like a wrong password and is counted.
	first := e.signIn("victor", victorPass)
	r := e.page(first, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
	var v PortalLogin
	if err := json.Unmarshal(r.body, &v); err != nil || r.status != http.StatusOK {
		t.Fatalf("sign-in of victor: %d %s", r.status, r.body)
	}
	if r := change(v, victorPass, "000000", newPass); r.status != http.StatusForbidden || !bytes.Equal(r.body, wrong.body) || victor.password != victorPass {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonTOTPInvalid) != 1 {
		t.Error("a wrong code is not in the audit")
	}
	e.clk.add(totp.Period)
	if r := change(v, victorPass, e.codeOf(victorSecret), newPass); r.status != http.StatusNoContent || victor.password != newPass {
		t.Fatalf("change with a code: %d %s", r.status, r.body)
	}
	// Guesses inside a session lock the account and end its sessions.
	l = e.signIn("uma", newPass)
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		change(l, "Not-the-Password-0", "", "Another-Own-Password-6")
	}
	if e.alive(l) {
		t.Error("a locked account kept its session")
	}
	l = e.userSession(uma, "")
	if r := change(l, newPass, "", "Another-Own-Password-6"); r.status != http.StatusForbidden || !bytes.Equal(r.body, wrong.body) || uma.password != newPass {
		t.Fatalf("change while locked: %d %s", r.status, r.body)
	}
}

// TestPortal_TOTP: the user connects 2FA with the current password and a
// code of the new secret (SPEC §19.4); a connected secret is not replaced.
func TestPortal_TOTP(t *testing.T) {
	e, page := pageEnv(t)
	uma := page.users["k-uma"]
	l := e.signIn("uma", umaPass)
	confirm := func(password, code string) resp {
		return e.page(l, "POST", "totp/confirm", TOTPConfirmRequest{Password: password, Code: code})
	}
	if r := confirm(umaPass, "000000"); r.status != http.StatusNotFound {
		t.Fatalf("confirm without a start: %d %s", r.status, r.body)
	}
	r := e.page(l, "POST", "totp/start", nil)
	var en Enrolment
	if err := json.Unmarshal(r.body, &en); err != nil || r.status != http.StatusOK || en.Account != "uma" || !strings.HasPrefix(en.URI, "otpauth://totp/") {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if r := confirm("Not-the-Password-0", e.codeOf(secret)); r.status != http.StatusForbidden || r.code() != "invalid_credentials" || uma.enrolled {
		t.Fatalf("wrong password: %d %s", r.status, r.body)
	}
	if r := confirm(umaPass, "000000"); r.status != http.StatusForbidden || r.code() != "invalid_code" || uma.enrolled {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if r := confirm(umaPass, e.codeOf(secret)); r.status != http.StatusNoContent || !uma.enrolled {
		t.Fatalf("confirm: %d %s", r.status, r.body)
	}
	if !e.alive(l) {
		t.Error("connecting 2FA must not end the session")
	}
	if r := e.page(l, "POST", "totp/start", nil); r.status != http.StatusConflict || r.code() != "exists" {
		t.Fatalf("start with 2FA connected: %d %s", r.status, r.body)
	}
	// The next sign-in asks for the code.
	e.clk.add(totp.Period)
	if got := e.signIn("uma", umaPass); got.Step != StepTOTP {
		t.Fatalf("sign-in with 2FA: %+v", got.PortalSession)
	}
}

// TestPortal_Session is scenario 84 for the user page: its own idle time
// and full lifetime, and the end of the sessions after a block.
func TestPortal_Session(t *testing.T) {
	e, page := pageEnv(t, func(w *config.Web, _ *config.Ratelimit, _ *Options) {
		w.Portal.SessionIdle, w.Portal.SessionMax = config.Duration(2*time.Minute), config.Duration(5*time.Minute)
	})
	idle, full := 2*time.Minute, 5*time.Minute
	if e.web.Admin.SessionIdle.D() == idle || e.web.Admin.SessionMax.D() == full {
		t.Fatal("the test needs lifetimes that differ from those of the panel")
	}
	l := e.signIn("uma", umaPass)
	if want := e.clk.now().Add(idle); !l.Expires.Equal(want) {
		t.Errorf("expires %v, want %v", l.Expires, want)
	}
	e.clk.add(idle - time.Second)
	if !e.alive(l) {
		t.Fatal("the session ended before the idle time")
	}
	e.clk.add(idle)
	if r := e.page(l, "GET", "session", nil); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("after the idle time: %d %s", r.status, r.code())
	}
	l = e.signIn("uma", umaPass)
	start := e.clk.now()
	var last time.Time
	for e.clk.now().Sub(start) < full-idle/2 {
		e.clk.add(idle / 2)
		r := e.page(l, "GET", "session", nil)
		var info PortalSession
		if err := json.Unmarshal(r.body, &info); err != nil || r.status != http.StatusOK {
			t.Fatalf("active session ended after %v: %d", e.clk.now().Sub(start), r.status)
		}
		last = info.Expires
	}
	if want := start.Add(full); !last.Equal(want) {
		t.Errorf("near the end the session expires at %v, want the full lifetime %v", last, want)
	}
	e.clk.add(idle / 2)
	if e.alive(l) {
		t.Fatal("the session outlived the full lifetime")
	}
	// The panel keeps its own lifetimes.
	a := e.login()
	e.clk.add(idle + time.Second)
	if r := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: a.Session}); r.status != http.StatusOK {
		t.Fatalf("the idle time of the page ended a panel session: %d", r.status)
	}
	// A session of the page is no session of the panel, with any token.
	l = e.signIn("uma", umaPass)
	if r := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session}); r.status != http.StatusUnauthorized {
		t.Errorf("a session of the page opened the panel: %d", r.status)
	}
	if r := e.do(req{method: "GET", path: portalPrefix + "session", token: portalToken, session: a.Session}); r.status != http.StatusUnauthorized {
		t.Errorf("a session of the panel opened the page: %d", r.status)
	}
	// A reload applies new lifetimes to the sessions that exist.
	w := e.web
	w.Portal.SessionIdle = config.Duration(time.Minute)
	if err := e.s.Configure(w, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	e.clk.add(time.Minute)
	if e.alive(l) {
		t.Error("a shorter idle time of a reload did not apply")
	}
	// A block or the loss of the access ends every session of the account
	// at its next call, whatever the step.
	l, other := e.signIn("uma", umaPass), e.signIn("uma", umaPass)
	waiting := e.userSession(page.users["k-uma"], StepTOTP)
	bystander := e.signIn("wendy", wendyDir)
	page.users["k-uma"].noAccess = true
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("call of a blocked account: %d %s", r.status, r.code())
	}
	page.users["k-uma"].noAccess = false
	if e.alive(other) || e.alive(waiting) || e.alive(l) {
		t.Error("the sessions of a blocked account must end, not wait for the block to go")
	}
	if !e.alive(bystander) {
		t.Error("the block of one account ended the session of another")
	}
}

// TestPortal_NotAvailable: without a user page (proxy mode) nothing of it
// answers, and a sign-in is refused like any other.
func TestPortal_NotAvailable(t *testing.T) {
	e := newEnv(t)
	if r := e.pageLogin("uma", umaPass); r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" || e.ev.count(events.WebLoginFail, ReasonUnavailable) != 1 {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "GET", "info", nil); r.status != http.StatusServiceUnavailable || r.code() != "unavailable" {
		t.Errorf("info: %d %s", r.status, r.code())
	}
	for path, body := range map[string]any{"link/check": LinkCheckRequest{Username: "uma", Link: linkCode},
		"link/password": LinkPasswordRequest{Username: "uma", Link: linkCode, Password: newPass}} {
		if r := e.page(PortalLogin{}, "POST", path, body); r.status != http.StatusForbidden || r.code() != "invalid_link" {
			t.Errorf("%s: %d %s", path, r.status, r.code())
		}
	}
	// A session that exists ends at its next call.
	l := e.userSession(&fakeUser{key: "k-uma", name: "uma"}, "")
	if e.alive(l) {
		t.Error("a session of the page answered without a user page")
	}
}

// TestPortal_Answers is scenario 90 for the user page: no answer holds a
// password or the code of a link; the 2FA secret appears only where the
// user connects it, the session secrets only in a sign-in.
func TestPortal_Answers(t *testing.T) {
	e, page := pageEnv(t)
	page.users["k-uma"].link = linkCode
	type answer struct {
		path string
		body []byte
	}
	var answers []answer
	call := func(l PortalLogin, method, path string, body any) resp {
		r := e.page(l, method, path, body)
		answers = append(answers, answer{path, r.body})
		return r
	}
	call(PortalLogin{}, "GET", "info", nil)
	call(PortalLogin{}, "POST", "login", PortalLoginRequest{Username: "uma", Password: "Typed-Password-9"})
	call(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: "uma", Link: linkCode})
	call(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: "uma", Link: linkCode, Password: "short"})
	call(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: "uma", Link: "ZZZZ-ZZZZ-ZZZZ", Password: newPass})
	l := e.signIn("uma", umaPass)
	call(l, "GET", "session", nil)
	call(l, "GET", "account", nil)
	call(l, "POST", "password/change", ChangePasswordRequest{Current: "Typed-Password-9", Password: newPass})
	call(l, "POST", "password/change", ChangePasswordRequest{Current: umaPass, Password: "short"})
	start := call(l, "POST", "totp/start", nil)
	var en Enrolment
	if err := json.Unmarshal(start.body, &en); err != nil {
		t.Fatal(err)
	}
	secretBytes, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := e.codeOf(secretBytes)
	call(l, "POST", "totp/confirm", TOTPConfirmRequest{Password: umaPass, Code: "246802"})
	call(l, "POST", "totp/confirm", TOTPConfirmRequest{Password: umaPass, Code: code})
	call(l, "GET", "account", nil)
	call(l, "POST", "password/change", ChangePasswordRequest{Current: umaPass, Code: "135790", Password: newPass})
	v := e.signIn("victor", victorPass)
	call(v, "POST", "login/code", CodeRequest{Code: "135790"})
	w := e.signIn("wendy", wendyDir)
	call(w, "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: "short"})
	call(w, "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: newPass})
	call(l, "POST", "logout", nil)
	secrets := map[string]string{
		"password": umaPass, "typed password": "Typed-Password-9", "new password": newPass, "refused password": `"short"`,
		"password of the directory": wendyDir, "link code": linkCode, "typed link code": "ZZZZ-ZZZZ-ZZZZ",
		"code": code, "typed code": "246802", "another typed code": "135790",
		"session": l.Session, "csrf": l.CSRF, "portal token": portalToken,
		"2FA secret of another account": totp.EncodeSecret(victorSecret),
	}
	if len(answers) < 18 {
		t.Fatalf("%d answers collected", len(answers))
	}
	for _, a := range answers {
		for name, s := range secrets {
			if bytes.Contains(a.body, []byte(s)) {
				t.Errorf("%s in the answer of %s: %s", name, a.path, a.body)
			}
		}
		if a.path != "totp/start" && (bytes.Contains(a.body, []byte(en.Secret)) || bytes.Contains(a.body, []byte("otpauth://"))) {
			t.Errorf("the 2FA secret in the answer of %s", a.path)
		}
	}
	evs, err := json.Marshal(e.ev.all())
	if err != nil {
		t.Fatal(err)
	}
	secrets["new 2FA secret"] = en.Secret
	for name, s := range secrets {
		for where, out := range map[string][]byte{"log": e.logs.Bytes(), "events": evs} {
			if bytes.Contains(out, []byte(s)) {
				t.Errorf("%s in the %s", name, where)
			}
		}
	}
	if len(e.ev.all()) == 0 {
		t.Fatal("nothing was emitted: the test checks nothing")
	}
}

// TestPortal_Routes: the shape of the calls of the page: only the first
// screens work without a session, and no call of the page asks for an
// administrator role. A session of the panel whose console password is
// past its age opens only its account page, the change of the password
// and the sign-out (SPEC §31.9).
func TestPortal_Routes(t *testing.T) {
	open := map[string]bool{"GET info": true, "POST login": true, "POST link/check": true, "POST link/password": true,
		"POST link/notice": true, "POST link/notice/text": true,
		"POST totp-link/check": true, "POST totp-link/start": true, "POST totp-link/confirm": true}
	// The signatures of the key of the session keep any console session
	// alive (SPEC §33.7); they open nothing.
	anyStep := map[string]bool{"GET session": true, "GET account": true, "POST account/password": true, "POST logout": true,
		"POST session/challenge": true, "POST session/proof": true}
	n := 0
	for _, rt := range Routes() {
		if rt.App != AppPortal {
			want := ""
			if anyStep[rt.Method+" "+strings.TrimPrefix(rt.Path, adminPrefix)] {
				want = stepAny
			}
			if rt.Step != want {
				t.Errorf("%s %s: step %q, want %q", rt.Method, rt.Path, rt.Step, want)
			}
			continue
		}
		n++
		name := rt.Method + " " + strings.TrimPrefix(rt.Path, portalPrefix)
		if rt.Session == open[name] {
			t.Errorf("%s: session = %v", name, rt.Session)
		}
		if rt.Extends != (name == "GET session") {
			t.Errorf("%s: extends = %v; only the call that replaces the cookie extends the session (SPEC §36.6)", name, rt.Extends)
		}
		if rt.MinRole != "" || rt.Sensitive {
			t.Errorf("%s: an administrator rule on a call of the page", name)
		}
		if !rt.Session && rt.Step != "" {
			t.Errorf("%s: a step without a session", name)
		}
	}
	if n != 40 {
		t.Errorf("%d calls of the page, want 40", n)
	}
}

// TestPortal_NameForms: failed sign-ins are counted per account, not per
// spelling of its name. No spelling has a counter of its own, and a
// sign-in of one account never clears the failures of another.
func TestPortal_NameForms(t *testing.T) {
	e, page := pageEnv(t)
	limit := e.rl.Account.MaxFailures
	for i := 0; i < limit-1; i++ {
		e.pageLogin("uma", "Not-the-Password-0")
	}
	// A name that reads like uma and denotes wendy is a sign-in of wendy.
	if l := e.signIn(`uma@x\wendy`, wendyDir); l.Account != "wendy" {
		t.Fatalf("signed in as %q", l.Account)
	}
	e.pageLogin(`one=\uma`, "Not-the-Password-0")
	checks := page.checks
	for _, name := range []string{"uma", `two=\uma`, "UMA@example.org", `EXAMPLE\Uma`} {
		if r := e.pageLogin(name, umaPass); r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" {
			t.Fatalf("locked account as %s: %d %s", name, r.status, r.body)
		}
	}
	if page.checks != checks || e.ev.count(events.WebLoginFail, ReasonBlocked) != 4 || e.ev.count(events.WebBlocked, "") != 1 {
		t.Fatalf("a spelling of a locked name reached the password check: %d checks, %d refusals, %d locks",
			page.checks-checks, e.ev.count(events.WebLoginFail, ReasonBlocked), e.ev.count(events.WebBlocked, ""))
	}
	// A name that denotes no account is counted as it was typed.
	for i := 0; i < limit; i++ {
		e.pageLogin("Nobody@Example.Org ", "Not-the-Password-0")
	}
	if !e.s.counters.blocked(AppPortal, "", "nobody@example.org", e.s.state.Load().lim, e.clk.now()) {
		t.Error("an unknown name is not counted")
	}

	// A link is counted the same way, and using one clears only the
	// failures of its account.
	e2, page2 := pageEnv(t)
	page2.users["k-yuri"].link = "LINK-YURI"
	for i := 0; i < limit-1; i++ {
		e2.pageLogin("uma", "Not-the-Password-0")
	}
	if r := e2.page(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: `uma@x\yuri`, Link: "LINK-YURI", Password: "Own-Password-of-Yuri-6"}); r.status != http.StatusNoContent {
		t.Fatalf("link under a prefixed name: %d %s", r.status, r.body)
	}
	e2.page(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: `one=\uma`, Link: "LINK-NONE"})
	if r := e2.pageLogin("uma", umaPass); r.status != http.StatusUnauthorized || e2.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Fatalf("the failures of uma were cleared or split: %d %s", r.status, r.body)
	}
}

// TestPortal_StepSessions: sessions that wait for the code are counted
// apart, so someone who knows only the password cannot sign the owner out
// by starting sign-ins.
func TestPortal_StepSessions(t *testing.T) {
	e, _ := pageEnv(t)
	first := e.signIn("victor", victorPass)
	r := e.page(first, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
	var full PortalLogin
	if err := json.Unmarshal(r.body, &full); err != nil || r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	var waiting []PortalLogin
	for i := 0; i < maxSessionsPerAccount+2; i++ {
		e.clk.add(time.Second)
		waiting = append(waiting, e.signIn("victor", victorPass))
	}
	if !e.alive(full) {
		t.Fatal("sign-ins that wait for the code ended a signed-in session")
	}
	if e.alive(waiting[0]) || e.alive(waiting[1]) || !e.alive(waiting[2]) || !e.alive(waiting[len(waiting)-1]) {
		t.Error("the sessions that wait for the code are not bounded per account")
	}
}

// TestPortal_OvertakenSignIn: a sign-in that was being checked while the
// sessions of the account ended (its password changed) opens nothing.
func TestPortal_OvertakenSignIn(t *testing.T) {
	e, page := pageEnv(t)
	page.onSignIn = func(key string) { e.s.endAccount(key) }
	if r := e.pageLogin("uma", umaPass); r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" {
		t.Fatalf("overtaken sign-in: %d %s", r.status, r.body)
	}
	if e.s.sessions.len() != 0 || e.ev.count(events.WebLoginOK, "") != 0 || e.ev.count(events.WebLoginFail, ReasonInvalid) != 1 {
		t.Fatalf("overtaken sign-in left %d sessions", e.s.sessions.len())
	}
	// It is not a failed guess: the account is not a step closer to a lock.
	page.onSignIn = nil
	for i := 0; i < e.rl.Account.MaxFailures-1; i++ {
		e.pageLogin("uma", "Not-the-Password-0")
	}
	// An end of the sessions of another account does not matter.
	page.onSignIn = func(string) { e.s.endAccount("k-victor") }
	e.signIn("uma", umaPass)
	page.onSignIn = nil

	first := e.signIn("victor", victorPass)
	page.onCode = func(key string) { e.s.endAccount(key) }
	if r := e.page(first, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)}); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("overtaken second step: %d %s", r.status, r.body)
	}
	if n := e.s.sessions.endWhere(func(s *session) bool { return s.key == "k-victor" }); n != 0 {
		t.Fatalf("overtaken second step left %d sessions", n)
	}
}

// TestSessions_EndedRecord: the record of ended accounts is bounded; once
// it is dropped, a sign-in that started before is refused.
func TestSessions_EndedRecord(t *testing.T) {
	e, _ := pageEnv(t)
	st := e.s.sessions
	mark := st.mark()
	for i := 0; i <= maxEnded; i++ {
		st.endAccount("k-" + strconv.Itoa(i))
	}
	if len(st.ended) > maxEnded {
		t.Fatalf("%d ended accounts kept", len(st.ended))
	}
	sess := func() *session { return &session{app: AppPortal, kind: KindUser, account: "uma", key: "k-uma"} }
	if _, _, err := st.createSince(sess(), e.clk.now(), mark); !errors.Is(err, errStale) {
		t.Fatalf("a sign-in older than the record: %v", err)
	}
	if _, _, err := st.createSince(sess(), e.clk.now(), st.mark()); err != nil {
		t.Fatalf("a sign-in after the record was dropped: %v", err)
	}
}

// portalSelfRoutes are the changes of the own entry on the user page
// (Stage 27): they exist only in server.mode = standalone.
var portalSelfRoutes = []string{
	"POST " + portalPrefix + "keys",
	"POST " + portalPrefix + "keys/remove",
	"POST " + portalPrefix + "details",
}

// TestPortalRoutes_NoDirectoryChanges covers TESTING 108 for the user
// page: a person changes the own password and 2FA and, in server.mode =
// standalone only, the own SSH keys and the custom fields marked «the
// user changes it» (Stage 27); no other call of the user page changes the
// own directory.
func TestPortalRoutes_NoDirectoryChanges(t *testing.T) {
	allowed := []string{
		"POST " + portalPrefix + "login",
		"POST " + portalPrefix + "login/code",
		"POST " + portalPrefix + "logout",
		"POST " + portalPrefix + "link/check",
		"POST " + portalPrefix + "link/password",
		// The acknowledgement of the notice is kept by the core, not in
		// the directory.
		"POST " + portalPrefix + "link/notice",
		"POST " + portalPrefix + "link/notice/text",
		"POST " + portalPrefix + "notice",
		// The 2FA a link connects is kept by the core; the password is
		// checked with one bind (SPEC §35.4).
		"POST " + portalPrefix + "totp-link/check",
		"POST " + portalPrefix + "totp-link/start",
		"POST " + portalPrefix + "totp-link/confirm",
		// A data request is kept by the core and changes nothing by
		// itself (SPEC §27.4).
		"POST " + portalPrefix + "requests",
		// The copy of data is handed over and deleted in the core; the
		// directory does not change.
		"POST " + portalPrefix + "requests/{id}/copy",
		"POST " + portalPrefix + "password/set",
		"POST " + portalPrefix + "password/change",
		"POST " + portalPrefix + "totp/start",
		"POST " + portalPrefix + "totp/confirm",
		// The 2FA of an account that signed in with the password of the
		// directory is kept by the core too (SPEC §35.4).
		"POST " + portalPrefix + "login/totp/start",
		"POST " + portalPrefix + "login/totp/confirm",
		// Closing the notice that the 2FA codes became one (SPEC §32.1).
		"POST " + portalPrefix + "totp/merged",
		// A challenge for the key of the browser changes nothing but the
		// session (SPEC §36.6).
		"POST " + portalPrefix + "session/challenge",
		// The answer to a request to confirm a sign-in lives in the memory
		// of the core (SPEC §36.3).
		"POST " + portalPrefix + "approvals/answer",
		// So does the sign-in opened ahead (SPEC §36.5).
		"POST " + portalPrefix + "approvals/window",
		"POST " + portalPrefix + "approvals/not-me",
		// The connected systems are kept by the core (SPEC §36.7).
		"POST " + portalPrefix + "systems/code",
		"POST " + portalPrefix + "systems/disconnect",
		// The passwords of applications are kept by the core, not in the
		// directory (SPEC §31.6).
		"POST " + portalPrefix + "app-passwords/generate",
		"POST " + portalPrefix + "app-passwords/set",
		"POST " + portalPrefix + "app-passwords/revoke",
		// The lock for inactivity is kept by the core (SPEC §34.4).
		"POST " + portalPrefix + "restore-access",
		// The sessions of the page live in the memory of the core (SPEC
		// §42.14).
		"POST " + portalPrefix + "sessions/end",
	}
	seen := map[string]bool{}
	for _, r := range Routes() {
		if r.App != AppPortal || r.Method == http.MethodGet {
			continue
		}
		k := r.Method + " " + r.Path
		self := slices.Contains(portalSelfRoutes, k)
		switch {
		case !self && !slices.Contains(allowed, k):
			t.Errorf("the user page has a new change: %s", k)
		case self != r.Own:
			t.Errorf("%s: own %v, want %v (the own entry is changed in standalone only)", k, r.Own, self)
		case self && (!r.Session || r.Step != ""):
			t.Errorf("%s: a change of the own entry needs a signed-in session", k)
		}
		seen[k] = true
	}
	for _, k := range portalSelfRoutes {
		if !seen[k] {
			t.Errorf("%s has no route", k)
		}
	}
}
