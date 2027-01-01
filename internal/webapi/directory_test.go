package webapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/vault"
)

// Example administrators of the fake directory.
const (
	alicePass = "S3CR3T-dir-alice"
	bobPass   = "S3CR3T-dir-bob"
	bobLink   = "0123-4567-89AB"
)

var aliceSecret = []byte("alice-2fa-secret-020")

// dirEnv is an environment with three accounts of the directory: alice
// (admin, 2FA connected), bob (operator, in the group but without 2FA)
// and carol (viewer, refused by the directory).
func dirEnv(t *testing.T, opts ...envOpt) (*env, *fakeDir) {
	t.Helper()
	dir := newFakeDir()
	e := newEnv(t, append([]envOpt{withDirectory(dir)}, opts...)...)
	dir.now = e.clk.now
	dir.add(&fakeAdmin{key: "k-alice", name: "alice", role: config.RoleAdmin, password: alicePass, secret: aliceSecret, enrolled: true})
	dir.add(&fakeAdmin{key: "k-bob", name: "bob", role: config.RoleOperator, password: bobPass, link: bobLink})
	dir.add(&fakeAdmin{key: "k-carol", name: "carol", role: config.RoleViewer, password: "S3CR3T-dir-carol", secret: aliceSecret, enrolled: true, noAccess: true})
	return e, dir
}

func (e *env) codeOf(secret []byte) string { return totp.Code(secret, totp.Step(e.clk.now())) }

func (e *env) dirLogin(name, password, code string) resp {
	e.t.Helper()
	return e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken,
		body: LoginRequest{Kind: KindDirectory, Username: name, Password: password, Code: code}})
}

// TestDirectoryLogin is scenario 86 for an account of the directory at
// the level of the API: the role comes with the session, every refusal
// looks the same, and an account without connected 2FA is refused before
// its password is looked at, whatever group it is in.
func TestDirectoryLogin(t *testing.T) {
	e, dir := dirEnv(t, withLimits(100, 1000))
	var info AdminInfo
	r := e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken})
	if err := json.Unmarshal(r.body, &info); err != nil || !slices.Equal(info.Kinds, []string{KindEmergency, KindDirectory}) {
		t.Fatalf("info: %s", r.body)
	}

	e.clk.add(totp.Period)
	r = e.dirLogin("alice", alicePass, e.codeOf(aliceSecret))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil || l.Kind != KindDirectory || l.Role != config.RoleAdmin || l.Account != "alice" || l.Session == "" || l.CSRF == "" {
		t.Fatalf("sign-in answer: %s", r.body)
	}
	if e.ev.count(events.WebLoginOK, "") != 1 {
		t.Fatalf("web_login_ok: %d", e.ev.count(events.WebLoginOK, ""))
	}
	// The same code does not open a second session.
	if r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret)); r.status != http.StatusUnauthorized {
		t.Fatalf("a used code was accepted: %d", r.status)
	}

	e.clk.add(totp.Period)
	var first []byte
	checks := dir.passwordChecks
	for _, tc := range []struct {
		name, user, pass, code, reason string
		checked                        bool
	}{
		{"unknown name", "mallory", alicePass, e.codeOf(aliceSecret), ReasonInvalid, false},
		{"wrong password", "alice", "S3CR3T-wrong", e.codeOf(aliceSecret), ReasonInvalid, true},
		{"empty password", "alice", "", e.codeOf(aliceSecret), ReasonInvalid, true},
		{"wrong code", "alice", alicePass, "000000", ReasonTOTPInvalid, true},
		{"in the group, 2FA not connected", "bob", bobPass, "000000", ReasonNotEnrolled, false},
		{"refused by the directory", "carol", "S3CR3T-dir-carol", e.codeOf(aliceSecret), ReasonNoAccess, false},
	} {
		before := e.ev.count(events.WebLoginFail, tc.reason)
		r := e.dirLogin(tc.user, tc.pass, tc.code)
		if r.status != http.StatusUnauthorized || r.code() != ReasonInvalid {
			t.Errorf("%s: %d %s", tc.name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if !bytes.Equal(first, r.body) {
			t.Errorf("%s: the answer differs: %s", tc.name, r.body)
		}
		if got := e.ev.count(events.WebLoginFail, tc.reason); got != before+1 {
			t.Errorf("%s: web_login_fail{%s}: %d, want %d", tc.name, tc.reason, got, before+1)
		}
		if ran := dir.passwordChecks != checks; ran != tc.checked {
			t.Errorf("%s: password check ran = %v, want %v", tc.name, ran, tc.checked)
		}
		checks = dir.passwordChecks
	}
	for _, ev := range e.ev.all() {
		if ev.Event == events.WebLoginFail && ev.Data["kind"] != KindDirectory {
			t.Errorf("kind of %s: %v", ev.Reason, ev.Data["kind"])
		}
	}

	// A refusal takes at least as long as a password check of the directory.
	slowChecks(&e.s.dirFloor, time.Hour)
	e.slept = nil
	e.dirLogin("bob", bobPass, "000000")
	if len(e.slept) != 1 || e.slept[0] < 59*time.Minute {
		t.Errorf("refusal not padded to the directory check: %v", e.slept)
	}
	slowChecks(&e.s.dirFloor, 0)

	// Without role groups or a store only the emergency administrator signs in.
	dir.disabled = true
	r = e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken})
	if err := json.Unmarshal(r.body, &info); err != nil || !slices.Equal(info.Kinds, []string{KindEmergency}) {
		t.Fatalf("info without role groups: %s", r.body)
	}
	e.clk.add(totp.Period)
	if r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret)); r.status != http.StatusUnauthorized || e.ev.count(events.WebLoginFail, ReasonUnavailable) != 1 {
		t.Fatalf("directory sign-in without role groups: %d", r.status)
	}
}

// TestDirectoryLogin_Limits: the forms of one name share a counter, and a
// directory that cannot be reached locks nobody.
func TestDirectoryLogin_Limits(t *testing.T) {
	e, dir := dirEnv(t)
	dir.down = true
	for i := 0; i < e.rl.Account.MaxFailures+2; i++ {
		if r := e.dirLogin("alice", alicePass, "000000"); r.status != http.StatusUnauthorized || r.code() != ReasonInvalid {
			t.Fatalf("directory down: %d %s", r.status, r.body)
		}
	}
	if e.ev.count(events.WebBlocked, "") != 0 || e.ev.count(events.WebLoginFail, ReasonUnavailable) != e.rl.Account.MaxFailures+2 {
		t.Fatalf("an unreachable directory was counted against the account")
	}
	dir.down = false

	forms := []string{"alice", "ALICE@example.org", `EXAMPLE\alice`, " alice "}
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		e.dirLogin(forms[i%len(forms)], "S3CR3T-wrong", "000000")
	}
	var blocked []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.WebBlocked {
			blocked = append(blocked, ev)
		}
	}
	if len(blocked) != 1 || blocked[0].Data["target"] != TargetAccount || blocked[0].Data["key"] != "alice/k-alice" || blocked[0].Account != "alice" {
		t.Fatalf("web_blocked: %+v", blocked)
	}
	e.clk.add(totp.Period)
	if r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret)); r.status != http.StatusUnauthorized || e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Fatalf("a locked account signed in: %d", r.status)
	}
	e.clk.add(e.rl.Account.LockDuration.D())
	if r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret)); r.status != http.StatusOK {
		t.Fatalf("after the lock: %d %s", r.status, r.body)
	}
}

// TestDirectorySession: a session follows the role of the account and
// ends when the account leaves the role groups or loses its access.
func TestDirectorySession(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	e.clk.add(totp.Period)
	var l Login
	if err := json.Unmarshal(e.dirLogin("alice", alicePass, e.codeOf(aliceSecret)).body, &l); err != nil || l.Session == "" {
		t.Fatal("no session")
	}
	other := e.sessionOf(dir.admins["k-alice"])
	if r := e.as(l, "POST", "admins/bob/link", nil); r.status != http.StatusOK {
		t.Fatalf("as admin: %d %s", r.status, r.body)
	}
	dir.mu.Lock()
	dir.admins["k-alice"].role = config.RoleViewer
	dir.mu.Unlock()
	var info SessionInfo
	if err := json.Unmarshal(e.as(l, "GET", "session", nil).body, &info); err != nil || info.Role != config.RoleViewer {
		t.Fatalf("the session kept the old role: %+v", info)
	}
	if r := e.as(l, "POST", "admins/bob/link", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("the old role still acts: %d %s", r.status, r.code())
	}
	dir.mu.Lock()
	dir.admins["k-alice"].noAccess = true
	dir.mu.Unlock()
	if r := e.as(l, "GET", "overview", nil); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("an account without access keeps its session: %d %s", r.status, r.code())
	}
	if n := e.s.sessions.len(); n != 0 {
		t.Fatalf("%d sessions left; the other one of the account must end too", n)
	}
	if r := e.as(other, "GET", "overview", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("the other session lives on: %d", r.status)
	}
}

// TestDirectoryStepUp: a sensitive action of an account of the directory
// asks for a fresh code of that account.
func TestDirectoryStepUp(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	if r := e.as(l, "DELETE", "users/dan/totp", nil); r.status != http.StatusForbidden || r.code() != "step_up_required" {
		t.Fatalf("no fresh code asked: %d %s", r.status, r.code())
	}
	if r := e.as(l, "POST", "step-up", StepUpRequest{Code: "000000"}); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("wrong code: %d %s", r.status, r.code())
	}
	if e.ev.count(events.WebLoginFail, ReasonStepUpInvalid) != 1 {
		t.Fatal("a wrong code is not reported")
	}
	// The code of another account does not count.
	if r := e.as(l, "POST", "step-up", StepUpRequest{Code: e.code()}); r.status != http.StatusForbidden {
		t.Fatalf("the code of the emergency administrator was accepted: %d", r.status)
	}
	if r := e.as(l, "POST", "step-up", StepUpRequest{Code: e.codeOf(aliceSecret)}); r.status != http.StatusOK {
		t.Fatalf("right code: %d %s", r.status, r.body)
	}
	if r := e.as(l, "DELETE", "users/dan/totp", nil); r.status != http.StatusNoContent {
		t.Fatalf("after a fresh code: %d %s", r.status, r.body)
	}
	// Guessing codes locks the account and ends its sessions.
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		e.as(l, "POST", "step-up", StepUpRequest{Code: "000000"})
	}
	if r := e.as(l, "GET", "session", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("the session survived the lock: %d", r.status)
	}
}

// linkCall makes a step of a console link.
func (e *env) linkCall(step string, body LinkRequest) resp {
	e.t.Helper()
	return e.do(req{method: "POST", path: adminPrefix + "link/" + step, token: adminToken, body: body})
}

// TestConsoleLink: the authenticator app of an administrator is connected
// with the link another administrator made (SPEC §19.2, §32.1); every
// wrong pair gets one answer. Without a console password (proxy mode) the
// link takes the step of the app only.
func TestConsoleLink(t *testing.T) {
	e, dir := dirEnv(t, withLimits(8, 1000))
	start := func(name, link string) resp {
		return e.linkCall("app/start", LinkRequest{Username: name, Link: link})
	}
	confirm := func(name, link, code string) resp {
		return e.linkCall("app/confirm", LinkRequest{Username: name, Link: link, Code: code})
	}
	var first []byte
	for _, tc := range []struct{ name, user, link string }{
		{"wrong code", "bob", "FFFF-FFFF-FFFF"},
		{"unknown name", "mallory", bobLink},
		{"account without a link", "alice", bobLink},
		{"empty", "", ""},
	} {
		r := start(tc.user, tc.link)
		if r.status != http.StatusForbidden || r.code() != "invalid_link" {
			t.Errorf("%s: %d %s", tc.name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if !bytes.Equal(first, r.body) {
			t.Errorf("%s: the answer differs", tc.name)
		}
	}
	if got := e.ev.count(events.WebLoginFail, ReasonLinkInvalid); got != 4 {
		t.Fatalf("web_login_fail{link_invalid}: %d", got)
	}
	r := e.linkCall("check", LinkRequest{Username: "bob", Link: bobLink})
	var steps LinkSteps
	if err := json.Unmarshal(r.body, &steps); err != nil || r.status != http.StatusOK || steps != (LinkSteps{Account: "bob"}) {
		t.Fatalf("check: %d %s", r.status, r.body)
	}
	if r := e.linkCall("password", LinkRequest{Username: "bob", Link: bobLink, Password: "console-password-0123"}); r.status != http.StatusConflict || r.code() != "link_step" {
		t.Fatalf("password step without an admin panel password: %d %s", r.status, r.body)
	}
	if r := confirm("bob", bobLink, "000000"); r.status != http.StatusConflict || r.code() != "link_step" {
		t.Fatalf("confirmation without the first step: %d %s", r.status, r.body)
	}

	r = start(" bob ", bobLink)
	var en Enrolment
	if err := json.Unmarshal(r.body, &en); err != nil || r.status != http.StatusOK || en.Account != "bob" || en.Secret == "" || en.URI == "" {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if r := confirm("bob", bobLink, "000000"); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("wrong 2FA code: %d %s", r.status, r.code())
	}
	if r := confirm("bob", bobLink, e.codeOf(secret)); r.status != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", r.status, r.body)
	}
	// The link is used up; the account signs in with the next code.
	if r := start("bob", bobLink); r.status != http.StatusForbidden {
		t.Fatalf("a used link works again: %d", r.status)
	}
	e.clk.add(totp.Period)
	if r := e.dirLogin("bob", bobPass, e.codeOf(secret)); r.status != http.StatusOK {
		t.Fatalf("sign-in after connecting 2FA: %d %s", r.status, r.body)
	}

	// The limits of the sign-in apply: guessing link codes locks the name.
	dir.mu.Lock()
	dir.admins["k-carol"].link, dir.admins["k-carol"].noAccess = "CCCC-CCCC-CCCC", false
	dir.mu.Unlock()
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		start("carol", "FFFF-FFFF-FFFF")
	}
	if r := start("carol", "CCCC-CCCC-CCCC"); r.status != http.StatusForbidden || e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Fatalf("a locked name used a link: %d", r.status)
	}
	// A store that cannot be read is not the person's failure.
	e.clk.add(e.rl.Account.LockDuration.D())
	dir.down = true
	blocks := e.ev.count(events.WebBlocked, "")
	for i := 0; i < e.rl.Account.MaxFailures+1; i++ {
		if r := start("carol", "CCCC-CCCC-CCCC"); r.status != http.StatusForbidden || r.code() != "invalid_link" {
			t.Fatalf("store down: %d %s", r.status, r.code())
		}
	}
	if e.ev.count(events.WebBlocked, "") != blocks {
		t.Fatal("a failure of the store was counted against the name")
	}
	dir.down = false
	dir.disabled = true
	if r := start("carol", "CCCC-CCCC-CCCC"); r.status != http.StatusForbidden {
		t.Fatalf("without role groups: %d", r.status)
	}
}

// TestConsoleLink_Password: with a console password (vault, standalone)
// the link takes the password first, then the app; with the app connected
// with a link it takes the password and a code from the app (SPEC §32.2).
// Every session of the account ends when the link is used.
func TestConsoleLink_Password(t *testing.T) {
	e, dir := dirEnv(t, withLimits(100, 1000))
	dir.console = true
	const newPass = "console-password-0123"
	r := e.linkCall("check", LinkRequest{Username: "bob", Link: bobLink})
	var steps LinkSteps
	if err := json.Unmarshal(r.body, &steps); err != nil || steps != (LinkSteps{Account: "bob", Password: true}) {
		t.Fatalf("check: %d %s", r.status, r.body)
	}
	if r := e.linkCall("app/start", LinkRequest{Username: "bob", Link: bobLink}); r.status != http.StatusConflict || r.code() != "link_step" {
		t.Fatalf("app before the password: %d %s", r.status, r.body)
	}
	if r := e.linkCall("password", LinkRequest{Username: "bob", Link: bobLink, Password: "short"}); r.status != http.StatusBadRequest || r.code() != "policy" {
		t.Fatalf("short password: %d %s", r.status, r.body)
	}
	r = e.linkCall("password", LinkRequest{Username: "bob", Link: bobLink, Password: newPass})
	var ans LinkPasswordAnswer
	if err := json.Unmarshal(r.body, &ans); err != nil || r.status != http.StatusOK || ans.Done {
		t.Fatalf("password step: %d %s", r.status, r.body)
	}
	r = e.linkCall("app/start", LinkRequest{Username: "bob", Link: bobLink})
	var en Enrolment
	if err := json.Unmarshal(r.body, &en); err != nil || r.status != http.StatusOK {
		t.Fatalf("app step: %d %s", r.status, r.body)
	}
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if r := e.linkCall("app/confirm", LinkRequest{Username: "bob", Link: bobLink, Code: e.codeOf(secret)}); r.status != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.dirLogin("bob", bobPass, e.codeOf(secret)); r.status != http.StatusUnauthorized {
		t.Fatalf("the old password opened the admin panel: %d", r.status)
	}
	e.clk.add(totp.Period)
	r = e.dirLogin("bob", newPass, e.codeOf(secret))
	if r.status != http.StatusOK {
		t.Fatalf("sign-in with the admin panel password: %d %s", r.status, r.body)
	}
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil {
		t.Fatal(err)
	}

	// A new link for an account with the app: the password and a code.
	dir.mu.Lock()
	dir.admins["k-bob"].link = bobLink
	dir.mu.Unlock()
	r = e.linkCall("check", LinkRequest{Username: "bob", Link: bobLink})
	if err := json.Unmarshal(r.body, &steps); err != nil || steps != (LinkSteps{Account: "bob", Password: true, Code: true}) {
		t.Fatalf("check with the app: %d %s", r.status, r.body)
	}
	if r := e.linkCall("password", LinkRequest{Username: "bob", Link: bobLink, Password: newPass + "x", Code: "000000"}); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	r = e.linkCall("password", LinkRequest{Username: "bob", Link: bobLink, Password: newPass + "x", Code: e.codeOf(secret)})
	if err := json.Unmarshal(r.body, &ans); err != nil || r.status != http.StatusOK || !ans.Done {
		t.Fatalf("password with the code: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "session", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("the session survived the new admin panel password: %d", r.status)
	}
}

// TestConsolePasswordChange: an administrator from the directory changes
// the console password with the one in force and a code; a wrong one of
// either is counted like a failed sign-in (SPEC §32.2).
func TestConsolePasswordChange(t *testing.T) {
	e, dir := dirEnv(t, withLimits(100, 1000))
	dir.console = true
	e.clk.add(totp.Period)
	r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret))
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil || r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	r = e.as(l, "GET", "account", nil)
	var acct ConsoleAccount
	if err := json.Unmarshal(r.body, &acct); err != nil || !acct.PasswordApplies || acct.TOTPOrigin != vault.OriginLink {
		t.Fatalf("account: %d %s", r.status, r.body)
	}
	const newPass = "console-password-4567"
	fails := e.ev.count(events.WebLoginFail, "")
	if r := e.as(l, "POST", "account/password", ConsolePasswordRequest{Current: "wrong", Code: "000000", Password: newPass}); r.status != http.StatusForbidden {
		t.Fatalf("wrong current password: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "account/password", ConsolePasswordRequest{Current: alicePass, Code: "000000", Password: newPass}); r.status != http.StatusForbidden {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if got := e.ev.count(events.WebLoginFail, ""); got != fails+2 {
		t.Fatalf("failures counted: %d", got-fails)
	}
	if r := e.as(l, "POST", "account/password", ConsolePasswordRequest{Current: alicePass, Code: e.codeOf(aliceSecret), Password: "short"}); r.status != http.StatusBadRequest || r.code() != "policy" {
		t.Fatalf("short password: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "account/password", ConsolePasswordRequest{Current: alicePass, Code: e.codeOf(aliceSecret), Password: newPass}); r.status != http.StatusNoContent {
		t.Fatalf("change: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "session", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("the session survived the change: %d", r.status)
	}
	e.clk.add(totp.Period)
	if r := e.dirLogin("alice", newPass, e.codeOf(aliceSecret)); r.status != http.StatusOK {
		t.Fatalf("sign-in with the new password: %d %s", r.status, r.body)
	}
}

// TestDirectoryLogin_NameForms: failed sign-ins to the panel are counted
// per account, not per spelling of its name, and a sign-in of one
// administrator never clears the failures of another.
func TestDirectoryLogin_NameForms(t *testing.T) {
	e, dir := dirEnv(t)
	dir.add(&fakeAdmin{key: "k-dave", name: "dave", role: config.RoleViewer, password: "S3CR3T-dir-dave", secret: aliceSecret, enrolled: true})
	limit := e.rl.Account.MaxFailures
	for i := 0; i < limit-1; i++ {
		e.dirLogin("alice", "S3CR3T-wrong", "000000")
	}
	// A name that reads like alice and denotes dave is a sign-in of dave.
	if r := e.dirLogin(`alice@x\dave`, "S3CR3T-dir-dave", e.codeOf(aliceSecret)); r.status != http.StatusOK {
		t.Fatalf("sign-in under a prefixed name: %d %s", r.status, r.body)
	}
	e.dirLogin(`one=\alice`, "S3CR3T-wrong", "000000")
	checks := dir.passwordChecks
	e.clk.add(totp.Period)
	for _, name := range []string{"alice", `two=\alice`, "ALICE@example.org"} {
		if r := e.dirLogin(name, alicePass, e.codeOf(aliceSecret)); r.status != http.StatusUnauthorized {
			t.Fatalf("locked administrator as %s: %d %s", name, r.status, r.body)
		}
	}
	if dir.passwordChecks != checks || e.ev.count(events.WebLoginFail, ReasonBlocked) != 3 || e.ev.count(events.WebBlocked, "") != 1 {
		t.Fatalf("a spelling of a locked name reached the password check: %d checks, %d refusals, %d locks",
			dir.passwordChecks-checks, e.ev.count(events.WebLoginFail, ReasonBlocked), e.ev.count(events.WebBlocked, ""))
	}
}
