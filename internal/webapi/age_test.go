package webapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/totp"
)

// TestAge_ConsoleExpired (SPEC §31.9): a console password past its age
// signs in to a session that opens the account page, the change of the
// password and the sign-out only; the new password ends the session and
// opens the console again.
func TestAge_ConsoleExpired(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p), withMode("vault"))
	dir.console = true
	dir.mu.Lock()
	dir.admins["k-alice"].expired = true
	dir.mu.Unlock()
	e.clk.add(totp.Period)
	r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret))
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil || r.status != http.StatusOK || l.Step != StepSetPassword {
		t.Fatalf("sign-in with a password past its age: %d %s", r.status, r.body)
	}
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"GET", "overview", http.StatusForbidden},
		{"GET", "users", http.StatusForbidden},
		{"GET", "settings", http.StatusForbidden},
		{"GET", "passwords/expiry", http.StatusForbidden},
		{"POST", "step-up", http.StatusForbidden},
		{"GET", "session", http.StatusOK},
		{"GET", "account", http.StatusOK},
	} {
		r := e.as(l, c.method, c.path, nil)
		if r.status != c.want || (c.want == http.StatusForbidden && r.code() != "wrong_step") {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	var info SessionInfo
	if r := e.as(l, "GET", "session", nil); json.Unmarshal(r.body, &info) != nil || info.Step != StepSetPassword {
		t.Fatalf("session: %s", r.body)
	}
	if slices.Contains(p.noted(), "overview") {
		t.Fatalf("a refused call reached the core: %v", p.noted())
	}
	e.clk.add(totp.Period)
	const next = "console-password-8901"
	if r := e.as(l, "POST", "account/password", ConsolePasswordRequest{Current: alicePass, Code: e.codeOf(aliceSecret), Password: next}); r.status != http.StatusNoContent {
		t.Fatalf("change: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "account", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("the restricted session survived the change: %d", r.status)
	}
	e.clk.add(totp.Period)
	r = e.dirLogin("alice", next, e.codeOf(aliceSecret))
	l = Login{}
	if err := json.Unmarshal(r.body, &l); err != nil || r.status != http.StatusOK || l.Step != "" {
		t.Fatalf("sign-in with the new password: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "overview", nil); r.status != http.StatusOK {
		t.Fatalf("overview after the change: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "logout", nil); r.status != http.StatusNoContent {
		t.Fatalf("logout: %d %s", r.status, r.body)
	}
}

// TestAge_Cause (SPEC §31.9): a password an administrator asked to
// change or found in the list of breached passwords opens the same
// restricted step as one past its age, and the session tells why.
func TestAge_Cause(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p), withMode("vault"))
	dir.console = true
	dir.mu.Lock()
	dir.admins["k-alice"].cause = CauseBreached
	dir.mu.Unlock()
	e.clk.add(totp.Period)
	r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret))
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil || r.status != http.StatusOK || l.Step != StepSetPassword {
		t.Fatalf("admin panel sign-in with a breached password: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "overview", nil); r.code() != "wrong_step" {
		t.Errorf("overview: %d %s", r.status, r.body)
	}
	var info SessionInfo
	if r := e.as(l, "GET", "session", nil); json.Unmarshal(r.body, &info) != nil || info.Step != StepSetPassword || info.Cause != CauseBreached {
		t.Fatalf("session: %s", r.body)
	}

	pe, page := pageEnv(t)
	page.users["k-uma"].required, page.users["k-uma"].cause = true, CauseAdmin
	u := pe.signIn("uma", umaPass)
	if u.Step != StepSetPassword || !u.Required || u.Expired || u.Cause != CauseAdmin {
		t.Fatalf("uma: %+v", u.PortalSession)
	}
	page.users["k-victor"].required, page.users["k-victor"].cause = true, CauseBreached
	first := pe.signIn("victor", victorPass)
	if first.Step != StepTOTP || first.Cause != "" {
		t.Fatalf("victor before the code: %+v", first.PortalSession)
	}
	r = pe.page(first, "POST", "login/code", CodeRequest{Code: pe.codeOf(victorSecret)})
	var after PortalLogin
	if r.status != http.StatusOK || json.Unmarshal(r.body, &after) != nil || after.Step != StepSetPassword || after.Cause != CauseBreached {
		t.Fatalf("victor after the code: %d %s", r.status, r.body)
	}
}

// TestAge_PortalExpired (SPEC §31.9): a password past its age opens only
// the step that sets a new one, after the code when 2FA is connected, and
// the session tells why.
func TestAge_PortalExpired(t *testing.T) {
	e, page := pageEnv(t)
	page.users["k-uma"].required, page.users["k-uma"].expired = true, true
	l := e.signIn("uma", umaPass)
	if l.Step != StepSetPassword || !l.Required || !l.Expired {
		t.Fatalf("uma: %+v", l.PortalSession)
	}
	if r := e.page(l, "GET", "account", nil); r.code() != "wrong_step" {
		t.Errorf("account before the new password: %d %s", r.status, r.body)
	}
	page.users["k-victor"].required, page.users["k-victor"].expired = true, true
	first := e.signIn("victor", victorPass)
	if first.Step != StepTOTP || first.Expired {
		t.Fatalf("victor before the code: %+v", first.PortalSession)
	}
	r := e.page(first, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
	var after PortalLogin
	if r.status != http.StatusOK || json.Unmarshal(r.body, &after) != nil || after.Step != StepSetPassword || !after.Required || !after.Expired {
		t.Fatalf("victor after the code: %d %s", r.status, r.body)
	}
	// A password that only breaks the policy is not past its age.
	page.users["k-uma"].expired = false
	if l := e.signIn("uma", umaPass); !l.Required || l.Expired {
		t.Fatalf("uma without the age: %+v", l.PortalSession)
	}
}

// TestAge_ExpiryList (SPEC §31.9): every role reads the list; the filter
// reaches the core, which is told the console asks (the marks of breached
// passwords); the overview counts the passwords when a limit is on and
// the marks always; without own passwords the list answers not_vault.
func TestAge_ExpiryList(t *testing.T) {
	date := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	p := &fakePanel{ages: api.PasswordExpiryList{On: true, Expiring: 2, Expired: 1, MustChange: 3, Breached: 4,
		Passwords: []api.PasswordExpiry{{Account: "bob", Kind: api.AgeKindApp, Profile: "mail", State: api.AgeExpired, Date: &date}}}}
	e, dir := dirEnv(t, withPanel(p), withMode("vault"))
	helper := &fakeAdmin{key: "k-helper", name: "the-helper", role: operator, secret: aliceSecret, enrolled: true}
	reader := &fakeAdmin{key: "k-viewer", name: "the-viewer", role: viewer, secret: aliceSecret, enrolled: true}
	dir.add(helper)
	dir.add(reader)
	s := e.sessionOf(helper)
	if r := e.as(e.sessionOf(reader), "GET", "passwords/expiry?breached=1", nil); r.status != http.StatusForbidden || len(p.noted()) != 0 {
		t.Fatalf("the known passwords to the role viewer: %d %v", r.status, p.noted())
	}
	r := e.as(s, "GET", "passwords/expiry?kind=app&within=720h&account=bob", nil)
	var got api.PasswordExpiryList
	if r.status != http.StatusOK || json.Unmarshal(r.body, &got) != nil || len(got.Passwords) != 1 || got.Passwords[0].Profile != "mail" {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	if !slices.Contains(p.noted(), "password_expiry bob app 720h0m0s console=true breached=false") {
		t.Fatalf("the query: %v", p.noted())
	}
	if r := e.as(s, "GET", "passwords/expiry?breached=1", nil); r.status != http.StatusOK ||
		!slices.Contains(p.noted(), "password_expiry   <nil> console=true breached=true") {
		t.Fatalf("the filter of breached passwords: %d %v", r.status, p.noted())
	}
	for _, q := range []string{"kind=other", "breached=yes", "breached=0"} {
		if r := e.as(s, "GET", "passwords/expiry?"+q, nil); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", q, r.status, r.body)
		}
	}
	r = e.as(s, "GET", "overview", nil)
	var ov Overview
	if r.status != http.StatusOK || json.Unmarshal(r.body, &ov) != nil || ov.PasswordAge == nil || ov.PasswordAge.Expiring != 2 || ov.PasswordAge.Expired != 1 ||
		ov.PasswordMarks == nil || *ov.PasswordMarks != (OverviewMarks{MustChange: 3, Breached: 4}) {
		t.Fatalf("overview: %d %s", r.status, r.body)
	}
	p.mu.Lock()
	p.ages = api.PasswordExpiryList{}
	p.mu.Unlock()
	var bare Overview
	if r := e.as(s, "GET", "overview", nil); json.Unmarshal(r.body, &bare) != nil || bare.PasswordAge != nil || bare.PasswordMarks == nil {
		t.Fatalf("overview without a limit: %s", r.body)
	}

	px, pdir := dirEnv(t, withPanel(p), withMode("proxy"))
	ps := px.sessionOf(pdir.admins["k-alice"])
	p.reset()
	if r := px.as(ps, "GET", "passwords/expiry", nil); r.status != http.StatusConflict || r.code() != "not_vault" {
		t.Errorf("proxy: %d %s", r.status, r.body)
	}
	if slices.ContainsFunc(p.noted(), func(s string) bool { return len(s) > 15 && s[:15] == "password_expiry" }) {
		t.Errorf("proxy asked the core: %v", p.noted())
	}
}
