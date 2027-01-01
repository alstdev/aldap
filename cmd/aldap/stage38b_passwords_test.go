package main

// Stage 38b: what a password and a 2FA open, and until when.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ratelimit"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// TestStage38b_AppPasswordOverLDAP: in a profile that takes the main
// password and that of the application, a connection opened with the
// password of the application does not change the main one; one opened with
// the main password does (SPEC §26.4, §31.3).
func TestStage38b_AppPasswordOverLDAP(t *testing.T) {
	t.Setenv("ALDAP_TEST_CLIENT_PW", clientPassword)
	port := freePort(t)
	p := startOwnPanelLocal(t, "ldap_password_change = true", fmt.Sprintf(`
[profile.app]
data_location = "own"
listen = ["127.0.0.1:%d"]
transport = "ldaps"
virtual_base = "ou=app,dc=aldap"
bases = ["ou=people,dc=example,dc=org"]
password = "main_or_per_profile"
[profile.app.client_bind]
dn = %q
password_env = "ALDAP_TEST_CLIENT_PW"
[profile.app.user_bind]
[profile.app.attrs]
allow = ["uid", "cn"]
`, port, tClientDN))
	r, ctx := p.r, context.Background()
	r.ldapsAddr = fmt.Sprintf("127.0.0.1:%d", port)
	ownTree(t, r, time.Now().Add(time.Hour))
	r.setOwnPassword(t, "ann", annOwn)
	ann := r.ownAccount(t, "ann")
	pw := r.d.state.vault.pw
	appPW, err := pw.GenerateAppPassword(ctx, ann, "app")
	if err != nil {
		t.Fatal(err)
	}
	forms := map[string]func(c *ldap.Conn, v string) error{
		"password modify": func(c *ldap.Conn, v string) error { return passwordModify(c, "", "", v) },
		"with the old password": func(c *ldap.Conn, v string) error {
			return passwordModify(c, "", annOwn, v)
		},
		"replace": func(c *ldap.Conn, v string) error { return replacePassword(c, "cn=ann,"+ownVirtualUsers, v) },
	}
	c := boundLDAPS(t, r, r.ldapsAddr, "ann", appPW)
	for name, change := range forms {
		if err := change(c, "Quiet-Harbor-38b!"); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
			t.Errorf("%s on a connection opened with the password of the application: %v", name, err)
		}
	}
	if out, err := pw.Check(ctx, ann.Key, []byte(annOwn)); err != nil || out != vault.OK {
		t.Fatalf("the main password changed: %v %v", out, err)
	}
	waitFor(t, func() bool {
		return strings.Contains(r.logs.String(), `"event":"`+events.OpDenied+`"`) && strings.Contains(r.logs.String(), `"reason":"app_password"`)
	})
	c = boundLDAPS(t, r, r.ldapsAddr, "ann", annOwn)
	if err := forms["replace"](c, "Quiet-Harbor-38b!"); err != nil {
		t.Fatalf("on a connection opened with the main password: %v", err)
	}
	if err := r.userBind(t, "ann", "Quiet-Harbor-38b!"); err != nil {
		t.Fatalf("the new main password: %v", err)
	}
}

// startTransition is startPage with a transition period of the profile app
// and a password of bob.brown in the directory that meets the policy.
func startTransition(t *testing.T) (*pageRun, string) {
	t.Helper()
	const dirPass = "S3CR3T-dir-Passw0rd-b70"
	p := startPage(t, "transition_until = \""+time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)+"\"\n")
	p.r.setDirAttr(t, "CN=Bob Brown,OU=Office,DC=test,DC=aldap", "userPassword", dirPass)
	return p, dirPass
}

// TestStage38b_FirstPassword: the first own password of the transition
// period needs the password of the directory once more and differs from it,
// so nothing of that password stays in the store (SPEC §22.2, §35.1).
func TestStage38b_FirstPassword(t *testing.T) {
	p, dirPass := startTransition(t)
	status, body, bob := p.pageLogin(t, "bob.brown", dirPass)
	want(t, "sign-in with the password of the directory", status, body, http.StatusOK, "")
	if bob.Step != webapi.StepSetPassword {
		t.Fatalf("step %q", bob.Step)
	}
	key := p.r.ownAccount(t, "bob.brown").Key
	has := func() bool {
		t.Helper()
		ok, err := p.r.d.state.vault.pw.Has(key)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	set := func(current, password string) (int, string) {
		return p.page(t, http.MethodPost, "password/set", bob, webapi.SetPasswordRequest{Current: current, Password: password}, nil)
	}
	binds := p.r.dc.Calls().UserBinds()
	status, body = set("", bobOwn)
	want(t, "without the password of the directory", status, body, http.StatusForbidden, webapi.ReasonInvalid)
	if n := p.r.dc.Calls().UserBinds() - binds; n != 0 {
		t.Errorf("an empty password was sent to the directory: %d binds", n)
	}
	status, body = set("not-the-Passw0rd-7", bobOwn)
	want(t, "with a wrong password of the directory", status, body, http.StatusForbidden, webapi.ReasonInvalid)
	status, body = set(dirPass, dirPass)
	want(t, "the password of the directory as the own one", status, body, http.StatusBadRequest, "policy")
	var refusal webapi.PolicyRefusal
	if err := json.Unmarshal([]byte(body), &refusal); err != nil || len(refusal.Rules) != 1 || refusal.Rules[0] != vault.RuleDirectoryPassword {
		t.Errorf("the refusal names %v (%v)", refusal.Rules, err)
	}
	if has() {
		t.Fatal("a refused password was kept")
	}
	status, body = set(dirPass, bobOwn)
	want(t, "password/set", status, body, http.StatusNoContent, "")
	if !has() || p.r.userBind(t, "bob.brown@test.aldap", bobOwn) != nil {
		t.Fatal("the own password does not sign in")
	}
}

// TestStage38b_FirstPasswordAddress: the step takes the password only from
// the address of the sign-in, also for a password that must be changed.
func TestStage38b_FirstPasswordAddress(t *testing.T) {
	p, dirPass := startTransition(t)
	signIn := func(name, password string) webapi.PortalLogin {
		t.Helper()
		var l webapi.PortalLogin
		status, raw := p.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, addr: "192.0.2.10",
			body: webapi.PortalLoginRequest{Username: name, Password: password, Key: consoleKey.text}})
		if err := json.Unmarshal(raw, &l); err != nil || status != http.StatusOK || l.Step != webapi.StepSetPassword {
			t.Fatalf("sign-in of %s: %d %s", name, status, raw)
		}
		return l
	}
	set := func(l webapi.PortalLogin, addr string, req webapi.SetPasswordRequest) (int, string) {
		status, raw := p.call(t, http.MethodPost, "/v1/web/portal/password/set", webCall{token: tPageToken, session: l.Session, csrf: l.CSRF, addr: addr, body: req})
		return status, string(raw)
	}
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	if err := p.ctl.UserRequireChangeAs(context.Background(), "kate.king", api.AgeKindMain, "", "test", config.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, password string
		req            webapi.SetPasswordRequest
	}{
		{"bob.brown", dirPass, webapi.SetPasswordRequest{Current: dirPass, Password: bobOwn}},
		{"kate.king", kateOwn, webapi.SetPasswordRequest{Password: kateNew}},
	} {
		l := signIn(tc.name, tc.password)
		status, body := set(l, "203.0.113.77", tc.req)
		want(t, tc.name+" from another address", status, body, http.StatusConflict, webapi.EndAddressChanged)
		if err := p.r.userBind(t, tc.name+"@test.aldap", tc.req.Password); err == nil {
			t.Errorf("%s: another address set the password", tc.name)
		}
		status, body = set(l, "192.0.2.10", tc.req)
		want(t, tc.name+" from the address of the sign-in", status, body, http.StatusNoContent, "")
	}
}

// TestStage38b_ConnectEndsSessions: connecting 2FA on the page ends the
// other sessions of the account, opened with the password alone; the one
// it was connected in goes on.
func TestStage38b_ConnectEndsSessions(t *testing.T) {
	p := startPage(t, "")
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	other, bob := p.pageSignIn(t, "kate.king", kateOwn), p.pageSignIn(t, "bob.brown", bobOwn)
	kate := p.pageSignIn(t, "kate.king", kateOwn)
	var en webapi.Enrolment
	status, body := p.page(t, http.MethodPost, "totp/start", kate, map[string]string{}, &en)
	want(t, "totp/start", status, body, http.StatusOK, "")
	sec, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if !p.alive(t, other) {
		t.Fatal("the other session ended before 2FA was connected")
	}
	status, body = p.page(t, http.MethodPost, "totp/confirm", kate, webapi.TOTPConfirmRequest{Password: kateOwn, Code: totp.Code(sec, totp.Step(p.b.clk.now()))}, nil)
	want(t, "totp/confirm", status, body, http.StatusNoContent, "")
	if p.alive(t, other) {
		t.Error("a session opened with the password alone goes on")
	}
	if !p.alive(t, kate) || !p.alive(t, bob) {
		t.Error("the session 2FA was connected in, or that of another person, ended")
	}
}

// TestStage38b_ConsoleDirectoryLock: in proxy the console checks the
// password of an administrator in the directory: under the lock of the
// directory it does not, and its refusals count towards that lock (SPEC
// §38.1).
func TestStage38b_ConsoleDirectoryLock(t *testing.T) {
	p := startPanel(t, "proxy", "")
	p.connect2FA(t, "alice.adams")
	d := p.ctl.daemon()
	page, err := d.state.limiter.UserPage(d.cfg.Ratelimit)
	if err != nil {
		t.Fatal(err)
	}
	key := ratelimit.AccountKey("alice.adams")
	limit := d.cfg.Ratelimit.AccountDirectory.MaxFailures
	for range limit - 1 {
		try, ok := page.PageTry(key, true)
		if !ok {
			t.Fatal("refused before the limit")
		}
		try.Failed(true)
	}
	binds := p.r.dc.Calls().UserBinds()
	for i := range 3 {
		if status, _ := p.signIn(t, "alice.adams", "wrong"); status != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d", i, status)
		}
	}
	if _, locked := page.PageLocked(key, true); !locked {
		t.Error("a wrong password of the admin panel is not counted for the directory")
	}
	if n := p.r.dc.Calls().UserBinds() - binds; n != 1 {
		t.Errorf("the directory was asked %d times, want 1: then the lock holds", n)
	}
	if res, err := p.ctl.AdminSignIn(context.Background(), "alice.adams", "wrong", "000000"); err != nil || res.Reason != webapi.ReasonBlocked {
		t.Errorf("under the lock: %+v %v", res, err)
	}
}

// TestStage38b_ConsoleRefusalTime: a refusal of the console costs the hash
// of a password for an administrator without 2FA as well, so its time does
// not tell the account from a name nobody has.
func TestStage38b_ConsoleRefusalTime(t *testing.T) {
	p := startPanel(t, "vault", "")
	took := func(name, reason string) time.Duration {
		t0 := time.Now()
		res, err := p.ctl.AdminSignIn(context.Background(), name, "wrong", "")
		if err != nil || res.Reason != reason || !res.Checked {
			t.Fatalf("%s: %+v %v", name, res, err)
		}
		return time.Since(t0)
	}
	// In turns, the fastest of each: a busy machine slows both down.
	admin, nobody := time.Hour, time.Hour
	for range 5 {
		admin = min(admin, took("alice.adams", webapi.ReasonNotEnrolled))
		nobody = min(nobody, took("nobody", webapi.ReasonInvalid))
	}
	if admin*2 < nobody {
		t.Errorf("the administrator was refused in %v, an unknown name in %v", admin, nobody)
	}
	if _, err := p.ctl.AdminSignIn(context.Background(), "alice.adams", "", ""); err != nil && !errors.Is(err, webapi.ErrPassword) {
		t.Errorf("without a password: %v", err)
	}
}
