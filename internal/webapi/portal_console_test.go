package webapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/vault"
)

// Example values of the role account tests (never real credentials).
const (
	zedPass = "Own-Password-of-Zed-7"
	zedDir  = "Directory-Password-of-Zed-8"
)

var zedSecret = []byte("zed-console-secret-0")

// TestPortal_RoleWithoutLinkApp: an account with a role in the console and
// no 2FA connected with a link does not sign in to the user page; the
// right password is not a failure of the account (SPEC §32.1).
func TestPortal_RoleWithoutLinkApp(t *testing.T) {
	e, page := pageEnv(t, withLimits(2, 50))
	page.add(&fakeUser{key: "k-zed", name: "zed", password: zedPass, console: true})
	page.add(&fakeUser{key: "k-ann", name: "ann", dirPassword: zedDir, transition: true, console: true})
	for _, tc := range []struct{ user, pass string }{{"zed", zedPass}, {"ann", zedDir}} {
		for range 3 {
			r := e.pageLogin(tc.user, tc.pass)
			if r.status != http.StatusForbidden || r.code() != ReasonTOTPRequired {
				t.Fatalf("%s: %d %s", tc.user, r.status, r.body)
			}
		}
		if e.s.counters.blocked(AppPortal, browserIP, tc.user, e.s.state.Load().lim, e.clk.now()) {
			t.Errorf("%s: the right password locked the account", tc.user)
		}
	}
	if got := e.ev.count(events.WebLoginFail, ReasonTOTPRequired); got != 6 {
		t.Errorf("web_login_fail{totp_required}: %d, want 6", got)
	}
	if e.s.sessions.len() != 0 {
		t.Fatal("a sign-in without the 2FA left a session")
	}
	// A wrong password still reads as any other refusal.
	if r := e.pageLogin("zed", "Not-the-Password-0"); r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" {
		t.Fatalf("wrong password: %d %s", r.status, r.body)
	}
}

// TestPortal_RoleWithLinkApp: the app connected with a link signs in to
// the user page, the notice of one 2FA closes, and the person cannot
// connect an own app or set a password with a link without a code.
func TestPortal_RoleWithLinkApp(t *testing.T) {
	e, page := pageEnv(t)
	zed := &fakeUser{key: "k-zed", name: "zed", password: zedPass, secret: zedSecret, enrolled: true, console: true, merged: true}
	page.add(zed)
	l := e.signIn("zed", zedPass)
	if l.Step != StepTOTP {
		t.Fatalf("step %q, want totp", l.Step)
	}
	r := e.page(l, "POST", "login/code", CodeRequest{Code: e.codeOf(zedSecret)})
	if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil || l.Step != "" {
		t.Fatalf("code: %d %s", r.status, r.body)
	}
	account := func() PortalAccount {
		t.Helper()
		var a PortalAccount
		if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &a) != nil {
			t.Fatalf("account: %d %s", r.status, r.body)
		}
		return a
	}
	if a := account(); !a.Console || !a.Merged || !a.TOTP || a.TOTPOrigin != vault.OriginLink {
		t.Fatalf("account = %+v", a)
	}
	if r := e.page(l, "POST", "totp/merged", nil); r.status != http.StatusNoContent {
		t.Fatalf("close the notice: %d %s", r.status, r.body)
	}
	if a := account(); a.Merged {
		t.Error("the notice of one 2FA did not close")
	}
	if r := e.page(PortalLogin{}, "POST", "totp/merged", nil); r.status != http.StatusUnauthorized {
		t.Errorf("close without a session: %d", r.status)
	}
	if r := e.page(l, "POST", "totp/start", nil); r.status != http.StatusForbidden {
		t.Errorf("own app of a role account: %d %s", r.status, r.body)
	}

	// A password link of an account with 2FA needs a code of its app.
	zed.link = linkCode
	var check LinkCheck
	r = e.page(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: "zed", Link: linkCode})
	if r.status != http.StatusOK || json.Unmarshal(r.body, &check) != nil || !check.Code {
		t.Fatalf("link check: %d %s", r.status, r.body)
	}
	set := func(code string) resp {
		return e.page(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: "zed", Link: linkCode, Password: newPass, Code: code})
	}
	if r := set(""); r.status != http.StatusForbidden || r.code() != "invalid_code" || zed.password != zedPass {
		t.Fatalf("no code: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := set(e.codeOf(zedSecret)); r.status != http.StatusNoContent || zed.password != newPass || zed.link != "" {
		t.Fatalf("with a code: %d %s", r.status, r.body)
	}
	if e.alive(l) {
		t.Error("the session lived on after the new password")
	}

	// An account without a role sees no code field.
	page.users["k-uma"].link = linkCode
	r = e.page(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: "uma", Link: linkCode})
	if r.status != http.StatusOK || json.Unmarshal(r.body, &check) != nil || check.Code {
		t.Fatalf("link check of uma: %d %s", r.status, r.body)
	}
}
