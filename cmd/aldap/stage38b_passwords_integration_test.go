//go:build integration

package main

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"aldap/internal/config"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// TestStage38b_ResetEndsSessions: the sessions of the console and of the
// user page end when the 2FA they were opened with is reset, and when the
// console asks for a new password.
func TestStage38b_ResetEndsSessions(t *testing.T) {
	ctx := context.Background()
	p := startPanel(t, "vault", "")
	p.connect2FA(t, "alice.adams")
	status, l := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK {
		t.Fatalf("sign-in of alice.adams: %d", status)
	}
	if status, _ := p.do(t, http.MethodGet, "session", l, nil, nil); status != http.StatusOK {
		t.Fatalf("control: the session works: %d", status)
	}
	if err := p.ctl.UserTOTPResetAs(ctx, "alice.adams", "test", config.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if status, _ := p.do(t, http.MethodGet, "session", l, nil, nil); status != http.StatusUnauthorized {
		t.Errorf("an admin panel session opened with a 2FA that was reset: %d", status)
	}

	// The page: the 2FA is connected again before the session makes its
	// next call.
	page := startCodePage(t, "vault", "")
	secret := page.connect(t, "bob.brown", bobPass)
	page.later()
	status, body, old, _ := page.codeLogin(t, "bob.brown", bobPass, page.stepCode(secret, 0))
	want(t, "sign-in of bob.brown", status, body, http.StatusOK, "")
	if !old.DirectoryPassword || !page.alive(t, old) {
		t.Fatalf("session: %+v", old.PortalSession)
	}
	if err := page.ctl.UserTOTPReset(ctx, "bob.brown", "test"); err != nil {
		t.Fatal(err)
	}
	page.connect(t, "bob.brown", bobPass)
	if page.alive(t, old) {
		t.Error("a session of the page opened with the replaced 2FA goes on")
	}
}

// TestStage38b_LockOfStrangers: wrong passwords typed under the name of a
// person elsewhere do not close the page for the person: the attempts from
// a network they signed in from are counted apart, and they answer the
// request that waits (SPEC §20.2, §37).
func TestStage38b_LockOfStrangers(t *testing.T) {
	p := startApprovals(t, "proxy", "approve", "")
	secret := p.connect(t, "bob.brown", bobPass)
	p.later()
	stranger := func(password, code string) int {
		status, _ := p.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, addr: "203.0.113.9",
			body: webapi.PortalLoginRequest{Username: "bob.brown", Password: password, Code: code}})
		return status
	}
	for i := range 3 {
		stranger(fmt.Sprintf("guess-%d", i), "000000")
	}
	h := p.hold(t, "bob.brown@test.aldap", bobPass)
	eventually(t, "the request", func() bool { return len(p.r.d.state.vault.approvals.All()) == 1 })
	key := makeBrowserKey()
	status, body, l := p.keyLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0), key.text)
	want(t, "sign-in of the person", status, body, http.StatusOK, "")
	if l.Step != "" {
		t.Fatalf("step %q", l.Step)
	}
	// Elsewhere the name stays locked, for the right password as well.
	p.b.clk.add(totp.Period)
	if status := stranger(bobPass, p.stepCode(secret, 0)); status != http.StatusUnauthorized {
		t.Errorf("elsewhere, after three wrong passwords: %d", status)
	}
	_ = h.conn.Close()
}

// TestStage38b_RestoreNeedsEarlierTOTP is TESTING 454: an access taken
// away for inactivity comes back with a code of a 2FA connected before
// that; without one, or with one connected since, an operator gives it
// back and the page says so (SPEC §42.5).
func TestStage38b_RestoreNeedsEarlierTOTP(t *testing.T) {
	p := startPage(t, "inactive_after = \"240h\"\ninactive_warning = \"120h\"\n")
	waitFor(t, func() bool { return copySynced(p.ctl, "app") })
	secrets := map[string][]byte{}
	connect := func(name, password string) webapi.PortalLogin {
		t.Helper()
		l := p.pageSignIn(t, name, password)
		var en webapi.Enrolment
		status, body := p.page(t, http.MethodPost, "totp/start", l, map[string]string{}, &en)
		want(t, "totp/start", status, body, http.StatusOK, "")
		sec, err := totp.DecodeSecret(en.Secret)
		if err != nil {
			t.Fatal(err)
		}
		status, body = p.page(t, http.MethodPost, "totp/confirm", l, webapi.TOTPConfirmRequest{Password: password, Code: totp.Code(sec, totp.Step(p.b.clk.now()))}, nil)
		want(t, "totp/confirm", status, body, http.StatusNoContent, "")
		secrets[name] = sec
		return l
	}
	restore := func(l webapi.PortalLogin, name string) (int, string) {
		t.Helper()
		p.b.clk.add(totp.Period)
		code := "123456"
		if sec := secrets[name]; sec != nil {
			code = totp.Code(sec, totp.Step(p.b.clk.now()))
		}
		return p.page(t, http.MethodPost, "restore-access", l, webapi.PortalRestoreRequest{Profile: "app", Code: code}, nil)
	}
	rule := func(l webapi.PortalLogin) string {
		t.Helper()
		for _, in := range p.account(t, l).Inactivity {
			if in.Profile == "app" && in.Locked {
				return in.Restore
			}
		}
		t.Fatal("the page does not show the access taken away")
		return ""
	}
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	connect("kate.king", kateOwn)
	t0 := p.b.clk.now()
	p.sweepTo(t0)
	p.sweepTo(t0.Add(11 * day))
	for name, password := range map[string]string{"bob.brown": bobOwn, "kate.king": kateOwn} {
		if err := p.r.userBind(t, name+"@test.aldap", password); err == nil {
			t.Fatalf("the access of %s is not taken away", name)
		}
	}

	bob := p.pageSignIn(t, "bob.brown", bobOwn)
	status, body := restore(bob, "bob.brown")
	want(t, "without 2FA", status, body, http.StatusForbidden, "no_totp")
	if got := rule(bob); got != config.InactiveRestoreAdmin {
		t.Errorf("without 2FA the page offers %q", got)
	}
	bob = connect("bob.brown", bobOwn)
	status, body = restore(bob, "bob.brown")
	want(t, "with a 2FA connected since", status, body, http.StatusForbidden, "restore_by_admin")
	if got := rule(bob); got != config.InactiveRestoreAdmin {
		t.Errorf("with a 2FA connected since the page offers %q", got)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err == nil {
		t.Error("the access of bob came back")
	}

	status, body, kate, _ := p.codeLogin(t, "kate.king", kateOwn, totp.Code(secrets["kate.king"], totp.Step(p.b.clk.now())))
	want(t, "sign-in of kate.king", status, body, http.StatusOK, "")
	if got := rule(kate); got != config.InactiveRestoreSelf {
		t.Errorf("with an earlier 2FA the page offers %q", got)
	}
	status, body = restore(kate, "kate.king")
	want(t, "with a 2FA connected before", status, body, http.StatusNoContent, "")
	if err := p.r.userBind(t, "kate.king@test.aldap", kateOwn); err != nil {
		t.Errorf("the access of kate did not come back: %v", err)
	}

	// An operator gives it back in the console or the CLI.
	if err := p.ctl.InactivityRestoreAs(context.Background(), "bob.brown", "app", "frank.foster", "panel", config.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Errorf("after the operator: %v", err)
	}
}
