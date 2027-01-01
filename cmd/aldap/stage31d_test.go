package main

import (
	"context"
	"net/http"
	"testing"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// TestStage31d_PortalRoleAccount walks the rules of the user page for an
// account with a role in the console on the running core: without an
// authenticator app connected with a link the page refuses it without
// counting a failure; with one it asks for a code of that app, and the
// account connects no app of its own. The list of administrators shows
// the console password and the origin of the app (SPEC §32.1, §32.2).
func TestStage31d_PortalRoleAccount(t *testing.T) {
	// The application asks for the code too: one app gives the codes of
	// the console, the page and the application, and a step is used once
	// across them (TESTING.md 221).
	p := startPage(t, "second_factor = \"totp\"\n")
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	pw := p.r.d.state.vault.pw

	// An app connected on the user page does not count for a role.
	own, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	key := p.r.ownAccount(t, "alice.adams")
	if err := pw.EnrollTOTP(key, own, totp.Code(own, totp.Step(p.b.clk.now())), "alice.adams", vault.OriginSelf); err != nil {
		t.Fatal(err)
	}
	// The refusals count no failure: more of them than the lock takes
	// leave the account open.
	limit := p.r.d.cfg.Ratelimit.Account.MaxFailures
	for i := 0; i <= limit; i++ {
		status, body, l := p.pageLogin(t, "alice.adams", aliceOwn)
		want(t, "a role without an app connected with a link", status, body, http.StatusForbidden, webapi.ReasonTOTPRequired)
		if l.Session != "" {
			t.Fatal("a session for a role without an app connected with a link")
		}
	}
	p.wantEvent(t, events.WebLoginFail, "alice.adams", func(e events.Record) bool { return e.Reason == webapi.ReasonTOTPRequired })
	status, body, _ := p.pageLogin(t, "alice.adams", "S3CR3T-wrong-guess")
	p.pageRefused(t, "a wrong password", "alice.adams", status, body, webapi.ReasonInvalid)

	// A console link replaces the app: the page asks for a code of the new
	// one, and the code of the old one no longer works.
	p.connect2FA(t, "alice.adams")
	status, body, first := p.pageLogin(t, "alice.adams", aliceOwn)
	want(t, "first step", status, body, http.StatusOK, "")
	if first.Step != webapi.StepTOTP {
		t.Fatalf("first step: %+v", first.PortalSession)
	}
	status, body = p.page(t, http.MethodPost, "login/code", first, webapi.CodeRequest{Code: totp.Code(own, totp.Step(p.b.clk.now()))}, nil)
	want(t, "a code of the replaced app", status, body, http.StatusForbidden, "invalid_code")
	status, body, first = p.pageLogin(t, "alice.adams", aliceOwn)
	want(t, "first step again", status, body, http.StatusOK, "")
	var full webapi.PortalLogin
	status, body = p.page(t, http.MethodPost, "login/code", first, webapi.CodeRequest{Code: p.code("alice.adams")}, &full)
	want(t, "login/code", status, body, http.StatusOK, "")
	var acct webapi.PortalAccount
	status, body = p.page(t, http.MethodGet, "account", full, nil, &acct)
	want(t, "account", status, body, http.StatusOK, "")
	if !acct.Console || !acct.TOTP || acct.TOTPOrigin != vault.OriginLink {
		t.Fatalf("account: %+v", acct)
	}
	status, body = p.page(t, http.MethodPost, "totp/start", full, map[string]string{}, nil)
	want(t, "an own app for a role", status, body, http.StatusForbidden, "")

	// The code the page took opens neither the console nor the application.
	// p.code moves to a new step; now is the code of the current one.
	now := func() string { return totp.Code(p.secrets["alice.adams"], totp.Step(p.b.clk.now())) }
	console := func(code string) int {
		status, _ := p.call(t, http.MethodPost, "/v1/web/admin/login", webCall{body: webapi.LoginRequest{
			Kind: webapi.KindDirectory, Username: "alice.adams", Password: consolePass("alice.adams"), Code: code, Key: consoleKey.text}})
		return status
	}
	p.refused(t, "a code the page used, at the admin panel", "alice.adams", console(now()), webapi.ReasonTOTPInvalid)
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn+now()); err == nil {
		t.Fatal("a code the page used opened the application")
	}
	p.b.clk.add(totp.Period)
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn+now()); err != nil {
		t.Fatalf("the application with a fresh code: %v", err)
	}
	p.refused(t, "a code the application used, at the admin panel", "alice.adams", console(now()), webapi.ReasonTOTPInvalid)
	p.b.clk.add(totp.Period)
	if status := console(now()); status != http.StatusOK {
		t.Fatalf("the admin panel with a fresh code: %d", status)
	}
	// The console password opens neither the application nor the page.
	p.b.clk.add(totp.Period)
	if err := p.r.userBind(t, "alice.adams@test.aldap", consolePass("alice.adams")+now()); err == nil {
		t.Fatal("the admin panel password opened the application")
	}
	status, body, _ = p.pageLogin(t, "alice.adams", consolePass("alice.adams"))
	want(t, "the admin panel password at the page", status, body, http.StatusUnauthorized, "invalid_credentials")

	// The list of administrators.
	admins, err := p.ctl.Admins()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range admins {
		if a.Account != "alice.adams" {
			continue
		}
		found = true
		if a.TOTPOrigin != vault.OriginLink || a.ConsolePassword == nil || !a.ConsolePasswordApplies || a.Link != nil {
			t.Fatalf("alice.adams in the list: %+v", a)
		}
	}
	if !found {
		t.Fatal("alice.adams is not in the list of administrators")
	}
	if _, err := p.ctl.ConsoleAccount(key.Key); err != nil {
		t.Fatal(err)
	}
}

// TestStage31d_RoleLostDropsConsole: an administrator that leaves the role
// groups loses the console password and the console link at the next sync
// of the selection; given the role again, it needs a new console link
// (SPEC §32.2).
func TestStage31d_RoleLostDropsConsole(t *testing.T) {
	p := startPanel(t, "vault", "")
	p.connect2FA(t, "frank.foster")
	if status, _ := p.signIn(t, "frank.foster", consolePass("frank.foster")); status != http.StatusOK {
		t.Fatalf("sign-in before: %d", status)
	}
	pw := p.r.d.state.vault.pw
	frank := p.r.ownAccount(t, "frank.foster")
	alice := p.r.ownAccount(t, "alice.adams")
	if _, err := pw.CreateLink(alice, vault.PurposeConsole, "test"); err != nil {
		t.Fatal(err)
	}

	const frankDN = "CN=Frank Foster,OU=Office,DC=test,DC=aldap"
	p.r.setDirAttr(t, frankDN, "memberOf", "CN=Domain Users,CN=Users,DC=test,DC=aldap")
	p.r.d.state.vault.adminKick <- struct{}{}
	waitFor(t, func() bool {
		return len(p.events(events.ConsolePasswordRemoved, func(e events.Record) bool {
			return e.Account == "frank.foster" && e.Data["reason"] == vault.ConsoleRemovedRole
		})) == 1
	})
	if _, ok, err := pw.ConsolePasswordSetAt(frank.Key); ok || err != nil {
		t.Fatalf("admin panel password after the role is lost: %v %v", ok, err)
	}
	if _, ok, _ := pw.LinkOf(alice.Key, vault.PurposeConsole); !ok {
		t.Fatal("the admin panel link of an administrator with a role was removed")
	}

	// The role again: the old console password opens nothing.
	p.r.setDirAttr(t, frankDN, "memberOf", "CN=Directors,CN=Users,DC=test,DC=aldap")
	p.r.d.state.vault.adminKick <- struct{}{}
	waitFor(t, func() bool {
		admins, err := p.ctl.Admins()
		if err != nil {
			return false
		}
		for _, a := range admins {
			if a.Account == "frank.foster" {
				return true
			}
		}
		return false
	})
	status, _ := p.signIn(t, "frank.foster", consolePass("frank.foster"))
	p.refused(t, "the admin panel password of a former role", "frank.foster", status, webapi.ReasonNoConsolePassword)
	schematest.Check(t, p.events("", nil)...)
}

// TestStage31d_AdminWithoutApps is TESTING.md 228: in vault mode without a
// profile with auth = "local" the emergency administrator creates the
// links, and an administrator from the directory sets an own password on
// the user page, the console password and the authenticator app with a
// console link, and signs in to the console and to the page (SPEC §32.5).
func TestStage31d_AdminWithoutApps(t *testing.T) {
	p := &pageRun{panelRun: startPanelProfile(t, "vault", pageGroups, pageClient(t), replicaApp)}
	ctx := context.Background()

	link, err := p.ctl.UserLinkAs(ctx, "alice.adams", "rescue", config.RoleAdmin)
	if err != nil {
		t.Fatalf("password link of an administrator without applications: %v", err)
	}
	status, body := p.page(t, http.MethodPost, "link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: "alice.adams", Link: link.Code}, nil)
	want(t, "link/check", status, body, http.StatusOK, "")
	status, body = p.page(t, http.MethodPost, "link/password", webapi.PortalLogin{}, webapi.LinkPasswordRequest{Username: "alice.adams", Link: link.Code, Password: aliceOwn}, nil)
	want(t, "link/password", status, body, http.StatusNoContent, "")
	// Without an app connected with a link the page does not let it in.
	status, body, _ = p.pageLogin(t, "alice.adams", aliceOwn)
	want(t, "the page before the admin panel link", status, body, http.StatusForbidden, webapi.ReasonTOTPRequired)

	p.connect2FA(t, "alice.adams")
	status, l := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK || l.Role != config.RoleAdmin {
		t.Fatalf("console: %d %+v", status, l.SessionInfo)
	}
	status, body, first := p.pageLogin(t, "alice.adams", aliceOwn)
	want(t, "first step at the page", status, body, http.StatusOK, "")
	var full webapi.PortalLogin
	status, body = p.page(t, http.MethodPost, "login/code", first, webapi.CodeRequest{Code: p.code("alice.adams")}, &full)
	want(t, "login/code", status, body, http.StatusOK, "")
	var acct webapi.PortalAccount
	status, body = p.page(t, http.MethodGet, "account", full, nil, &acct)
	want(t, "account", status, body, http.StatusOK, "")
	if acct.Access != "ok" || acct.PasswordSet == nil || !acct.TOTP || !acct.Console || acct.Directory != nil {
		t.Fatalf("account: %+v", acct)
	}
	// The own password opens no application: no profile checks it.
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err == nil {
		t.Fatal("the own password opened an application of the directory")
	}
}
