//go:build integration

package main

// Integration tests of the user page of a vault with [web.portal]
// password = "directory" (SPEC.md §35.7, TESTING.md 394-400, 404).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

const directoryPage = "password = \"directory\"\n"

// startDirectoryPage starts a vault whose profile "app" checks own
// passwords and whose user page takes the password of the directory.
func startDirectoryPage(t *testing.T, app, portal string) *pageRun {
	t.Helper()
	return &pageRun{panelRun: startPanelProfile(t, "vault", pageGroups+consoleEdit, pageClient(t)+"base_url = \"https://portal.example.org\"\n"+directoryPage+portal+neighborCodes, localApp+app)}
}

// transition is transition_until a month from now.
func transition() string {
	return fmt.Sprintf("transition_until = %q\n", time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339))
}

// signedIn signs an account in with the password of the directory and a
// code.
func (p *pageRun) signedIn(t *testing.T, name, password string, secret []byte) webapi.PortalLogin {
	t.Helper()
	p.later()
	before := p.r.dc.Calls().UserBinds()
	status, body, l := p.keyLogin(t, name, password, p.stepCode(secret, 0), consoleKey.text)
	binds := p.r.dc.Calls().UserBinds() - before
	want(t, "sign-in of "+name, status, body, http.StatusOK, "")
	if binds != 1 || l.Step != "" || !l.DirectoryPassword || !l.WholePage || !l.PersonalData {
		t.Fatalf("sign-in of %s: %d binds, %+v", name, binds, l.PortalSession)
	}
	return l
}

// account reads the account of a session.
func (p *pageRun) account(t *testing.T, l webapi.PortalLogin) webapi.PortalAccount {
	t.Helper()
	var acc webapi.PortalAccount
	status, body := p.page(t, http.MethodGet, "account", l, nil, &acc)
	want(t, "account", status, body, http.StatusOK, "")
	return acc
}

// setPagePassword keeps which password opens the page in the store.
func (p *pageRun) setPagePassword(t *testing.T, mode string) {
	t.Helper()
	if _, _, err := p.ctl.SetSettings(api.SettingsRequest{Page: &vault.PageOverride{Password: &mode}}, "test", ""); err != nil {
		t.Fatal(err)
	}
}

// TestStage36f_SignIn is TESTING.md 394, 396 and 397: an account without
// an own password signs in with the password of the directory and a code,
// makes a password for an application without an own password, and may
// create an own one; from then on only that one opens the page.
func TestStage36f_SignIn(t *testing.T) {
	p := startDirectoryPage(t, "password = \"main_or_per_profile\"\n", "")
	var info webapi.PortalInfo
	status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if !info.DirectoryCode || !info.OwnPasswords || info.Transition || info.SelfEnroll {
		t.Fatalf("info: %+v", info)
	}
	secret := p.connect(t, "bob.brown", bobPass)
	_, wrong, _, _ := p.codeLogin(t, "nobody", bobPass, "123456")
	for _, s := range []struct {
		what, password string
		code           func() string
		binds          int64
		reason         string
	}{
		{"wrong code", bobPass, func() string { return p.badCode(secret) }, 0, webapi.ReasonTOTPInvalid},
		{"no code", bobPass, func() string { return "" }, 0, webapi.ReasonTOTPInvalid},
		{"wrong password", "not-the-password", func() string { return p.stepCode(secret, 0) }, 1, webapi.ReasonInvalid},
	} {
		p.later()
		status, body, _, binds := p.codeLogin(t, "bob.brown", s.password, s.code())
		p.pageRefused(t, s.what, "bob.brown", status, body, s.reason)
		if body != wrong || binds != s.binds {
			t.Errorf("%s: %q, want %q; %d binds, want %d", s.what, body, wrong, binds, s.binds)
		}
	}

	l := p.signedIn(t, "bob.brown", bobPass, secret)
	acc := p.account(t, l)
	if !acc.DirectoryPassword || !acc.CreatePassword || !acc.TOTP || acc.Privacy == nil || len(acc.AppPasswords) != 1 || !acc.AppPasswords[0].Only {
		t.Fatalf("account: %+v", acc)
	}
	// Its 2FA is connected with a link or in the window, never here.
	for _, path := range []string{"totp/start", "totp/confirm"} {
		status, body := p.page(t, http.MethodPost, path, l, struct{}{}, nil)
		want(t, path, status, body, http.StatusNotFound, "not_found")
	}

	// A password for an application, confirmed with the code and, once the
	// code is right, one bind.
	generate := func(password, code string, out any) (int, string, int64) {
		before := p.r.dc.Calls().UserBinds()
		status, body := p.page(t, http.MethodPost, "app-passwords/generate", l, webapi.PortalAppPasswordNewRequest{
			Profile: "app", Current: password, Code: code, ActionProof: p.signPage(t, l, consoleKey, "app")}, out)
		return status, body, p.r.dc.Calls().UserBinds() - before
	}
	status, body, binds := generate(bobPass, p.badCode(secret), nil)
	want(t, "a password for the application, wrong code", status, body, http.StatusForbidden, "invalid_credentials")
	if binds != 0 {
		t.Errorf("a wrong code: %d binds", binds)
	}
	var gen webapi.GeneratedPassword
	status, body, binds = generate(bobPass, p.stepCode(secret, 1), &gen)
	want(t, "a password for the application", status, body, http.StatusOK, "")
	if binds != 1 || gen.Password == "" {
		t.Fatalf("a password for the application: %d binds, %q", binds, gen.Password)
	}
	if n, err := p.sent(t, bobUPN, gen.Password); err != nil || n != 0 {
		t.Errorf("sign-in to the application: %v, %d binds", err, n)
	}
	if n, err := p.sent(t, bobUPN, bobPass); ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
		t.Errorf("the password of the directory in the application: %v, %d binds", err, n)
	}

	// The first own password: nobody asks for it, and it is not the
	// password of the directory.
	l = p.signedIn(t, "bob.brown", bobPass, secret)
	create := func(code, password string) (int, string) {
		return p.page(t, http.MethodPost, "password/change", l, webapi.ChangePasswordRequest{Current: bobPass, Code: code, Password: password}, nil)
	}
	status, body = create(p.stepCode(secret, 1), bobPass)
	want(t, "the password of the directory as the own one", status, body, http.StatusBadRequest, "policy")
	if !strings.Contains(body, string(vault.RuleDirectoryPassword)) {
		t.Errorf("rules: %s", body)
	}
	status, body = create(p.stepCode(secret, 1), kateOwn)
	want(t, "the first own password", status, body, http.StatusNoContent, "")
	p.wantEvent(t, events.SelfEnrolled, "bob.brown", func(e events.Record) bool { return e.Data["profile"] == "app" })
	if p.alive(t, l) {
		t.Error("the session outlived the first own password")
	}
	p.later()
	status, body, _, binds = p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
	p.pageRefused(t, "the password of the directory beside the own one", "bob.brown", status, body, webapi.ReasonInvalid)
	if body != wrong || binds != 0 {
		t.Errorf("the password of the directory beside the own one: %q, %d binds", body, binds)
	}
	p.later()
	status, body, l, _ = p.codeLogin(t, "bob.brown", kateOwn, p.stepCode(secret, 0))
	want(t, "own password and code", status, body, http.StatusOK, "")
	if acc := p.account(t, l); acc.DirectoryPassword || acc.CreatePassword || acc.PasswordSet == nil {
		t.Errorf("account with an own password: %+v", acc)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage36f_NotConnected is TESTING.md 395: without 2FA the page opens
// for connecting it only, and only in the open window.
func TestStage36f_NotConnected(t *testing.T) {
	p := startDirectoryPage(t, "", selfEnroll())
	status, body, l, binds := p.codeLogin(t, "bob.brown", bobPass, "")
	want(t, "in the window", status, body, http.StatusOK, "")
	if binds != 1 || l.Step != webapi.StepConnectApp {
		t.Fatalf("in the window: %d binds, %+v", binds, l.PortalSession)
	}
	for _, path := range []string{"account", "password/change", "app-passwords/generate"} {
		method := http.MethodPost
		if path == "account" {
			method = http.MethodGet
		}
		if status, body := p.page(t, method, path, l, struct{}{}, nil); status/100 == 2 {
			t.Errorf("%s before 2FA is connected: %d %s", path, status, body)
		}
	}
	var en webapi.Enrolment
	status, body = p.page(t, http.MethodPost, "login/totp/start", l, struct{}{}, &en)
	want(t, "start", status, body, http.StatusOK, "")
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	status, body = p.page(t, http.MethodPost, "login/totp/confirm", l, webapi.CodeRequest{Code: p.stepCode(secret, -1)}, nil)
	want(t, "confirm", status, body, http.StatusNoContent, "")
	p.wantEvent(t, events.TOTPSelfEnrolled, "bob.brown", func(e events.Record) bool { return e.Data["profile"] == "app" })
	p.signedIn(t, "bob.brown", bobPass, secret)

	p.r.d.cfg.Web.Portal.SelfEnrollUntil = ""
	p.later()
	status, body, _, binds = p.codeLogin(t, "dan.davis", "dan.davis-pass", "")
	p.pageRefused(t, "after the window", "dan.davis", status, body, webapi.ReasonNotEnrolled)
	if binds != 0 {
		t.Errorf("after the window: %d binds", binds)
	}
}

// TestStage36f_ConsoleRole is TESTING.md 398: an account with a role in
// the console never signs in to the page with the password of the
// directory, and its own password is not removed; without the role it
// goes on with its own password.
func TestStage36f_ConsoleRole(t *testing.T) {
	p := startDirectoryPage(t, "", selfEnroll())
	const pass = "alice.adams-pass"
	status, body, _, binds := p.codeLogin(t, "alice.adams", pass, "123456")
	p.pageRefused(t, "the password of the directory", "alice.adams", status, body, webapi.ReasonConsoleRole)
	if binds != 0 {
		t.Errorf("the password of the directory: %d binds", binds)
	}
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.r.d.state.vault.twofa.EnrollTOTP(p.r.ownAccount(t, "alice.adams"), secret, p.stepCode(secret, -1), "alice.adams", vault.OriginLink); err != nil {
		t.Fatal(err)
	}
	if err := p.ctl.UserPasswordRemove(context.Background(), "alice.adams", "helpdesk"); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("removing the own password: %v", err)
	}
	own := func(what string) {
		t.Helper()
		p.later()
		status, body, l, binds := p.codeLogin(t, "alice.adams", aliceOwn, p.stepCode(secret, 0))
		want(t, what, status, body, http.StatusOK, "")
		if binds != 0 || l.DirectoryPassword {
			t.Errorf("%s: %d binds, %+v", what, binds, l.PortalSession)
		}
	}
	own("the own password with the role")

	p.r.setDirAttr(t, "CN=Directors,CN=Users,DC=test,DC=aldap", "member", "CN=Frank Foster,OU=Office,DC=test,DC=aldap")
	p.r.setDirAttr(t, "CN=Alice Adams,OU=Office,DC=test,DC=aldap", "memberOf", "CN=Staff,CN=Users,DC=test,DC=aldap")
	p.r.d.state.vault.adminKick <- struct{}{}
	waitFor(t, func() bool {
		ca, err := p.r.d.findCopyAccount("alice.adams")
		if err != nil {
			return false
		}
		role, err := p.r.d.panelRole(&ca.acct)
		return err == nil && role == ""
	})
	own("the own password without the role")
	p.later()
	status, body, _, binds = p.codeLogin(t, "alice.adams", pass, p.stepCode(secret, 0))
	p.pageRefused(t, "the password of the directory without the role", "alice.adams", status, body, webapi.ReasonInvalid)
	if binds != 0 {
		t.Errorf("the password of the directory without the role: %d binds", binds)
	}
}

// TestStage36f_PerProfile is TESTING.md 399: an application with passwords
// of its own takes the password of the directory until transition_until,
// from an account without one only; with 2FA together with a code.
func TestStage36f_PerProfile(t *testing.T) {
	const perProfile = "password = \"per_profile\"\nconsole = \"edit\"\n"
	past := time.Now().Add(-time.Hour)
	t.Run("without 2FA", func(t *testing.T) {
		p := startDirectoryPage(t, perProfile+transition(), "")
		view := func() webapi.App {
			t.Helper()
			for _, a := range p.ctl.Apps() {
				if a.Name == "app" {
					return a
				}
			}
			t.Fatal("no application")
			return webapi.App{}
		}
		before := view()
		if before.Transition == nil || !before.Transition.Active || before.NoPassword == nil || *before.NoPassword == 0 {
			t.Fatalf("the application before the date: %+v", before)
		}
		if n, err := p.sent(t, bobUPN, bobPass); err != nil || n != 1 {
			t.Errorf("the password of the directory before the date: %v, %d binds", err, n)
		}
		gen, err := p.r.d.state.vault.pw.GenerateAppPassword(context.Background(), p.r.ownAccount(t, "bob.brown"), "app")
		if err != nil {
			t.Fatal(err)
		}
		if n := *view().NoPassword; n != *before.NoPassword-1 {
			t.Errorf("%d accounts without a password of the application, want %d", n, *before.NoPassword-1)
		}
		// An own password is not one of the application.
		p.r.setOwnPassword(t, "dan.davis", danOwn)
		if n := *view().NoPassword; n != *before.NoPassword-1 {
			t.Errorf("an own password changed the count to %d", n)
		}
		if n, err := p.sent(t, bobUPN, bobPass); ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
			t.Errorf("the password of the directory beside one of the application: %v, %d binds", err, n)
		}
		if _, err := p.ctl.SetTransition("app", &past, "test", ""); err != nil {
			t.Fatal(err)
		}
		if n, err := p.sent(t, "dan.davis@test.aldap", "dan.davis-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
			t.Errorf("the password of the directory after the date: %v, %d binds", err, n)
		}
		if n, err := p.sent(t, bobUPN, gen); err != nil || n != 0 {
			t.Errorf("the password of the application after the date: %v, %d binds", err, n)
		}
		// With the own password of the page the application has no such
		// period, and none can be set.
		p.setPagePassword(t, config.PortalPasswordAldap)
		if a := view(); a.Transition != nil {
			t.Errorf("a transition period without the password of the directory: %+v", a.Transition)
		}
		future := time.Now().Add(time.Hour)
		if _, err := p.ctl.SetTransition("app", &future, "test", ""); !errors.Is(err, api.ErrBadRequest) {
			t.Errorf("setting it: %v", err)
		}
	})
	t.Run("with 2FA", func(t *testing.T) {
		p := startDirectoryPage(t, "second_factor = \"totp\"\ntotp_reuse_window = \"10m\"\n"+perProfile+transition(), "")
		secret := p.connect(t, "bob.brown", bobPass)
		for _, s := range []struct {
			what, password, code string
			ok                   bool
			binds                int64
		}{
			{"wrong code", bobPass, p.badCode(secret), false, 0},
			{"no code", bobPass, "", false, 0},
			{"both right", bobPass, p.stepCode(secret, 0), true, 1},
			{"the code again", bobPass, p.stepCode(secret, 0), false, 0},
			{"the next code", bobPass, p.stepCode(secret, 1), true, 1},
		} {
			n, err := p.sent(t, bobUPN, s.password+s.code)
			if (err == nil) != s.ok || n != s.binds {
				t.Errorf("%s: %v, %d binds, want %d", s.what, err, n, s.binds)
			}
		}
		p.setPagePassword(t, config.PortalPasswordAldap)
		p.later()
		if n, err := p.sent(t, bobUPN, bobPass+p.stepCode(secret, 0)); ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
			t.Errorf("with password = \"aldap\": %v, %d binds", err, n)
		}
	})
}

// TestStage36f_RemovePassword is TESTING.md 400 and 404: an administrator
// removes an own password only while the page takes the password of the
// directory; the change between the two modes removes nothing.
func TestStage36f_RemovePassword(t *testing.T) {
	p := startDirectoryPage(t, "", "")
	secret := p.connect(t, "bob.brown", bobPass)
	p.r.setOwnPassword(t, "bob.brown", kateOwn)
	em := p.rescue(t)
	card := func() webapi.UserCard {
		t.Helper()
		var c webapi.UserCard
		status, body := p.do(t, http.MethodGet, "users/bob.brown", em, nil, &c)
		want(t, "card", status, body, http.StatusOK, "")
		return c
	}
	remove := func() (int, string) { return p.do(t, http.MethodDelete, "users/bob.brown/password", em, nil, nil) }

	p.setPagePassword(t, config.PortalPasswordAldap)
	if c := card(); !c.OwnPassword || c.PasswordRemovable {
		t.Errorf("card with password = \"aldap\": %+v", c)
	}
	status, body := remove()
	want(t, "with password = \"aldap\"", status, body, http.StatusBadRequest, "bad_request")
	p.later()
	status, body, _, _ = p.codeLogin(t, "bob.brown", kateOwn, p.stepCode(secret, 0))
	want(t, "the own password with password = \"aldap\"", status, body, http.StatusOK, "")
	p.later()
	status, body, _, binds := p.codeLogin(t, "dan.davis", "dan.davis-pass", "")
	p.pageRefused(t, "without an own password, password = \"aldap\"", "dan.davis", status, body, webapi.ReasonNoPassword)
	if binds != 0 {
		t.Errorf("without an own password, password = \"aldap\": %d binds", binds)
	}

	p.setPagePassword(t, config.PortalPasswordDirectory)
	em = p.rescue(t)
	status, body, l, _ := p.codeLogin(t, "bob.brown", kateOwn, p.stepCode(secret, 1))
	want(t, "the own password with password = \"directory\"", status, body, http.StatusOK, "")
	if !card().PasswordRemovable {
		t.Error("the card does not offer to remove the own password")
	}
	status, body = remove()
	want(t, "remove", status, body, http.StatusNoContent, "")
	p.wantAction(t, "password_remove bob.brown rescue admin")
	p.wantEvent(t, events.PasswordRemoved, "bob.brown", func(e events.Record) bool { return e.Data["by"] == tRescueUser })
	if p.alive(t, l) {
		t.Error("the session outlived the own password")
	}
	if c := card(); c.OwnPassword || c.PasswordRemovable {
		t.Errorf("card after the removal: %+v", c)
	}
	status, body = remove()
	want(t, "again", status, body, http.StatusNotFound, "not_found")
	p.signedIn(t, "bob.brown", bobPass, secret)
	schematest.Check(t, p.events("", nil)...)
}

// TestDirectoryPasswordNeverStored_OwnPage covers the new ways of the
// password of the directory (TESTING.md 394, 399): signing in to the page,
// confirming a change there and an application in its transition period.
// Neither the store nor the output holds it, alone or with a code.
func TestDirectoryPasswordNeverStored_OwnPage(t *testing.T) {
	p := startDirectoryPage(t, "second_factor = \"totp\"\n"+transition(), "")
	secret := p.connect(t, "bob.brown", bobPass)
	bind := bobPass + p.stepCode(secret, 0)
	if _, err := p.sent(t, bobUPN, bind); err != nil {
		t.Fatal(err)
	}
	wrong := "not-the-password" + p.stepCode(secret, 1)
	if _, err := p.sent(t, bobUPN, wrong); err == nil {
		t.Fatal("a wrong password was accepted")
	}
	l := p.signedIn(t, "bob.brown", bobPass, secret)
	status, body := p.page(t, http.MethodPost, "password/change", l, webapi.ChangePasswordRequest{Current: bobPass, Code: p.stepCode(secret, 1), Password: bobPass}, nil)
	want(t, "the password of the directory as the own one", status, body, http.StatusBadRequest, "policy")
	status, body = p.page(t, http.MethodPost, "password/change", l, webapi.ChangePasswordRequest{Current: bobPass, Code: p.stepCode(secret, 1), Password: kateOwn}, nil)
	want(t, "the first own password", status, body, http.StatusNoContent, "")

	dir := p.r.d.state.vault.st.Dir()
	p.stopWeb()
	p.r.d.stop()
	p.r.d.state.close()
	never := []string{bobPass, bind, "not-the-password", kateOwn, string(secret), totp.EncodeSecret(secret)}
	files := 0
	if err := filepath.WalkDir(dir, func(path string, f fs.DirEntry, err error) error {
		if err != nil || f.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, m := range never {
			if bytes.Contains(raw, []byte(m)) {
				t.Errorf("%s holds %q", f.Name(), m)
			}
		}
		return nil
	}); err != nil || files == 0 {
		t.Fatalf("files of the store: %d, %v", files, err)
	}
	if i := slices.IndexFunc(never, func(m string) bool { return strings.Contains(p.r.logs.String(), m) }); i >= 0 {
		t.Errorf("the output holds %q", never[i])
	}
}
