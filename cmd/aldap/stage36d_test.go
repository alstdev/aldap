//go:build integration

package main

// Integration tests of the sign-in to the user page with the password of
// the directory and a 2FA code, and of the window in which people connect
// 2FA themselves (SPEC.md §35.4, §35.5, TESTING.md 303, 305, 307, 308).

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// selfEnroll are the keys of a window that is open to the browser of the
// tests for a month.
func selfEnroll() string {
	return fmt.Sprintf("self_enroll_until = %q\nself_enroll_cidrs = [%q]\n",
		time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339), tBrowserAddr+"/32")
}

// startCodePage is startAppLinks with further keys of [web.portal].
func startCodePage(t *testing.T, mode, portal string) *pageRun {
	t.Helper()
	return &pageRun{panelRun: startPanelProfile(t, mode, pageGroups, pageClient(t)+"base_url = \"https://portal.example.org\"\n"+portal, codeApp)}
}

// codeLogin sends the form of the one screen; it also reports how many
// binds of people the directory saw.
func (p *pageRun) codeLogin(t *testing.T, name, password, code string) (status int, body string, l webapi.PortalLogin, binds int64) {
	t.Helper()
	before := p.r.dc.Calls().UserBinds()
	status, body = p.page(t, http.MethodPost, "login", webapi.PortalLogin{}, webapi.PortalLoginRequest{Username: name, Password: password, Code: code}, &l)
	return status, body, l, p.r.dc.Calls().UserBinds() - before
}

// TestStage36d_SignIn is TESTING.md 307 and 308: the name, the password of
// the directory and the code open the page of an account with 2FA and
// without an own password; a wrong code never reaches the directory, and
// the session has no calls of own passwords and, in vault, none of the
// personal data section.
func TestStage36d_SignIn(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startCodePage(t, mode, "")
			var info webapi.PortalInfo
			status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
			want(t, "info", status, body, http.StatusOK, "")
			if !info.DirectoryCode || info.SelfEnroll || info.OwnPasswords != (mode == "vault") {
				t.Fatalf("info: %+v", info)
			}
			secret := p.connect(t, "bob.brown", bobPass)

			_, wrong, _, _ := p.codeLogin(t, "nobody", bobPass, "123456")
			for _, s := range []struct {
				what, name, password, code string
				binds                      int64
				reason                     string
			}{
				{"wrong code", "bob.brown", bobPass, p.badCode(secret), 0, webapi.ReasonTOTPInvalid},
				{"no code", "bob.brown", bobPass, "", 0, webapi.ReasonTOTPInvalid},
				{"wrong password", "bob.brown", "not-the-password", p.stepCode(secret, 0), 1, webapi.ReasonInvalid},
				{"2FA not connected", "dan.davis", "dan.davis-pass", "", 0, webapi.ReasonNotEnrolled},
				{"2FA not connected, with a code", "dan.davis", "dan.davis-pass", "123456", 0, webapi.ReasonNotEnrolled},
			} {
				p.later()
				if s.code != "" && s.what == "wrong password" {
					s.code = p.stepCode(secret, 0) // the clock moved
				}
				status, body, _, binds := p.codeLogin(t, s.name, s.password, s.code)
				p.pageRefused(t, s.what, s.name, status, body, s.reason)
				if body != wrong || binds != s.binds {
					t.Errorf("%s: %q, want %q; %d binds, want %d", s.what, body, wrong, binds, s.binds)
				}
			}

			p.later()
			code := p.stepCode(secret, 0)
			status, body, l, binds := p.codeLogin(t, bobUPN, bobPass, code)
			want(t, "password and code", status, body, http.StatusOK, "")
			if binds != 1 || l.Step != "" || !l.DirectoryPassword {
				t.Fatalf("password and code: %d binds, %+v", binds, l.PortalSession)
			}
			status, body, _, binds = p.codeLogin(t, "bob.brown", bobPass, code)
			p.pageRefused(t, "the same code again", "bob.brown", status, body, webapi.ReasonTOTPReplayed)
			if binds != 0 {
				t.Errorf("a used code: %d binds", binds)
			}

			var acc webapi.PortalAccount
			status, body = p.page(t, http.MethodGet, "account", l, nil, &acc)
			want(t, "account", status, body, http.StatusOK, "")
			if !acc.DirectoryPassword || !acc.TOTP || acc.Account != "bob.brown" {
				t.Errorf("account: %+v", acc)
			}
			for _, rt := range webapi.Routes() {
				path, ok := strings.CutPrefix(rt.Path, "/v1/web/portal/")
				if !ok || !rt.Session {
					continue
				}
				switch path {
				case "session", "logout", "account", "notice", "totp/merged":
					continue
				}
				if rt.Privacy && mode == "proxy" {
					continue // the personal data section, TestStage36e_Page
				}
				// The person answers the requests of the own sign-ins here
				// too (SPEC §36.3), and connects the systems that show them
				// (SPEC §36.7); nothing is signed without the key of the
				// browser, which this session has not.
				if in, ok := map[string]any{"session/challenge": struct{}{},
					"approvals/answer": webapi.PortalApprovalAnswer{ID: "x", Answer: webapi.AnswerApprove},
					"approvals/window": webapi.PortalWindowSet{App: "x", Open: true}, "approvals/not-me": webapi.PortalDisown{ID: "x"},
					"systems/code": webapi.PortalSystemCodeRequest{System: "x", Code: "000000"}}[path]; ok {
					status, body := p.page(t, rt.Method, path, l, in, nil)
					want(t, rt.Method+" "+path, status, body, http.StatusConflict, webapi.ReasonNoSessionKey)
					continue
				}
				if path == "sessions/end" {
					// The person ends the own other sessions here too (SPEC
					// §42.14), with the password of the directory and a code
					// (TestStage38b_OwnSessions); this one is the only one.
					status, body := p.page(t, rt.Method, path, l, webapi.PortalSessionsEnd{SessionsEnd: webapi.SessionsEnd{Others: true}}, nil)
					want(t, rt.Method+" "+path, status, body, http.StatusNoContent, "")
					continue
				}
				status, body := p.page(t, rt.Method, path, l, struct{}{}, nil)
				want(t, rt.Method+" "+path, status, body, http.StatusNotFound, "not_found")
			}
			if !p.alive(t, l) {
				t.Error("the refused calls ended the session")
			}
			if mode == "proxy" {
				for path, in := range map[string]any{
					"link/check":    webapi.LinkCheckRequest{Username: "bob.brown", Link: "AAAA-BBBB-CCCC"},
					"link/password": webapi.LinkPasswordRequest{Username: "bob.brown", Link: "AAAA-BBBB-CCCC", Password: "Own-Password-123456"},
				} {
					status, body := p.page(t, http.MethodPost, path, webapi.PortalLogin{}, in, nil)
					want(t, path, status, body, http.StatusNotFound, "not_found")
				}
			}

			// A reset of 2FA closes the page, and the link is the way back.
			if err := p.ctl.UserTOTPReset(context.Background(), "bob.brown", "helpdesk"); err != nil {
				t.Fatal(err)
			}
			if p.alive(t, l) {
				t.Error("the session outlived the 2FA that opened it")
			}
			p.later()
			status, body, _, binds = p.codeLogin(t, "bob.brown", bobPass, "")
			p.pageRefused(t, "after the reset", "bob.brown", status, body, webapi.ReasonNotEnrolled)
			if binds != 0 {
				t.Errorf("after the reset: %d binds", binds)
			}
			schematest.Check(t, p.events("", nil)...)
		})
	}
}

// TestStage36d_OwnPassword is the second half of TESTING.md 308: in vault
// an account with an own password signs in with it, never with the
// password of the directory; a code typed on the same screen is checked
// at once, and an empty one asks for it.
func TestStage36d_OwnPassword(t *testing.T) {
	p := startCodePage(t, "vault", ownProfile(t))
	waitFor(t, func() bool { return copySynced(p.ctl, "own") })
	secret := p.connect(t, "bob.brown", bobPass)
	status, body, l, _ := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
	want(t, "before the own password", status, body, http.StatusOK, "")
	const own = kateOwn
	p.r.setOwnPassword(t, "bob.brown", own)
	if p.alive(t, l) {
		t.Error("the session of the password of the directory outlived the first own password")
	}
	p.later()
	status, body, _, binds := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
	p.pageRefused(t, "the password of the directory", "bob.brown", status, body, webapi.ReasonInvalid)
	if binds != 0 {
		t.Errorf("an account with an own password: %d binds", binds)
	}
	p.later()
	status, body, _, _ = p.codeLogin(t, "bob.brown", own, p.badCode(secret))
	p.pageRefused(t, "own password, wrong code", "bob.brown", status, body, webapi.ReasonTOTPInvalid)
	p.later()
	status, body, l, _ = p.codeLogin(t, "bob.brown", own, p.stepCode(secret, 0))
	want(t, "own password and code", status, body, http.StatusOK, "")
	if l.Step != "" || l.DirectoryPassword {
		t.Errorf("own password and code: %+v", l.PortalSession)
	}
	p.later()
	status, body, l, _ = p.codeLogin(t, "bob.brown", own, "")
	want(t, "own password alone", status, body, http.StatusOK, "")
	if l.Step != webapi.StepTOTP {
		t.Errorf("own password alone: %+v", l.PortalSession)
	}
}

// TestStage36d_ConsoleRole: a person with a role in the console signs in
// with the password of the directory and the code of the 2FA of the
// console in proxy only; in vault, where such a person has an own
// password, the password of the directory is not even sent (SPEC §35.7).
func TestStage36d_ConsoleRole(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startCodePage(t, mode, "")
			enroll := func(origin string) []byte {
				secret, err := totp.NewSecret()
				if err != nil {
					t.Fatal(err)
				}
				if err := p.r.d.state.vault.twofa.EnrollTOTP(p.r.ownAccount(t, "alice.adams"), secret, p.stepCode(secret, -1), "alice.adams", origin); err != nil {
					t.Fatal(err)
				}
				return secret
			}
			// 2FA connected before the role came does not open the page.
			reason := map[string]string{"proxy": webapi.ReasonNotEnrolled, "vault": webapi.ReasonConsoleRole}[mode]
			secret := enroll(vault.OriginUserLink)
			status, body, _, binds := p.codeLogin(t, "alice.adams", "alice.adams-pass", p.stepCode(secret, 0))
			p.pageRefused(t, "2FA of a user link", "alice.adams", status, body, reason)
			if binds != 0 {
				t.Errorf("2FA of a user link: %d binds", binds)
			}
			p.later()
			if err := p.ctl.UserTOTPResetAs(context.Background(), "alice.adams", "helpdesk", config.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			secret = enroll(vault.OriginLink)
			status, body, l, binds := p.codeLogin(t, "alice.adams", "alice.adams-pass", p.stepCode(secret, 0))
			if mode == "vault" {
				p.pageRefused(t, "2FA of the admin panel", "alice.adams", status, body, reason)
				if binds != 0 {
					t.Errorf("2FA of the admin panel: %d binds", binds)
				}
				return
			}
			want(t, "2FA of the admin panel", status, body, http.StatusOK, "")
			if binds != 1 || !l.DirectoryPassword {
				t.Errorf("2FA of the admin panel: %d binds, %+v", binds, l.PortalSession)
			}
		})
	}
}

// TestStage36d_Lock: refused passwords of the page and refused binds are
// one count (SPEC §38.1), and a locked account answers like a wrong
// password without a bind.
func TestStage36d_Lock(t *testing.T) {
	p := startCodePage(t, "proxy", "")
	secret := p.connect(t, "bob.brown", bobPass)
	n := p.r.d.cfg.Ratelimit.AccountDirectory.MaxFailures
	for i := range n {
		p.later() // the forms of the page are counted apart
		// The same wrong password twice would be one failure of the binds.
		wrong := fmt.Sprintf("not-the-password-%d", i)
		if i%2 == 0 {
			status, body, _, binds := p.codeLogin(t, "bob.brown", wrong, p.stepCode(secret, 0))
			p.pageRefused(t, "wrong password", "bob.brown", status, body, webapi.ReasonInvalid)
			if binds != 1 {
				t.Fatalf("attempt %d: %d binds", i, binds)
			}
			continue
		}
		if err := p.r.plainBind(t, bobUPN, wrong); err == nil {
			t.Fatal("a wrong password was accepted")
		}
	}
	p.later()
	status, body, _, binds := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
	p.pageRefused(t, "locked", "bob.brown", status, body, webapi.ReasonBlocked)
	if binds != 0 {
		t.Errorf("locked: %d binds", binds)
	}
}

// TestStage36d_DirectoryDown: while the directory does not answer nothing
// is counted, and the code stays unused.
func TestStage36d_DirectoryDown(t *testing.T) {
	p := startCodePage(t, "proxy", "")
	secret := p.connect(t, "bob.brown", bobPass)
	p.r.dc.Kill()
	code := p.stepCode(secret, 0)
	status, body, _, _ := p.codeLogin(t, "bob.brown", bobPass, code)
	p.pageRefused(t, "directory down", "bob.brown", status, body, webapi.ReasonUnavailable)
	if err := p.r.dc.Restart(); err != nil {
		t.Fatal(err)
	}
	waitUpTo(t, directoryBack, func() bool {
		status, _, _, _ := p.codeLogin(t, "bob.brown", bobPass, code)
		return status == http.StatusOK
	})
}

// TestStage36d_Window is TESTING.md 305 and 306: while the window is open
// a person of its networks connects 2FA after a sign-in with the password
// of the directory alone; outside the networks, after the end and for an
// account with a role in the console the password never reaches the
// directory.
func TestStage36d_Window(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startCodePage(t, mode, selfEnroll())
			var info webapi.PortalInfo
			status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
			want(t, "info", status, body, http.StatusOK, "")
			if !info.DirectoryCode || !info.SelfEnroll {
				t.Fatalf("info: %+v", info)
			}
			window := func() bool {
				ov, err := p.ctl.Overview(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				for _, w := range ov.Warnings {
					if w.Key == config.KeySelfEnrollUntil {
						return true
					}
				}
				return false
			}
			if !window() {
				t.Error("the overview does not warn about the open window")
			}

			// An account with a role connects 2FA with a console link only.
			reason := map[string]string{"proxy": webapi.ReasonNotEnrolled, "vault": webapi.ReasonConsoleRole}[mode]
			status, body, _, binds := p.codeLogin(t, "alice.adams", "alice.adams-pass", "")
			p.pageRefused(t, "account with a role", "alice.adams", status, body, reason)
			if binds != 0 {
				t.Errorf("account with a role: %d binds", binds)
			}
			// A browser outside the networks.
			before := p.r.dc.Calls().UserBinds()
			status, raw := p.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, addr: "192.0.2.9",
				body: webapi.PortalLoginRequest{Username: "bob.brown", Password: bobPass}})
			p.pageRefused(t, "outside the networks", "bob.brown", status, string(raw), webapi.ReasonNotEnrolled)
			if n := p.r.dc.Calls().UserBinds() - before; n != 0 {
				t.Errorf("outside the networks: %d binds", n)
			}
			// An address of the networks that is the one of a proxy: anybody
			// may be behind it (TESTING.md 506).
			before = p.r.dc.Calls().UserBinds()
			status, raw = p.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, addr: tBrowserAddr, proxied: true,
				body: webapi.PortalLoginRequest{Username: "bob.brown", Password: bobPass}})
			p.pageRefused(t, "a proxy in the networks", "bob.brown", status, string(raw), webapi.ReasonNotEnrolled)
			if n := p.r.dc.Calls().UserBinds() - before; n != 0 {
				t.Errorf("a proxy in the networks: %d binds", n)
			}
			if !slices.ContainsFunc(p.ctl.Alerts(), func(a api.Alert) bool {
				return a.Cause == api.AlertProxy && a.Object == webapi.AppPortal && a.Address == tBrowserAddr && !a.Since.IsZero()
			}) {
				t.Errorf("no alert about the proxy: %+v", p.ctl.Alerts())
			}

			p.later()
			status, body, l, binds := p.codeLogin(t, "bob.brown", bobPass, "")
			want(t, "in the window", status, body, http.StatusOK, "")
			if binds != 1 || l.Step != webapi.StepConnectApp {
				t.Fatalf("in the window: %d binds, %+v", binds, l.PortalSession)
			}
			// The session connects 2FA and does nothing else.
			status, body = p.page(t, http.MethodGet, "account", l, nil, nil)
			if status/100 == 2 {
				t.Errorf("the account before the code: %d %s", status, body)
			}
			var en webapi.Enrolment
			status, body = p.page(t, http.MethodPost, "login/totp/confirm", l, webapi.CodeRequest{Code: "123456"}, nil)
			want(t, "a code before the secret", status, body, http.StatusNotFound, "not_found")
			status, body = p.page(t, http.MethodPost, "login/totp/start", l, struct{}{}, &en)
			want(t, "start", status, body, http.StatusOK, "")
			secret, err := totp.DecodeSecret(en.Secret)
			if err != nil {
				t.Fatal(err)
			}
			status, body = p.page(t, http.MethodPost, "login/totp/confirm", l, webapi.CodeRequest{Code: p.badCode(secret)}, nil)
			want(t, "wrong code", status, body, http.StatusForbidden, "invalid_code")
			status, body = p.page(t, http.MethodPost, "login/totp/confirm", l, webapi.CodeRequest{Code: p.stepCode(secret, -1)}, nil)
			want(t, "right code", status, body, http.StatusNoContent, "")
			if p.alive(t, l) {
				t.Error("the session outlived the connection of 2FA")
			}
			p.wantEvent(t, events.TOTPEnrolled, "bob.brown", func(e events.Record) bool { return e.Data["origin"] == vault.OriginWindow })
			if e := p.wantEvent(t, events.TOTPSelfEnrolled, "bob.brown", nil); e.Data["profile"] != "app" || e.ClientIP != tBrowserAddr || e.Level != events.LevelMedium {
				t.Errorf("event: %+v", e)
			}
			// The next sign-in takes a code, and the password alone nothing.
			status, body, _, binds = p.codeLogin(t, "bob.brown", bobPass, "")
			p.pageRefused(t, "the password alone", "bob.brown", status, body, webapi.ReasonTOTPInvalid)
			if binds != 0 {
				t.Errorf("the password alone: %d binds", binds)
			}
			status, body, l, _ = p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
			want(t, "with the code", status, body, http.StatusOK, "")
			if !l.DirectoryPassword {
				t.Errorf("with the code: %+v", l.PortalSession)
			}

			// The window closes while a session of it is open.
			p.later()
			status, body, l, _ = p.codeLogin(t, "dan.davis", "dan.davis-pass", "")
			want(t, "the last session of the window", status, body, http.StatusOK, "")
			status, body = p.page(t, http.MethodPost, "login/totp/start", l, struct{}{}, &en)
			want(t, "the last secret of the window", status, body, http.StatusOK, "")
			until := p.r.d.cfg.Web.Portal.SelfEnrollEnd()
			p.r.d.cfg.Web.Portal.SelfEnrollUntil = p.b.clk.now().Add(-time.Minute).Format(time.RFC3339)
			defer func() { p.r.d.cfg.Web.Portal.SelfEnrollUntil = until.Format(time.RFC3339) }()
			secret, err = totp.DecodeSecret(en.Secret)
			if err != nil {
				t.Fatal(err)
			}
			status, body = p.page(t, http.MethodPost, "login/totp/confirm", l, webapi.CodeRequest{Code: p.stepCode(secret, 0)}, nil)
			want(t, "a code after the window", status, body, http.StatusUnauthorized, "session_required")
			if p.alive(t, l) {
				t.Error("the session outlived the window")
			}
			p.later()
			status, body, _, binds = p.codeLogin(t, "dan.davis", "dan.davis-pass", "")
			p.pageRefused(t, "after the window", "dan.davis", status, body, webapi.ReasonNotEnrolled)
			if binds != 0 {
				t.Errorf("after the window: %d binds", binds)
			}
			if window() {
				t.Error("the overview warns about a window that closed")
			}
			schematest.Check(t, p.events("", nil)...)
		})
	}
}

// TestDirectoryPasswordNeverStored_Page is TESTING.md 303 for the sign-in
// to the user page: neither the files of the store nor the output hold the
// password of the directory, the code or the secret.
func TestDirectoryPasswordNeverStored_Page(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startCodePage(t, mode, selfEnroll())
			_, _, l, _ := p.codeLogin(t, "bob.brown", bobPass, "")
			var en webapi.Enrolment
			status, body := p.page(t, http.MethodPost, "login/totp/start", l, struct{}{}, &en)
			want(t, "start", status, body, http.StatusOK, "")
			secret, err := totp.DecodeSecret(en.Secret)
			if err != nil {
				t.Fatal(err)
			}
			status, body = p.page(t, http.MethodPost, "login/totp/confirm", l, webapi.CodeRequest{Code: p.stepCode(secret, -1)}, nil)
			want(t, "confirm", status, body, http.StatusNoContent, "")
			_, _, _, _ = p.codeLogin(t, "bob.brown", "not-the-password", p.stepCode(secret, 0))
			status, body, _, _ = p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
			want(t, "sign-in", status, body, http.StatusOK, "")

			dir := p.r.d.state.vault.st.Dir()
			p.stopWeb()
			p.r.d.stop()
			p.r.d.state.close()
			never := []string{bobPass, "not-the-password", string(secret), en.Secret}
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
			for _, m := range never {
				if strings.Contains(p.r.logs.String(), m) {
					t.Errorf("the output holds %q", m)
				}
			}
		})
	}
}
