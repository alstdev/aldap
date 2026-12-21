//go:build integration

package main

// Stage 36b: second_factor = "totp" for the passwords of the directory
// (SPEC §35.1, §35.2): the code is checked first, the directory sees the
// password without it once, and nothing of the password is kept.

import (
	"bytes"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// codeApp is [profile.app] of a profile that checks a 2FA code before the
// password of the directory.
const codeApp = replicaApp + "second_factor = \"totp\"\n"

// startCodes starts a daemon whose profile "app" has codeApp and enrolls
// the accounts with their previous step.
func startCodes(t *testing.T, mode, extra string, enrolled ...string) *panelRun {
	t.Helper()
	p := startPanelProfile(t, mode, roleGroups+extra, pageClient(t), codeApp)
	for _, name := range enrolled {
		secret, err := totp.NewSecret()
		if err != nil {
			t.Fatal(err)
		}
		if err := p.r.d.state.vault.twofa.EnrollTOTP(p.r.ownAccount(t, name), secret, p.stepCode(secret, -1), name, vault.OriginLink); err != nil {
			t.Fatal(err)
		}
		p.secrets[name] = secret
	}
	return p
}

// stepCode is the code of the step n after the one of now.
func (p *panelRun) stepCode(secret []byte, n int) string {
	return totp.Code(secret, uint64(int64(totp.Step(p.b.clk.now()))+int64(n)))
}

// badCode is a code of none of the steps around now.
func (p *panelRun) badCode(secret []byte) string {
	near := []string{}
	for n := -3; n <= 3; n++ {
		near = append(near, p.stepCode(secret, n))
	}
	for i := range 10 {
		if c := fmt.Sprintf("%06d", i); !slices.Contains(near, c) {
			return c
		}
	}
	return "000010"
}

// sent runs a bind and reports how many the directory saw.
func (p *panelRun) sent(t *testing.T, name, password string) (int64, error) {
	t.Helper()
	before := p.r.dc.Calls().UserBinds()
	err := p.r.userBind(t, name, password)
	return p.r.dc.Calls().UserBinds() - before, err
}

// TestStage36b_Bind is TESTING.md 298 and 300 on a running core, in both
// modes: without a good code the directory sees nothing; with one it sees
// the password without the code once; a used code opens nothing; the
// profile next to it works as before.
func TestStage36b_Bind(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startCodes(t, mode, "", "alice.adams")
			alice := p.secrets["alice.adams"]
			const upn, pw = "alice.adams@test.aldap", "alice.adams-pass"
			for _, s := range []struct {
				name, bind, pw string
				reason         upstream.Reason
				sent           int64
			}{
				// The third refusal locks the account, so it comes last.
				{"wrong password", upn, "not-her-password@" + p.stepCode(alice, 0), upstream.ReasonInvalidPassword, 1},
				{"password and the same code", upn, pw + "@" + p.stepCode(alice, 0), "", 1},
				{"the same string again", upn, pw + "@" + p.stepCode(alice, 0), upstream.ReasonTOTPReplayed, 0},
				{"no code", upn, pw, upstream.ReasonTOTPInvalid, 0},
				{"without the separator, by the short name", "alice.adams", pw + p.stepCode(alice, 1), "", 1},
				{"wrong code", upn, pw + "@" + p.badCode(alice), upstream.ReasonTOTPInvalid, 0},
				{"2FA not connected", "bob.brown@test.aldap", "bob.brown-pass@" + p.stepCode(alice, 1), upstream.ReasonTOTPNotEnrolled, 0},
			} {
				sent, err := p.sent(t, s.bind, s.pw)
				if s.reason == "" && err != nil || s.reason != "" && ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Errorf("%s: %v", s.name, err)
				}
				if sent != s.sent {
					t.Errorf("%s: the directory saw %d binds, want %d", s.name, sent, s.sent)
				}
				if s.reason != "" {
					p.r.wantEvent(t, events.BindFail, string(s.reason))
				}
			}
			if err := p.r.plainBind(t, upn, pw); err != nil {
				t.Errorf("the profile without a code: %v", err)
			}
			schematest.Check(t, p.events("", nil)...)
		})
	}
}

// TestStage36b_Lists is TESTING.md 299 and 309: the list of people marks
// who has no 2FA, and the page of the application tells of one that
// repeats a sign-in with a used code.
func TestStage36b_Lists(t *testing.T) {
	p := startCodes(t, "proxy", "", "alice.adams")
	em := p.rescue(t)
	var page webapi.UserPage
	status, body := p.do(t, http.MethodGet, "users?per_page=200", em, nil, &page)
	want(t, "users", status, body, http.StatusOK, "")
	people := page.Total
	if n := page.Counts[webapi.FilterNoTOTP]; n == 0 || n != people-1 {
		t.Fatalf("without 2FA: %d of %d, want all but alice", n, people)
	}
	for _, u := range page.Users {
		if alice := u.Account == "alice.adams"; u.TOTP != alice || u.NoTOTP == alice {
			t.Errorf("%s: totp %v, no_totp %v", u.Account, u.TOTP, u.NoTOTP)
		}
	}
	status, body = p.do(t, http.MethodGet, "users?per_page=200&filter=no_totp&app=app", em, nil, &page)
	want(t, "filter", status, body, http.StatusOK, "")
	if page.Total != people-1 || slices.ContainsFunc(page.Users, func(u webapi.UserRow) bool { return u.Account == "alice.adams" }) {
		t.Errorf("filter no_totp: %d people of %d", page.Total, people)
	}

	var app webapi.AppPage
	status, body = p.do(t, http.MethodGet, "apps/app", em, nil, &app)
	want(t, "application", status, body, http.StatusOK, "")
	if app.RepeatedCodes != nil {
		t.Fatalf("repeated codes before any: %+v", app.RepeatedCodes)
	}
	text := "alice.adams-pass@" + p.stepCode(p.secrets["alice.adams"], 0)
	if err := p.r.userBind(t, "alice.adams@test.aldap", text); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := p.r.userBind(t, "alice.adams@test.aldap", text); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("the repeat: %v", err)
		}
	}
	eventually(t, "the hint of the application", func() bool {
		v, err := p.ctl.ProfileView("app")
		return err == nil && v.RepeatedCodes != nil && v.RepeatedCodes.Refusals == 2 && v.RepeatedCodes.People == 1 && !v.RepeatedCodes.Last.IsZero()
	})
	status, body = p.do(t, http.MethodGet, "apps/app", em, nil, &app)
	want(t, "application after the repeats", status, body, http.StatusOK, "")
	if app.RepeatedCodes == nil || !app.Console.TOTP {
		t.Errorf("page of the application: %s", body)
	}
	if v, err := p.ctl.ProfileView("plain"); err != nil || v.RepeatedCodes != nil {
		t.Errorf("the profile without a code: %+v %v", v.RepeatedCodes, err)
	}
}

// TestStage36b_NoCodesNoList: without a profile that asks for a code the
// filter does not exist.
func TestStage36b_NoCodesNoList(t *testing.T) {
	p := startPanel(t, "proxy", "")
	em := p.rescue(t)
	var page webapi.UserPage
	status, body := p.do(t, http.MethodGet, "users", em, nil, &page)
	want(t, "users", status, body, http.StatusOK, "")
	if _, ok := page.Counts[webapi.FilterNoTOTP]; ok {
		t.Errorf("counts: %+v", page.Counts)
	}
	status, body = p.do(t, http.MethodGet, "users?filter=no_totp", em, nil, nil)
	want(t, "filter", status, body, http.StatusNotFound, "not_found")
}

// TestDirectoryPasswordNeverStored_Code is TESTING.md 303: binds with a
// code leave the store as it was except for the used step, and neither the
// files nor the output hold the password or the code.
func TestDirectoryPasswordNeverStored_Code(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startCodes(t, mode, "", "alice.adams")
			alice := p.secrets["alice.adams"]
			st := p.r.d.state.vault.st
			before := fmt.Sprint(storeKeysOf(t, st))
			good, next := p.stepCode(alice, 0), p.stepCode(alice, 1)
			for _, pw := range []string{"alice.adams-pass@" + good, "alice.adams-pass@" + good, "not-the-password@" + next, "alice.adams-pass" + next} {
				_ = p.r.userBind(t, "alice.adams@test.aldap", pw) // the outcomes are TestStage36b_Bind
			}
			if after := fmt.Sprint(storeKeysOf(t, st)); after != before {
				t.Errorf("store keys changed:\nbefore %v\nafter  %v", before, after)
			}
			p.stopWeb()
			p.r.d.stop()
			p.r.d.state.close()
			passwords := []string{"alice.adams-pass", "not-the-password"}
			files := 0
			if err := filepath.WalkDir(st.Dir(), func(path string, f fs.DirEntry, err error) error {
				if err != nil || f.IsDir() {
					return err
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				files++
				for _, m := range passwords {
					if bytes.Contains(raw, []byte(m)) {
						t.Errorf("%s holds %q", f.Name(), m)
					}
				}
				return nil
			}); err != nil || files == 0 {
				t.Fatalf("files of the store: %d, %v", files, err)
			}
			for _, m := range passwords {
				if strings.Contains(p.r.logs.String(), m) {
					t.Errorf("the output holds %q", m)
				}
			}
			for _, code := range []string{"@" + good, "@" + next} {
				if strings.Contains(p.r.logs.String(), code) {
					t.Errorf("the output holds the code %q", code)
				}
			}
		})
	}
}

// TestStage36b_Console: the console turns the code on and off within what
// the file allows (SPEC §35.1): an application of the console gets the
// copy it needs, the last application with a code keeps it, and without a
// user page the code is refused.
func TestStage36b_Console(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	console := fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr)
	t.Run("with the user page", func(t *testing.T) {
		p := startPanelProfile(t, "proxy", roleGroups+console, pageClient(t), codeApp+"console = \"edit\"\n")
		p.serveReloads(t)
		em := p.rescue(t)
		var form webapi.AppForm
		status, body := p.do(t, http.MethodGet, "console/app-form", em, nil, &form)
		want(t, "form", status, body, http.StatusOK, "")
		if !form.TOTP {
			t.Error("the form does not offer the code")
		}
		off := false
		status, body = p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{SecondFactor: &off}, nil)
		want(t, "the last code switched off", status, body, http.StatusBadRequest, "bad_request")
		if !strings.Contains(body, `"field":"second_factor"`) {
			t.Errorf("the refusal does not name the field: %s", body)
		}
		req := helpdeskRequest(addr)
		req.SecondFactor = true
		status, body = p.do(t, http.MethodPost, "apps", em, req, nil)
		want(t, "an application with a code", status, body, http.StatusCreated, "")
		if got := p.r.d.cfg.Profiles["helpdesk"]; got != nil && !got.DirectoryCode() {
			t.Errorf("the new application: %+v", got)
		}
		status, body = p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{SecondFactor: &off}, nil)
		want(t, "the code switched off while another application has it", status, body, http.StatusOK, "")
	})
	t.Run("without the user page", func(t *testing.T) {
		p := startPanelProfile(t, "proxy", roleGroups+console, "", replicaApp+"console = \"edit\"\n")
		p.serveReloads(t)
		em := p.rescue(t)
		var form webapi.AppForm
		status, body := p.do(t, http.MethodGet, "console/app-form", em, nil, &form)
		want(t, "form", status, body, http.StatusOK, "")
		if form.TOTP {
			t.Error("the form offers the code")
		}
		req := helpdeskRequest(addr)
		req.SecondFactor = true
		status, body = p.do(t, http.MethodPost, "apps", em, req, nil)
		want(t, "an application with a code", status, body, http.StatusBadRequest, "bad_request")
		on := true
		status, body = p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{SecondFactor: &on}, nil)
		want(t, "a code for the application of the file", status, body, http.StatusBadRequest, "bad_request")
	})
}
