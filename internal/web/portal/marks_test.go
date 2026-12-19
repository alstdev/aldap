package portal

import (
	"html/template"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestMarks_NewPassword: the page of a password that must be changed
// says why: its age ended, an administrator asked for a change, or it
// was found in the list of breached passwords (SPEC §31.9).
func TestMarks_NewPassword(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory
	keys := []string{"portal.new.expired", "portal.new.required", "portal.new.required_admin", "portal.new.required_breached"}
	cases := []struct {
		cause   string
		expired bool
		want    string
	}{
		{core.CauseExpired, true, "portal.new.expired"},
		{core.CauseAdmin, false, "portal.new.required_admin"},
		{core.CauseBreached, false, "portal.new.required_breached"},
		{"", false, "portal.new.required"},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en", "uk"} {
			t.Run(tc.want+" "+lang, func(t *testing.T) {
				e := newEnv(t)
				e.lang = langHeader[lang]
				e.core.set(func(f *fakeCore) {
					f.step, f.required, f.expired, f.cause = core.StepSetPassword, true, tc.expired, tc.cause
				})
				if got := e.signIn(); got != pathNew {
					t.Fatalf("sign-in leads to %q", got)
				}
				r := e.get(pathNew)
				if r.Code != http.StatusOK {
					t.Fatalf("%d", r.Code)
				}
				webtest.CheckNoInline(t, tc.want, r.body)
				e.has(r, tc.want)
				for _, key := range keys {
					if key != tc.want {
						e.hasNot(r, key)
					}
				}
			})
		}
	}
}

// TestMarks_Account: the account screen warns that the own password was
// found in the list of breached passwords and leads to its change; the
// warning takes the place of the one about the age.
func TestMarks_Account(t *testing.T) {
	t.Parallel()
	until := testNow.AddDate(0, 0, 10)
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	e.hasNot(r, "portal.account.password.breached")
	e.core.set(func(f *fakeCore) {
		f.account.PasswordBreached = true
		f.account.PasswordAge, f.account.PasswordExpires = core.AgeExpiring, &until
	})
	r = e.get(pathHome)
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "account", r.body)
	e.has(r, "portal.account.password.breached")
	if strings.Contains(r.body, template.HTMLEscapeString(e.text("portal.account.password.expiring", "day", e.catalog().Day(until, testNow)))) {
		t.Error("two warnings about the password")
	}
	if strings.Count(r.body, `<div class="alert alert-warn" role="status">`) != 1 || strings.Count(r.body, `href="/password"`) != 2 {
		t.Error("the warning does not lead to the change")
	}
}

// TestMarks_AppPasswords: a password of an application that must be
// changed says that the application no longer accepts it, one found in
// the list of breached passwords advises a new one.
func TestMarks_AppPasswords(t *testing.T) {
	t.Parallel()
	gone := testNow.AddDate(0, 0, -2)
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		e.core.set(func(f *fakeCore) {
			set := testNow.AddDate(0, -3, 0)
			f.account.AppPasswords = []core.PortalAppPassword{
				{Profile: "chat", Title: "Team chat", Mode: core.AppGenerated, Only: true, Set: &set, PasswordExpires: &gone, Age: core.AgeOver,
					PasswordMarks: core.PasswordMarks{Required: core.CauseAdmin}},
				{Profile: "mail", Title: "Mail", Mode: core.AppOwn, Set: &set, PasswordMarks: core.PasswordMarks{Breached: true}},
				{Profile: "vpn", Title: "VPN", Mode: core.AppGenerated, PasswordMarks: core.PasswordMarks{Breached: true}},
			}
		})
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang, r.body)
		e.has(r, "portal.apps.mark.required", "portal.apps.mark.required_note", "portal.apps.mark.breached", "portal.apps.mark.breached_note")
		// The advice says what the end of the age would say.
		if strings.Contains(r.body, `<span class="small">`+template.HTMLEscapeString(e.text("portal.apps.age.gone"))+`</span>`) {
			t.Errorf("%s: the end of the age beside the advice", lang)
		}
		// An application without a password has no mark.
		if n := strings.Count(r.body, template.HTMLEscapeString(e.text("portal.apps.mark.breached_note"))); n != 1 {
			t.Errorf("%s: %d passwords found in the list", lang, n)
		}
	}
}
