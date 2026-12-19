package portal

import (
	"html/template"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// catalog is the catalog in the language of the test browser.
func (e *env) catalog() *ui.Catalog {
	return e.h.Renderer().Bundle().Catalog(ui.PickLang("", e.lang))
}

// TestAge_NewPassword: the page of a password that must be changed says
// why: its age ended and applications no longer accept it, or it breaks
// the rules and still works until it is changed.
func TestAge_NewPassword(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		expired       bool
		want, notWant string
	}{
		{"expired", true, "portal.new.expired", "portal.new.required"},
		{"rules", false, "portal.new.required", "portal.new.expired"},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en", "uk"} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.core.set(func(f *fakeCore) { f.step, f.required, f.expired = core.StepSetPassword, true, tc.expired })
			if got := e.signIn(); got != pathNew {
				t.Fatalf("%s %s: sign-in leads to %q", tc.name, lang, got)
			}
			r := e.get(pathNew)
			if r.Code != http.StatusOK {
				t.Fatalf("%s %s: %d", tc.name, lang, r.Code)
			}
			webtest.CheckNoInline(t, tc.name, r.body)
			e.has(r, tc.want)
			e.hasNot(r, tc.notWant)
		}
	}
}

// TestAge_Account: the account screen says until when the own password
// is valid and warns while its age ends soon, with the way to change it;
// without a limit it says nothing about the age.
func TestAge_Account(t *testing.T) {
	t.Parallel()
	until := testNow.AddDate(0, 0, 10)
	cases := []struct {
		name    string
		age     string
		expires bool
		banner  bool
	}{
		{"no limit", "", false, false},
		{"valid", core.AgeOK, true, false},
		{"expires soon", core.AgeExpiring, true, true},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en", "uk"} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.signIn()
			e.core.set(func(f *fakeCore) {
				f.account.PasswordAge = tc.age
				if tc.expires {
					f.account.PasswordExpires = &until
				}
			})
			r := e.get(pathHome)
			if r.Code != http.StatusOK {
				t.Fatalf("%s %s: %d", tc.name, lang, r.Code)
			}
			webtest.CheckNoInline(t, tc.name, r.body)
			day := e.catalog().Day(until, testNow)
			valid := template.HTMLEscapeString(e.text("portal.account.password.until", "day", day))
			warn := template.HTMLEscapeString(e.text("portal.account.password.expiring", "day", day))
			if got := strings.Contains(r.body, valid); got != tc.expires {
				t.Errorf("%s %s: valid until shown %v", tc.name, lang, got)
			}
			if got := strings.Contains(r.body, `<div class="alert alert-warn" role="status">`) && strings.Contains(r.body, warn); got != tc.banner {
				t.Errorf("%s %s: banner shown %v", tc.name, lang, got)
			}
			if tc.banner && strings.Count(r.body, `href="/password"`) != 2 {
				t.Errorf("%s %s: the banner does not lead to the change", tc.name, lang)
			}
		}
	}
}

// TestAge_AppPasswords: a password of an application says until when it
// is valid, is marked while its age ends soon and, once it has ended,
// says that the application no longer accepts it.
func TestAge_AppPasswords(t *testing.T) {
	t.Parallel()
	soon, gone, later := testNow.AddDate(0, 0, 5), testNow.AddDate(0, 0, -2), testNow.AddDate(0, 2, 0)
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		e.core.set(func(f *fakeCore) {
			set := testNow.AddDate(0, -3, 0)
			f.account.AppPasswords = []core.PortalAppPassword{
				{Profile: "chat", Title: "Team chat", Mode: core.AppGenerated, Only: true, Set: &set, PasswordExpires: &gone, Age: core.AgeOver},
				{Profile: "mail", Title: "Mail", Mode: core.AppOwn, Set: &set, PasswordExpires: &soon, Age: core.AgeExpiring},
				{Profile: "wiki", Title: "Wiki", Mode: core.AppOwn, Set: &set, PasswordExpires: &later, Age: core.AgeOK},
				{Profile: "vpn", Title: "VPN", Mode: core.AppGenerated},
			}
		})
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang, r.body)
		cat := e.catalog()
		for _, want := range []string{
			`<span class="chip chip-bad">`, e.text("portal.apps.age.expired", "day", cat.Day(gone, testNow)), e.text("portal.apps.age.gone"),
			`<span class="chip chip-warn">`, e.text("portal.apps.age.expiring", "day", cat.Day(soon, testNow)),
			e.text("portal.apps.age.until", "day", cat.Day(later, testNow)),
		} {
			if !strings.Contains(r.body, want) && !strings.Contains(r.body, template.HTMLEscapeString(want)) {
				t.Errorf("%s: the page lacks %q", lang, want)
			}
		}
		if n := strings.Count(r.body, template.HTMLEscapeString(e.text("portal.apps.age.gone"))); n != 1 {
			t.Errorf("%s: %d applications say they no longer accept the password", lang, n)
		}
	}
}
