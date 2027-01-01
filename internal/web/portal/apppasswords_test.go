package portal

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// withApps gives the account two applications with passwords of their
// own: chat, generated and used; mail, chosen by the person, none yet.
func withApps(e *env) {
	e.core.account.AppPasswords = []core.PortalAppPassword{
		{Profile: "chat", Title: "Team chat", Mode: core.AppGenerated, Only: true, Set: ptr(testNow.AddDate(0, -1, 0)), Last: ptr(testNow.AddDate(0, 0, -1))},
		{Profile: "mail", Title: "Mail", Mode: core.AppOwn, Main: core.MainOwn},
	}
}

// appsCalled counts the calls of the core of the passwords of
// applications.
func appsCalled(e *env) int {
	return len(slices.DeleteFunc(slices.Clone(e.core.calls), func(c string) bool { return !strings.HasPrefix(c, "app-") }))
}

// TestApps_Account: the account screen lists the applications with a
// password of their own, never a password; without them it has no such
// section.
func TestApps_Account(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		r := e.get(pathHome)
		if strings.Contains(r.body, `id="ap-h"`) {
			t.Errorf("%s: a section without applications", lang)
		}
		withApps(e)
		r = e.get(pathHome)
		if r.Code != http.StatusOK || !strings.Contains(r.body, `id="ap-h"`) {
			t.Fatalf("%s: %d, or no section", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" account", r.body)
		e.has(r, "portal.apps.title", "portal.apps.text", "portal.apps.none", "portal.apps.only", "portal.apps.also",
			"portal.apps.renew", "portal.apps.set", "portal.apps.revoke_action")
		for _, href := range []string{`href="/app-passwords/new?profile=chat"`, `href="/app-passwords/revoke?profile=chat"`, `href="/app-passwords/new?profile=mail"`} {
			if !strings.Contains(r.body, href) {
				t.Errorf("%s: no %s", lang, href)
			}
		}
		if strings.Contains(r.body, `/app-passwords/revoke?profile=mail`) {
			t.Errorf("%s: the revocation of an application without a password", lang)
		}
	}
}

// TestApps_Generate: a generated password is confirmed with the own
// password and shown once, in the answer of the form only.
func TestApps_Generate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	withApps(e)
	e.core.account.TOTP = true
	r := e.get(pathAppPasswordNew + "?profile=chat")
	if r.Code != http.StatusOK || strings.Contains(r.body, testAppPassword) {
		t.Fatalf("%d, or the page shows a password", r.Code)
	}
	webtest.CheckNoInline(t, "new", r.body)
	e.has(r, "portal.apps.new.text", "portal.apps.new.rotate", "portal.apps.new.submit", "portal.confirm.title")
	if !strings.Contains(r.body, "New password for Team chat") {
		t.Error("the title does not name the application")
	}
	r = e.actSigned(pathAppPasswordNew, url.Values{"profile": {"chat"}, "current": {"Wrong-Password-000"}, "otp": {testCode}})
	if r.Code != http.StatusUnauthorized || strings.Contains(r.body, testAppPassword) {
		t.Fatalf("a wrong password: %d", r.Code)
	}
	e.has(r, "portal.change.failed.code")
	r = e.actSigned(pathAppPasswordNew, url.Values{"profile": {"chat"}, "current": {testPassword}, "otp": {testCode}})
	if r.Code != http.StatusOK || strings.Count(r.body, testAppPassword) != 1 || !strings.Contains(r.body, `data-copy="app-password"`) {
		t.Fatalf("the password is not shown once: %d", r.Code)
	}
	webtest.CheckNoInline(t, "shown", r.body)
	e.has(r, "portal.apps.shown.once", "portal.apps.shown.done")
	if e.core.called("app-generate chat") != 2 {
		t.Errorf("calls %v", e.core.calls)
	}
	// No page shows it again.
	for _, pg := range []string{pathHome, pathAppPasswordNew + "?profile=chat"} {
		if strings.Contains(e.get(pg).body, testAppPassword) {
			t.Errorf("%s shows the password again", pg)
		}
	}
	// Without the code the core is not asked.
	n := appsCalled(e)
	if r := e.actSigned(pathAppPasswordNew, url.Values{"profile": {"chat"}, "current": {testPassword}}); r.Code != http.StatusUnauthorized || appsCalled(e) != n {
		t.Errorf("without the code: %d", r.Code)
	}
}

// TestApps_Own: a password the person chooses goes through the policy;
// the own password is refused with a message of its own.
func TestApps_Own(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	withApps(e)
	r := e.get(pathAppPasswordNew + "?profile=mail")
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="new-password"`) || !strings.Contains(r.body, `data-rules="n"`) {
		t.Fatalf("%d, or no form of a new password", r.Code)
	}
	webtest.CheckNoInline(t, "own", r.body)
	e.has(r, "portal.apps.own.differs", "portal.apps.own.submit")
	e.hasNot(r, "portal.apps.own.rotate")
	good := url.Values{"profile": {"mail"}, "current": {testPassword}, "otp": {testCode}, "new-password": {"Mail-staple-battery-5"}, "repeat-password": {"Mail-staple-battery-5"}}
	bad := url.Values{}
	for k, v := range good {
		bad[k] = slices.Clone(v)
	}
	bad.Set("repeat-password", "Mail-staple-battery-6")
	if r := e.actSigned(pathAppPasswordNew, bad); r.Code != http.StatusUnprocessableEntity || appsCalled(e) != 0 {
		t.Fatalf("the repeat differs: %d", r.Code)
	}
	e.core.broken = []string{core.RuleMainPassword}
	r = e.actSigned(pathAppPasswordNew, good)
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("the own password: %d", r.Code)
	}
	e.has(r, "portal.apps.own.error_main")
	e.core.broken = []string{core.RuleOtherPassword}
	if r = e.actSigned(pathAppPasswordNew, good); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("the admin panel password: %d", r.Code)
	}
	e.has(r, "portal.new.error.console")
	e.core.broken = nil
	r = e.actSigned(pathAppPasswordNew, good)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=app_password_set" {
		t.Fatalf("saving: %d %s", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(r.Header().Get("Location")), "portal.apps.saved")
	if r := e.get(pathAppPasswordNew + "?profile=mail"); !strings.Contains(r.body, e.text("portal.apps.own.rotate")) {
		t.Error("the form does not say the current password stops working")
	}
}

// TestApps_Revoke: a revocation is confirmed; an application without a
// password has nothing to revoke.
func TestApps_Revoke(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	withApps(e)
	if r := e.get(pathAppPasswordRevoke + "?profile=mail"); r.Code != http.StatusNotFound {
		t.Fatalf("an application without a password: %d", r.Code)
	}
	r := e.get(pathAppPasswordRevoke + "?profile=chat")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "revoke", r.body)
	e.has(r, "portal.apps.revoke.only", "portal.apps.revoke.submit", "portal.confirm.title")
	if r := e.act(pathAppPasswordRevoke, url.Values{"profile": {"chat"}, "current": {"Wrong-Password-000"}, "otp": {testCode}}); r.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", r.Code)
	}
	r = e.act(pathAppPasswordRevoke, url.Values{"profile": {"chat"}, "current": {testPassword}, "otp": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=app_password_revoked" || e.core.called("app-revoke chat") != 2 {
		t.Fatalf("revoking: %d %s", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(r.Header().Get("Location")), "portal.apps.revoked", "portal.apps.create")
	// The same form again: nothing left to revoke.
	if r := e.act(pathAppPasswordRevoke, url.Values{"profile": {"chat"}, "current": {testPassword}, "otp": {testCode}}); r.Code != http.StatusNotFound {
		t.Errorf("revoking twice: %d", r.Code)
	}
}

// TestApps_OtherProfile: a profile that is not an application of the
// person is not found, before the core is asked to change anything.
func TestApps_OtherProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	withApps(e)
	long := strings.Repeat("a", maxProfile+1)
	for _, profile := range []string{"", "wiki", long} {
		q := "?" + url.Values{"profile": {profile}}.Encode()
		for _, path := range []string{pathAppPasswordNew, pathAppPasswordRevoke} {
			if r := e.get(path + q); r.Code != http.StatusNotFound {
				t.Errorf("GET %s%s: %d", path, q, r.Code)
			}
			form := url.Values{"profile": {profile}, "current": {testPassword}, "otp": {testCode}}
			if r := e.act(path, form); r.Code != http.StatusNotFound {
				t.Errorf("POST %s %q: %d", path, profile, r.Code)
			}
		}
	}
	if appsCalled(e) != 0 {
		t.Errorf("the core was asked: %v", e.core.calls)
	}
}
