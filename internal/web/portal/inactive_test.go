package portal

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// withInactive puts the sample person under the lock for inactivity: the
// access to wiki taken away (given back by the person), that to crm
// taken away (given back by IT) and that to chat ending soon.
func withInactive(e *env, totp bool) {
	gone, soon := testNow.AddDate(0, 0, -3), testNow.AddDate(0, 0, 10)
	e.core.account.TOTP = totp
	e.core.account.Inactivity = []core.PortalInactive{
		{Profile: "wiki", Title: "Team <wiki>", Locked: true, Date: gone, Restore: core.RestoreSelf},
		{Profile: "crm", Title: "CRM", Locked: true, Date: gone, Restore: core.RestoreAdmin},
		{Profile: "chat", Title: "Chat", Date: soon, Restore: core.RestoreSelf},
	}
}

// TestInactive_Account: the account screen says which access is taken
// away for inactivity or will be, with the banner of a coming lock; the
// access the person gives back is offered with a link, the rest says
// whom to ask (SPEC §34.3, §34.4).
func TestInactive_Account(t *testing.T) {
	t.Parallel()
	esc := strings.NewReplacer("<", "&lt;", ">", "&gt;")
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		withInactive(e, true)
		e.signIn()
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang, r.body)
		cat := e.h.Renderer().Bundle().Catalog(lang)
		gone, soon := cat.Day(testNow.AddDate(0, 0, -3), testNow), cat.Day(testNow.AddDate(0, 0, 10), testNow)
		for _, want := range []string{
			e.text("portal.inactive.banner"),
			e.text("portal.inactive.app_locked", "name", "Team <wiki>", "day", gone),
			e.text("portal.inactive.app_locked", "name", "CRM", "day", gone),
			e.text("portal.inactive.app_soon", "name", "Chat", "day", soon),
			e.text("portal.inactive.by_it"),
		} {
			if !strings.Contains(r.body, esc.Replace(want)) {
				t.Errorf("%s: the page lacks %q", lang, want)
			}
		}
		if !strings.Contains(r.body, `href="/restore?profile=wiki"`) || strings.Contains(r.body, `href="/restore?profile=crm"`) ||
			strings.Contains(r.body, `href="/restore?profile=chat"`) {
			t.Errorf("%s: the links to give access back", lang)
		}
		if !strings.Contains(r.body, `aria-label="`+template.HTMLEscapeString(e.text("portal.inactive.restore_label", "name", "Team <wiki>"))+`"`) {
			t.Errorf("%s: the link does not name the application", lang)
		}
	}

	// Without 2FA the person is told to ask IT support, not to connect 2FA
	// here; a locked account is said as such.
	e := newEnv(t)
	withInactive(e, false)
	e.core.account.Inactivity = append(e.core.account.Inactivity[:1], core.PortalInactive{Locked: true, Date: testNow.AddDate(0, 0, -1)})
	e.signIn()
	r := e.get(pathHome)
	e.has(r, "portal.inactive.by_it")
	e.hasNot(r, "portal.inactive.banner")
	if strings.Contains(r.body, `href="/restore?`) {
		t.Error("giving access back is offered without 2FA")
	}
	cat := e.h.Renderer().Bundle().Catalog("en")
	if !strings.Contains(r.body, e.text("portal.inactive.account_locked", "day", cat.Day(testNow.AddDate(0, 0, -1), testNow))) {
		t.Error("the locked account is not said")
	}

	// Without a lock the screen says nothing about it.
	e = newEnv(t)
	e.signIn()
	e.hasNot(e.get(pathHome), "portal.inactive.banner", "portal.inactive.by_it")
}

// TestInactive_Restore: the person gives the access to an application
// back with a 2FA code; a wrong or empty code is refused on the page; an
// application the person cannot give back has no page (SPEC §34.4).
func TestInactive_Restore(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withInactive(e, true)
	e.signIn()
	for _, profile := range []string{"crm", "chat", "mail", "", strings.Repeat("a", 300)} {
		q := pathRestore + "?" + url.Values{"profile": {profile}}.Encode()
		if r := e.get(q); r.Code != http.StatusNotFound {
			t.Errorf("GET %q: %d", profile, r.Code)
		}
		if r := e.act(pathRestore, url.Values{"profile": {profile}, "otp": {testCode}}); r.Code != http.StatusNotFound {
			t.Errorf("POST %q: %d", profile, r.Code)
		}
	}
	if n := e.core.called("restore"); n != 0 {
		t.Fatalf("the core was asked %d times", n)
	}
	r := e.get(pathRestore + "?profile=wiki")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "restore", r.body)
	e.has(r, "portal.inactive.restore_text")
	if !strings.Contains(r.body, template.HTMLEscapeString(e.text("portal.inactive.restore_title", "name", "Team <wiki>"))) {
		t.Error("the page does not name the application")
	}
	if strings.Contains(r.body, `name="current"`) {
		t.Error("the page asks for the password")
	}
	for _, code := range []string{"", "000000"} {
		r := e.act(pathRestore, url.Values{"profile": {"wiki"}, "otp": {code}})
		if r.Code != http.StatusUnauthorized || !strings.Contains(r.body, template.HTMLEscapeString(e.text("portal.change.failed.code"))) {
			t.Errorf("code %q: %d", code, r.Code)
		}
	}
	r = e.act(pathRestore, url.Values{"profile": {"wiki"}, "otp": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=access_restored" {
		t.Fatalf("restore: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(r.Header().Get("Location"))
	e.has(r, "portal.inactive.restored")
	if strings.Contains(r.body, `href="/restore?profile=wiki"`) {
		t.Error("the access given back is still offered")
	}
	// The same form again: nothing left to give back.
	if r := e.act(pathRestore, url.Values{"profile": {"wiki"}, "otp": {testCode}}); r.Code != http.StatusNotFound {
		t.Errorf("twice: %d", r.Code)
	}

	// The rule changed meanwhile: the account screen says what to do.
	e = newEnv(t)
	withInactive(e, true)
	e.signIn()
	e.get(pathRestore + "?profile=wiki")
	e.core.set(func(f *fakeCore) { f.account.Inactivity[0].Restore = core.RestoreAdmin })
	if r := e.act(pathRestore, url.Values{"profile": {"wiki"}, "otp": {testCode}}); r.Code != http.StatusNotFound {
		t.Errorf("after the rule changed: %d", r.Code)
	}
}
