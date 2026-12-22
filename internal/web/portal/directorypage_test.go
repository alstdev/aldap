package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// wholeEnv is a signed-in person without an own password on a page that
// takes the password of the directory from everyone (SPEC §35.7).
func wholeEnv(t *testing.T, lang string) *env {
	t.Helper()
	e := directoryEnv(t, true, true)
	e.lang = lang
	e.core.set(func(f *fakeCore) { f.account.CreatePassword = true })
	withApps(e)
	if r := e.post(pathSignIn, codeForm(testUser, testPassword, testCode)); r.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", r.Code)
	}
	return e
}

// TestDirectoryPage_Account is TESTING.md 396 on the page: every section
// is there without an own password, one is only offered, and 2FA is not
// connected here.
func TestDirectoryPage_Account(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := wholeEnv(t, lang)
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: account: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" account", r.body)
		e.has(r, "portal.account.password.work", "portal.account.password.offer", "portal.account.password.create", "portal.apps.title")
		if r := e.get(pathAppPasswordNew + "?profile=chat"); r.Code != http.StatusOK {
			t.Errorf("%s: a password for an application: %d", lang, r.Code)
		}
		if r := e.get(pathApp); r.Code != http.StatusNotFound {
			t.Errorf("%s: the page that connects 2FA: %d", lang, r.Code)
		}
	}
}

// TestDirectoryPage_Create: the page of the first own password says that
// it replaces the work password and who undoes it; the work password
// itself is refused with a message of its own.
func TestDirectoryPage_Create(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := wholeEnv(t, lang)
		r := e.get(pathChange)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" create", r.body)
		e.has(r, "portal.create.title", "portal.create.text", "portal.create.back", "portal.new.note.work")
		e.hasNot(r, "portal.change.title")
		form := url.Values{"current": {testPassword}, "otp": {testCode}, "new-password": {testPassword}, "repeat-password": {testPassword}}
		e.core.set(func(f *fakeCore) { f.broken = []string{core.RuleDirectoryPassword} })
		r = e.act(pathChange, form)
		if r.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: the work password: %d", lang, r.Code)
		}
		e.has(r, "portal.new.error.work")
		if strings.Contains(r.body, testPassword) {
			t.Errorf("%s: the page repeats the password", lang)
		}
		e.core.set(func(f *fakeCore) { f.broken = nil })
		form.Set("new-password", "Own-staple-battery-7")
		form.Set("repeat-password", "Own-staple-battery-7")
		if r := e.act(pathChange, form); r.Code != http.StatusSeeOther {
			t.Errorf("%s: a new password: %d", lang, r.Code)
		}
	}
	// Without the offer the page does not exist for such a session.
	e := wholeEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.account.CreatePassword = false })
	if r := e.get(pathChange); r.Code != http.StatusNotFound {
		t.Errorf("without the offer: %d", r.Code)
	}
}
