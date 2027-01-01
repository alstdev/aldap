package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// withPagePassword gives the settings the choice of the password that
// opens the user page.
func withPagePassword(e *env, configured, effective string) {
	e.core.set(func(f *fakeCore) {
		f.settings.Page.Configured.Password, f.settings.Page.Effective.Password = configured, effective
		f.settings.Page.Stored.Password = nil
		if configured != effective {
			f.settings.Page.Stored.Password = ptr(effective)
		}
	})
}

// TestSettings_PagePassword is TESTING.md 403: the choice of the password
// that opens the user page shows the risk of the password of the
// directory where it is made, in both languages, and is stored only when
// it differs from the configuration.
func TestSettings_PagePassword(t *testing.T) {
	t.Parallel()
	const prefix = "settings.page_password."
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		e.hasNot(e.get(pathSettings), prefix+"label", prefix+"warning") // no choice outside vault
		withPagePassword(e, core.PagePasswordAldap, core.PagePasswordAldap)
		r := e.get(pathSettings)
		webtest.CheckNoInline(t, lang+" settings", r.body)
		e.has(r, prefix+"label", prefix+"hint", prefix+"aldap", prefix+"directory", prefix+"warning")
		if !strings.Contains(r.body, `name="page_password" value="aldap" checked`) || !strings.Contains(r.body, `name="page_password" value="directory">`) {
			t.Fatalf("%s: no choice in the form", lang)
		}

		form := settingsValues()
		form.Set("page_password", core.PagePasswordDirectory)
		if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		if got := e.core.put.Page.Password; got == nil || *got != core.PagePasswordDirectory {
			t.Errorf("%s: stored %v", lang, got)
		}
		withPagePassword(e, core.PagePasswordAldap, core.PagePasswordDirectory)
		form.Set("page_password", core.PagePasswordAldap)
		if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther || e.core.put.Page.Password != nil {
			t.Errorf("%s: back to the configuration: %d, stored %v", lang, r.Code, e.core.put.Page.Password)
		}

		// A form without the choice, or with another value, is refused.
		n := e.core.called("settings-put")
		for _, v := range []string{"", "ldap"} {
			form.Set("page_password", v)
			r := e.act(pathSettings, form)
			if r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != n {
				t.Fatalf("%s: %q: %d", lang, v, r.Code)
			}
			e.has(r, prefix+"error")
		}
	}

	// A console that may not change it shows the risk while it is in
	// force only.
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.settings.Editable = nil })
	e.signIn()
	withPagePassword(e, core.PagePasswordAldap, core.PagePasswordAldap)
	e.hasNot(e.get(pathSettings), prefix+"warning")
	withPagePassword(e, core.PagePasswordDirectory, core.PagePasswordDirectory)
	r := e.get(pathSettings)
	e.has(r, prefix+"warning", prefix+"directory")
	if strings.Contains(r.body, `name="page_password"`) {
		t.Error("an admin panel that may not change it has the field")
	}
}

// TestUser_PasswordRemove is the console part of TESTING.md 400: the card
// offers the removal to an administrator where the core allows it, asks
// first and says what it does.
func TestUser_PasswordRemove(t *testing.T) {
	t.Parallel()
	const prefix = "user.password_remove."
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		card := cardHref(dnLinked)
		r := e.get(card)
		e.has(r, prefix+"open")
		e.hasNot(r, prefix+"confirm")
		if !strings.Contains(r.body, "&amp;open=password") {
			t.Fatalf("%s: the card does not offer the removal", lang)
		}
		r = e.get(card + "&open=password")
		webtest.CheckNoInline(t, lang+" removal", r.body)
		e.has(r, prefix+"confirm", prefix+"warning", prefix+"no_app", prefix+"submit", "action.cancel")
		if !strings.Contains(r.body, `action="/users/password/remove"`) || e.core.called("password-remove ") != 0 {
			t.Fatalf("%s: no form of the removal", lang)
		}
		// Of a person with 2FA nothing is missing.
		e.core.set(func(f *fakeCore) {
			c := f.cards[dnLinked]
			c.TOTP = true
			f.cards[dnLinked] = c
		})
		e.hasNot(e.get(card+"&open=password"), prefix+"no_app")
		// Where the core does not allow it there is nothing to press.
		e.core.set(func(f *fakeCore) {
			c := f.cards[dnLinked]
			c.PasswordRemovable = false
			f.cards[dnLinked] = c
		})
		e.hasNot(e.get(card+"&open=password"), prefix+"open", prefix+"confirm")
	}

	e := actionEnv(t, core.RoleOperator)
	e.hasNot(e.get(cardHref(dnLinked)+"&open=password"), prefix+"open", prefix+"confirm")
	if r := e.act(pathPasswordRemove, url.Values{"account": {dnLinked}}); r.Code == http.StatusSeeOther || e.core.called("password-remove ") != 0 {
		t.Errorf("an operator: %d, %d calls", r.Code, e.core.called("password-remove "))
	}
}
