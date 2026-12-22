package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// hintForm is the settings form with an own hint under the user name.
func hintForm(hint, uk, en string) url.Values {
	form := settingsValues()
	form.Set(fieldUsernameHint, hint)
	form.Set(fieldUsernameHintUK, uk)
	form.Set(fieldUsernameHintEN, en)
	return form
}

// TestSettings_PasswordName is TESTING.md 413 in the console: the name of
// the password of the directory is chosen from ready ones, and from then
// on every page of the console uses it.
func TestSettings_PasswordName(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.lang = langHeader[lang]
			r := e.get(pathSettings)
			webtest.CheckNoInline(t, lang+" settings", r.body)
			e.has(r, "settings.password_name.label", "settings.password_name.hint")
			for _, name := range core.PasswordNames {
				if !strings.Contains(r.body, `name="password_name" value="`+name+`"`) {
					t.Errorf("no choice %s", name)
				}
				e.has(r, "password_name."+name+".start")
			}
			if strings.Count(r.body, `name="password_name" value="work" checked`) != 1 {
				t.Error("the name in force is not chosen")
			}
			form := settingsValues()
			form.Set(fieldPasswordName, "vpn")
			if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			if o := e.core.put.Page; o.DirectoryPasswordName == nil || *o.DirectoryPasswordName != "vpn" || o.UsernameHint != nil {
				t.Errorf("stored %+v", o)
			}
			n := e.core.called("settings-put")
			for _, v := range []string{"", "Active Directory", `"><script>`} {
				form := settingsValues()
				form.Set(fieldPasswordName, v)
				if r := e.act(pathSettings, form); r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != n {
					t.Errorf("%q: %d", v, r.Code)
				}
			}
		})
	}
	// The name is there while a password of the directory is.
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.settings.Page.Effective.DirectoryPasswordName = "" })
	if r := e.get(pathSettings); strings.Contains(r.body, `name="password_name"`) {
		t.Error("the choice without a password of the directory")
	}
}

// TestSettings_UsernameHint is TESTING.md 415 and 416 in the console: the
// ready hints are offered in the words of the user page, an own one needs
// both languages, and the warning about what everybody sees stands beside
// it.
func TestSettings_UsernameHint(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.lang = langHeader[lang]
			r := e.get(pathSettings)
			e.has(r, "settings.username_hint.label", "portal.username.hint.computer", "portal.username.hint.support",
				"portal.username.hint.apps", "settings.username_hint.none", "settings.username_hint.custom", "settings.hint_text.warning")
			if strings.Contains(r.body, fieldHintNamesOK) {
				t.Error("a confirmation without a name")
			}
			if r := e.act(pathSettings, hintForm(core.HintCustom, "Номер перепустки", "The number on your badge")); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			o := e.core.put.Page
			if o.UsernameHint == nil || *o.UsernameHint != core.HintCustom || o.UsernameHintUK == nil || *o.UsernameHintUK != "Номер перепустки" ||
				o.UsernameHintEN == nil || *o.UsernameHintEN != "The number on your badge" || len(e.core.put.ConfirmNames) != 0 {
				t.Errorf("stored %+v", o)
			}
			n := e.core.called("settings-put")
			for what, tc := range map[string]struct {
				form url.Values
				key  string
			}{
				"one language":           {hintForm(core.HintCustom, "Номер", ""), "settings.hint_text.empty"},
				"no text":                {hintForm(core.HintCustom, "", ""), "settings.hint_text.empty"},
				"a text without its use": {hintForm(core.HintSupport, "", "The number"), "settings.hint_text.unused"},
				"no hint":                {hintForm("", "", ""), "settings.choice_error"},
				"an unknown hint":        {hintForm("j.smith", "", ""), "settings.choice_error"},
			} {
				r := e.act(pathSettings, tc.form)
				if r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != n {
					t.Errorf("%s: %d", what, r.Code)
				}
				e.has(r, tc.key)
				for _, f := range []string{fieldUsernameHintUK, fieldUsernameHintEN} {
					if v := tc.form.Get(f); v != "" && !strings.Contains(r.body, v) {
						t.Errorf("%s: what was typed is lost", what)
					}
				}
			}
			for what, text := range map[string]string{"long": strings.Repeat("я", core.UsernameHintMaxLen+1), "two lines": "a\nb"} {
				if r := e.act(pathSettings, hintForm(core.HintCustom, "Номер", text)); r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != n {
					t.Errorf("%s: %d", what, r.Code)
				}
			}
		})
	}
}

// TestSettings_HintNames is TESTING.md 417 in the console: a name of an
// account the core found in the text is shown beside the field with a
// check box; the form is saved once it is checked, and only for the names
// that were shown.
func TestSettings_HintNames(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.lang = langHeader[lang]
			e.core.failWith("settings-put", &core.Error{Status: http.StatusConflict, Code: "confirm",
				Message: "the hint has the name of an account", Names: []string{"o.koval", "m.bondar"}})
			form := hintForm(core.HintCustom, "Наприклад, O.Koval", "Like o.koval or m.bondar")
			r := e.act(pathSettings, form)
			if r.Code != http.StatusUnprocessableEntity {
				t.Fatalf("%d", r.Code)
			}
			webtest.CheckNoInline(t, lang+" names", r.body)
			if !strings.Contains(r.body, template.HTMLEscapeString(e.text("settings.hint_text.names", "names", "o.koval, m.bondar"))) {
				t.Error("the names are not shown")
			}
			e.has(r, "settings.hint_text.confirm")
			for _, want := range []string{`name="hint_name" value="o.koval"`, `name="hint_name" value="m.bondar"`, `name="hint_names_ok" value="1"`} {
				if strings.Count(r.body, want) != 1 {
					t.Errorf("%d times %s", strings.Count(r.body, want), want)
				}
			}
			if !strings.Contains(r.body, "Наприклад, O.Koval") {
				t.Error("what was typed is lost")
			}
			// Without the check the names go nowhere.
			form["hint_name"] = []string{"o.koval", "m.bondar"}
			if e.act(pathSettings, form); e.core.put.ConfirmNames != nil {
				t.Errorf("confirmed without the check: %v", e.core.put.ConfirmNames)
			}
			e.core.set(func(f *fakeCore) { delete(f.fail, "settings-put") })
			form.Set("hint_names_ok", "1")
			if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
				t.Fatalf("confirmed: %d", r.Code)
			}
			if got := e.core.put.ConfirmNames; !slices.Equal(got, []string{"o.koval", "m.bondar"}) {
				t.Errorf("confirmed %v", got)
			}
		})
	}
}

// TestOverview_HintNames is TESTING.md 418: the warning about a name in
// the hint of the configuration file has words of its own.
func TestOverview_HintNames(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			f.overview.Warnings = append(f.overview.Warnings, core.SettingWarning{Key: "web.portal.username_hint_text", Message: "a word of the text"})
		})
		r := e.get(pathHome)
		e.has(r, "overview.weaker.username_hint_text")
		if strings.Contains(r.body, "a word of the text") {
			t.Errorf("%s: the text of the core is shown", lang)
		}
	}
}

// TestSignIn_Hints is TESTING.md 411 and 415 for the console: the hint
// under the password names the password the account signs in with, and no
// page before the sign-in has an example of a user name.
func TestSignIn_Hints(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]map[string]string{
		"":     {"uk": "Ваш робочий пароль.", "en": "Your work password."},
		"work": {"uk": "Ваш робочий пароль.", "en": "Your work password."},
		"mail": {"uk": "Ваш пароль від робочої пошти.", "en": "Your work email password."},
	} {
		for lang, hint := range want {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.core.mode, e.core.passwordName = core.ModeProxy, name
			r := e.get(pathSignIn)
			if !strings.Contains(r.body, hint) {
				t.Errorf("%q, %s: no hint %q", name, lang, hint)
			}
			e.has(r, "signin.username.hint.directory")
		}
	}
	for _, mode := range []string{core.ModeProxy, core.ModeVault} {
		e := newEnv(t)
		e.core.mode = mode
		for _, path := range []string{pathSignIn, pathSignIn + "?account=emergency", pathConnect} {
			if body := e.get(path).body; strings.Contains(body, "j.smith") {
				t.Errorf("%s: %s shows an example of a user name", mode, path)
			}
		}
	}
}
