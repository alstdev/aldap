package admin

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestSettings_Look is the console part of TESTING.md 406: the style, the
// color and the background of the user page are chosen from ready values, each with
// its sample, in both languages; only a value that differs from the
// configuration is stored, and any other value is refused with the form
// kept.
func TestSettings_Look(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.lang = langHeader[lang]
			r := e.get(pathSettings)
			webtest.CheckNoInline(t, lang+" settings", r.body)
			e.has(r, "settings.page_style.label", "settings.page_color.label", "settings.page_background.label")
			// The console says that a background needs the style plain.
			e.has(r, "settings.page_background.hint")
			for _, v := range core.PageStyles {
				e.has(r, "settings.page_style.value."+v)
				if !strings.Contains(r.body, `<span class="look sample-page" data-style="`+v+`" data-color="blue" data-background="soft"`) {
					t.Errorf("no sample of the style %s in the color in force", v)
				}
			}
			for _, v := range core.PageColors {
				e.has(r, "settings.page_color.value."+v)
				if !strings.Contains(r.body, `<span class="look sample" data-color="`+v+`"`) {
					t.Errorf("no sample of the color %s", v)
				}
			}
			for _, v := range core.PageBackgrounds {
				e.has(r, "settings.page_background.value."+v)
				if !strings.Contains(r.body, `data-color="blue" data-background="`+v+`"`) {
					t.Errorf("no sample of the background %s in the color in force", v)
				}
			}
			for _, checked := range []string{`name="page_style" value="plain" checked`, `name="page_color" value="blue" checked`, `name="page_background" value="soft" checked`} {
				if strings.Count(r.body, checked) != 1 {
					t.Errorf("the value in force is not chosen: %s", checked)
				}
			}

			form := settingsValues()
			form.Set("page_color", "copper")
			if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			if o := e.core.put.Page; o.Color == nil || *o.Color != "copper" || o.Background != nil || o.Style != nil {
				t.Errorf("stored %+v", o)
			}
			form = settingsValues()
			form.Set("page_style", core.PageStyleGlass)
			if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			if o := e.core.put.Page; o.Style == nil || *o.Style != core.PageStyleGlass || o.Background != nil {
				t.Errorf("stored %+v", o)
			}
			n := e.core.called("settings-put")
			for _, field := range []string{"page_style", "page_color", "page_background"} {
				for _, v := range []string{"", "red", `"><script>`} {
					form := settingsValues()
					form.Set(field, v)
					form.Set("org_name", "Kept text")
					r := e.act(pathSettings, form)
					if r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != n {
						t.Fatalf("%s %q: %d", field, v, r.Code)
					}
					e.has(r, "settings.choice_error")
					if !strings.Contains(r.body, "Kept text") || strings.Contains(r.body, `"><script>`) {
						t.Errorf("%s %q: the form", field, v)
					}
				}
			}
		})
	}
}

// TestSettings_LookProxy: in proxy the console shows the settings of the
// user page while the core has them, without the generator and the choice
// of the password (SPEC §40.6).
func TestSettings_LookProxy(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.settings.Mode, f.settings.Policy = "proxy", nil })
	r := e.get(pathSettings)
	for _, name := range []string{"org_name", "page_style", "page_color", "page_background"} {
		if !strings.Contains(r.body, `name="`+name+`"`) {
			t.Errorf("no field %s", name)
		}
	}
	for _, name := range []string{"min_length", "generator", "words", "page_password"} {
		if strings.Contains(r.body, `name="`+name+`"`) {
			t.Errorf("proxy has the field %s", name)
		}
	}
}

// TestConsole_NoLook is TESTING.md 409: the pages of the console carry
// neither the class nor the attributes of the user page; only a sample in
// the settings has them.
func TestConsole_NoLook(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	body := regexp.MustCompile(`<body[^>]*>`)
	for _, path := range []string{pathHome, pathUsers, pathSettings, pathApps, pathLicenses} {
		tag := body.FindString(e.get(path).body)
		if tag == "" || strings.Contains(tag, "portal") || strings.Contains(tag, "look") || strings.Contains(tag, "data-") {
			t.Errorf("%s: %q", path, tag)
		}
	}
}
