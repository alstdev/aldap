package admin

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestSettings_Install is a part of TESTING.md 440: the settings have the
// offer to install the user page with its explanation; a change is stored,
// going back to the configuration is not, and without the group portal the
// console has no field for it and changes nothing.
func TestSettings_Install(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.lang = langHeader[lang]
			r := e.get(pathSettings)
			e.has(r, "settings.page_install.label", "settings.page_install.hint")
			if strings.Count(r.body, `name="install"`) != 1 {
				t.Fatal("no field of the installation")
			}
			form := settingsValues()
			form.Set("install", "1")
			if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			if o := e.core.put.Page; o.Install == nil || !*o.Install || o.Style != nil {
				t.Errorf("stored %+v", o)
			}
			// The value in force is chosen, and taking the mark away goes back
			// to the configuration.
			e.core.set(func(f *fakeCore) { f.settings.Page.Stored.Install, f.settings.Page.Effective.Install = new(true), true })
			if r := e.get(pathSettings); !strings.Contains(r.body, `name="install" type="checkbox" value="1" checked`) {
				t.Error("the value in force is not chosen")
			}
			if r := e.act(pathSettings, settingsValues()); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			if o := e.core.put.Page; o.Install != nil {
				t.Errorf("back to the configuration: %+v", o)
			}
		})
	}
	t.Run("not allowed", func(t *testing.T) {
		e := actionEnv(t, core.RoleAdmin)
		e.core.set(func(f *fakeCore) {
			f.settings.Editable = slices.DeleteFunc(f.settings.Editable, func(g string) bool { return g == core.GroupPortal })
			f.settings.Page.Effective.Install, f.settings.Page.Configured.Install = true, true
		})
		if r := e.get(pathSettings); strings.Contains(r.body, `name="install"`) {
			t.Error("a field of a group the file keeps")
		}
		if r := e.act(pathSettings, settingsValues()); r.Code != http.StatusSeeOther {
			t.Fatalf("%d", r.Code)
		}
		if o := e.core.put.Page; o.Install != nil {
			t.Errorf("stored without the permission: %+v", o)
		}
	})
}

// TestConsole_NoManifest is the part of TESTING.md 438 for the console: it
// has no description of an application, whatever the user page has, and its
// policy does not change.
func TestConsole_NoManifest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.role = core.RoleAdmin
	e.core.set(func(f *fakeCore) { f.settings.Page.Effective.Install, f.settings.Page.Configured.Install = true, true })
	pages := map[string]resp{"sign-in": e.get(pathSignIn)}
	e.signIn()
	pages["settings"] = e.get(pathSettings)
	for name, r := range pages {
		if r.Code != http.StatusOK || strings.Contains(r.body, "manifest") {
			t.Errorf("%s: %d, or a description of an application", name, r.Code)
		}
		if got := r.Header().Get("Content-Security-Policy"); strings.Contains(got, "manifest-src") {
			t.Errorf("%s: the policy is %q", name, got)
		}
	}
	if r := e.get("/manifest.webmanifest"); r.Code != http.StatusNotFound {
		t.Errorf("the admin panel serves a description: %d", r.Code)
	}
}
