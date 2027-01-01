package admin

import (
	"html/template"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// warned reports whether the page shows the warning about the values of
// the field, and whether it has the warning at all.
func warned(t *testing.T, e *env, r resp, field string) (shown, has bool) {
	t.Helper()
	head := `<div class="warn-box" data-warn-field="` + field + `" data-warn-values="main main_or_per_profile"`
	_, rest, has := strings.Cut(r.body, head)
	if !has {
		if strings.Contains(r.body, "data-warn-field") {
			t.Errorf("another warning of a field: %s", r.body)
		}
		return false, false
	}
	box, _, _ := strings.Cut(rest, "</div>")
	if !strings.Contains(box, template.HTMLEscapeString(e.text("capp.field.password_warning"))) {
		t.Errorf("the warning has another text: %s", box)
	}
	return strings.HasPrefix(box, ">"), true
}

// TestStage38d_PasswordWarningOfApp is TESTING 505: the form of the changes
// of an application warns that a program may keep the Insigno password when
// the application takes it, and not when it takes its own password only.
func TestStage38d_PasswordWarningOfApp(t *testing.T) {
	t.Parallel()
	e := passwordsEnv(t)
	for takes, want := range map[string]bool{core.AppTakesMain: true, core.AppTakesMainOrProfile: true, core.AppTakesPerProfile: false} {
		// The value of the file, the value of the console and a form sent
		// with a mistake in another field.
		e.core.set(func(f *fakeCore) {
			delete(f.con.edits, "wiki")
			f.con.passwords["wiki"] = core.AppValues{Password: ptr(takes), AppPassword: ptr(core.AppGenerated), AppPasswordMaxAgeS: ptr(int64(0))}
		})
		r := e.get(pathAppEdit + "?name=wiki")
		webtest.CheckNoInline(t, "edit", r.body)
		if shown, has := warned(t, e, r, "password"); !has || shown != want {
			t.Errorf("%s of the file: shown %v, on the page %v", takes, shown, has)
		}
		e.core.set(func(f *fakeCore) {
			f.con.passwords["wiki"] = core.AppValues{Password: ptr(core.AppTakesMain), AppPassword: ptr(core.AppGenerated), AppPasswordMaxAgeS: ptr(int64(0))}
		})
		if r := e.act(pathAppEdit, wikiForm(takes, "own", "3651")); r.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", takes, r.Code)
		} else if shown, has := warned(t, e, r, "password"); !has || shown != want {
			t.Errorf("%s sent: shown %v, on the page %v", takes, shown, has)
		}
		e.act(pathAppEdit, wikiForm(takes, "own", "90"))
		if shown, has := warned(t, e, e.get(pathAppEdit+"?name=wiki"), "password"); !has || shown != want {
			t.Errorf("%s of the admin panel: shown %v, on the page %v", takes, shown, has)
		}
	}
	// An application without a choice of passwords, and the page of an
	// application, say nothing.
	for _, path := range []string{pathAppEdit + "?name=chat", appHref("wiki"), pathApps} {
		e.hasNot(e.get(path), "capp.field.password_warning", "capp.form.password_warning")
	}
}

// TestStage38d_PasswordWarningOfNewApp: the form of a new application, which
// always takes the Insigno password, says so; the form of the changes of an
// existing one does not, nor the console of a directory in the mode proxy.
func TestStage38d_PasswordWarningOfNewApp(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	r := e.get(pathAppNew)
	webtest.CheckNoInline(t, "new", r.body)
	e.has(r, "capp.form.password_warning")
	form := newAppForm()
	form.Set("name", "Bad Name")
	if r := e.act(pathAppNew, form); r.Code != http.StatusUnprocessableEntity {
		t.Errorf("a wrong name: %d", r.Code)
	} else {
		e.has(r, "capp.form.password_warning")
	}
	e.hasNot(e.get(pathAppEdit+"?name=helpdesk"), "capp.form.password_warning", "capp.field.password_warning")
	e.core.set(func(f *fakeCore) { f.mode = core.ModeProxy })
	if r := e.get(pathAppNew); r.Code != http.StatusOK {
		t.Errorf("proxy: %d", r.Code)
	} else {
		e.hasNot(r, "capp.form.password_warning")
	}
}

// TestStage38d_PasswordWarningOfKey: the page of profile.<name>.password
// warns by the same rule, for an application that checks its passwords
// itself.
func TestStage38d_PasswordWarningOfKey(t *testing.T) {
	t.Parallel()
	const key = "profile.wiki.password"
	e := draftEnv(t, true)
	set := func(auth, takes string) {
		e.core.set(func(f *fakeCore) {
			f.drafts.keys[key] = core.KeyInfo{Key: key, Type: "string", Value: `"` + takes + `"`, Critical: true}
			f.drafts.keys["profile.wiki.auth"] = core.KeyInfo{Key: "profile.wiki.auth", Type: "string", Value: `"` + auth + `"`, Critical: true}
		})
	}
	for takes, want := range map[string]bool{core.AppTakesMain: true, core.AppTakesMainOrProfile: true, core.AppTakesPerProfile: false} {
		set("local", takes)
		r := e.get(editHref(key))
		webtest.CheckNoInline(t, "key", r.body)
		if shown, has := warned(t, e, r, "v"); !has || shown != want {
			t.Errorf("%s: shown %v, on the page %v", takes, shown, has)
		}
	}
	set("upstream", core.AppTakesMain)
	if _, has := warned(t, e, e.get(editHref(key)), "v"); has {
		t.Error("an application of the directory has the warning")
	}
	set("local", core.AppTakesMain)
	if _, has := warned(t, e, e.get(editHref("profile.chat.honeytokens")), "v"); has {
		t.Error("another key has the warning")
	}
	// The permission ended while the administrator typed.
	e.core.set(func(f *fakeCore) { f.permit = fakePermit{config: samplePermitConfig()} })
	r := e.act(pathDraftSave, map[string][]string{"key": {key}, "kind": {"text"}, "value": {core.AppTakesMainOrProfile}})
	if shown, has := warned(t, e, r, "v"); !has || !shown {
		t.Errorf("without the permission: shown %v, on the page %v (%d)", shown, has, r.Code)
	}
	e.core.set(func(f *fakeCore) {
		f.mode = core.ModeProxy
		f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig()}
	})
	if _, has := warned(t, e, e.get(editHref(key)), "v"); has {
		t.Error("the mode proxy has the warning")
	}
}
