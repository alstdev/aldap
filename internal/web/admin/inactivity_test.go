package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// sampleInactive is a list of the lock for inactivity: a whole account
// locked, the access of another person to wiki locked and the access of
// a third one to chat that ends soon.
func sampleInactive() core.InactivityList {
	soon, gone := day(12, 20, 9, 0), day(12, 1, 9, 0)
	return core.InactivityList{On: true, Soon: 1, Locked: 2, Entries: []core.InactiveEntry{
		{Account: "o.koval", Kind: core.InactiveKindAccount, State: core.InactiveLocked, Date: &gone},
		{Account: "m.bondar", Kind: core.InactiveKindApp, Profile: "wiki", State: core.InactiveLocked, Date: &gone, Restore: core.RestoreSelf},
		{Account: "j.doe", Kind: core.InactiveKindApp, Profile: "chat", State: core.InactiveSoon, Date: &soon, Restore: core.RestoreAdmin},
	}}
}

// TestInactivity_List: the list shows the accounts and accesses locked
// for inactivity or that lose access soon, by kind and by state, to every
// role; an address the page never links is refused (SPEC §34.3).
func TestInactivity_List(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.role = core.RoleViewer
	e.core.set(func(f *fakeCore) { f.inactive = sampleInactive() })
	e.signIn()
	cases := []struct {
		name     string
		path     string
		status   int
		kind     string
		accounts []string
		absent   []string
	}{
		{"all", pathInactivity, http.StatusOK, "", []string{"o.koval", "m.bondar", "j.doe"}, nil},
		{"locked", pathInactivity + "?state=inactive_locked", http.StatusOK, "", []string{"o.koval", "m.bondar"}, []string{"j.doe"}},
		{"soon", pathInactivity + "?state=inactive_soon", http.StatusOK, "", []string{"j.doe"}, []string{"o.koval", "m.bondar"}},
		{"accounts", pathInactivity + "?kind=account", http.StatusOK, core.InactiveKindAccount, []string{"o.koval"}, []string{"m.bondar", "j.doe"}},
		{"apps locked", pathInactivity + "?kind=app&state=inactive_locked", http.StatusOK, core.InactiveKindApp, []string{"m.bondar"}, []string{"o.koval", "j.doe"}},
		{"unknown kind", pathInactivity + "?kind=main", http.StatusNotFound, "", nil, nil},
		{"unknown state", pathInactivity + "?state=locked", http.StatusNotFound, "", nil, nil},
	}
	for _, tc := range cases {
		r := e.get(tc.path)
		if r.Code != tc.status {
			t.Errorf("%s: %d", tc.name, r.Code)
			continue
		}
		if tc.status != http.StatusOK {
			continue
		}
		webtest.CheckNoInline(t, tc.name, r.body)
		if q := e.core.inactiveQuery; q.Kind != tc.kind || q.Account != "" || q.Within != nil {
			t.Errorf("%s: the core was asked %+v", tc.name, q)
		}
		for _, a := range tc.accounts {
			if !strings.Contains(r.body, `<td class="mono">`+a+`</td>`) {
				t.Errorf("%s: %s is not listed", tc.name, a)
			}
		}
		for _, a := range tc.absent {
			if strings.Contains(r.body, `<td class="mono">`+a+`</td>`) {
				t.Errorf("%s: %s is listed", tc.name, a)
			}
		}
	}

	// Every row names the account or the application by its title, the
	// state and the date, and opens the card of the person.
	r := e.get(pathInactivity)
	e.has(r, "inactive.title", "inactive.lead", "inactive.what.account", "inactive.state.locked", "inactive.state.soon")
	for _, want := range []string{`<td>Wiki</td>`, `<time datetime="2026-12-01T09:00:00Z">`, `href="` + template.HTMLEscapeString(cardHref("j.doe")) + `"`,
		`href="/users/inactivity" aria-current="true"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the list lacks %s", want)
		}
	}
	// The counts of the filters are of the kind chosen.
	r = e.get(pathInactivity + "?kind=app")
	for _, s := range []struct{ key, n string }{{"inactive.filter.all", "2"}, {"inactive.filter.soon", "1"}, {"inactive.filter.locked", "1"}} {
		if !strings.Contains(r.body, template.HTMLEscapeString(e.text("users.filter.count", "name", e.text(s.key), "n", s.n))) {
			t.Errorf("the filter %s does not count %s", s.key, s.n)
		}
	}
	if !strings.Contains(r.body, `href="/users/inactivity?kind=app&amp;state=inactive_locked"`) {
		t.Error("a filter of the state drops the kind")
	}
	// The users page leads to the list.
	if r := e.get(pathUsers); !strings.Contains(r.body, `href="/users/inactivity"`) {
		t.Error("the users page does not lead to the list")
	}
}

// TestInactivity_Empty: an empty list says why, and only the role admin
// is led to the settings when no rule is in force; without own passwords
// the page and its link do not exist.
func TestInactivity_Empty(t *testing.T) {
	cases := []struct {
		name     string
		role     string
		list     core.InactivityList
		path     string
		key      string
		settings bool
	}{
		{"nothing", core.RoleViewer, core.InactivityList{On: true}, pathInactivity, "inactive.none", false},
		{"none soon", core.RoleViewer, core.InactivityList{On: true}, pathInactivity + "?state=inactive_soon", "inactive.none_soon", false},
		{"none locked", core.RoleViewer, core.InactivityList{}, pathInactivity + "?state=inactive_locked", "inactive.none_locked", false},
		{"no rule, admin", core.RoleAdmin, core.InactivityList{}, pathInactivity, "inactive.none_off", true},
		{"no rule, operator", core.RoleOperator, core.InactivityList{}, pathInactivity, "inactive.none_off", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.core.role = tc.role
			e.core.set(func(f *fakeCore) { f.inactive = tc.list })
			e.signIn()
			r := e.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("%d", r.Code)
			}
			e.has(r, tc.key)
			if strings.Contains(r.body, "<table") {
				t.Error("an empty list has a table")
			}
			if got := strings.Contains(r.body, `href="/settings#s-inactive_lock_after"`); got != tc.settings {
				t.Errorf("link to the settings: %v", got)
			}
		})
	}
	t.Run("proxy", func(t *testing.T) {
		e := newEnv(t)
		e.core.mode = core.ModeProxy
		e.signIn()
		if r := e.get(pathInactivity); r.Code != http.StatusNotFound {
			t.Errorf("%d", r.Code)
		}
		if r := e.get(pathUsers); strings.Contains(r.body, `href="/users/inactivity"`) {
			t.Error("the users page leads to a list that does not exist")
		}
		if r := e.act(pathRestoreAccess, url.Values{"account": {dnKoval}}); r.Code != http.StatusNotFound {
			t.Errorf("restore without own passwords: %d", r.Code)
		}
	})
}

// withInactiveCard locks the sample account for inactivity, its access
// to chat as well, and lists the access to mail that ends soon.
func withInactiveCard(e *env, panelRole string) {
	soon, gone := day(12, 20, 9, 0), day(12, 1, 9, 0)
	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.PanelRole = panelRole
		c.Inactivity = []core.InactiveEntry{
			{Account: "o.koval", Kind: core.InactiveKindAccount, State: core.InactiveLocked, Date: &gone},
			{Account: "o.koval", Kind: core.InactiveKindApp, Profile: "chat", State: core.InactiveLocked, Date: &gone, Restore: core.RestoreSelf},
			{Account: "o.koval", Kind: core.InactiveKindApp, Profile: "mail", State: core.InactiveSoon, Date: &soon, Restore: core.RestoreAdmin},
		}
		f.cards[dnKoval] = c
	})
}

// TestInactivity_Card: the card shows each lock for inactivity to every
// role; operator and admin are offered to give a locked access back, an
// operator not the whole account with a role in the console (SPEC §34.4).
func TestInactivity_Card(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory (CLAUDE.md, lessons)
	cases := []struct {
		name, role, panelRole string
		account, app          bool
		adminOnly             bool
	}{
		{"viewer", core.RoleViewer, "", false, false, false},
		{"operator", core.RoleOperator, "", true, true, false},
		{"operator, an admin panel role", core.RoleOperator, core.RoleViewer, false, true, true},
		{"admin, an admin panel role", core.RoleAdmin, core.RoleViewer, true, true, false},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			t.Run(lang+" "+tc.name, func(t *testing.T) {
				e := actionEnv(t, tc.role)
				e.lang = langHeader[lang]
				withInactiveCard(e, tc.panelRole)
				r := e.get(cardHref(dnKoval))
				if r.Code != http.StatusOK {
					t.Fatalf("%d", r.Code)
				}
				webtest.CheckNoInline(t, tc.name, r.body)
				e.has(r, "user.inactive.title", "user.inactive.note", "user.inactive.self", "inactive.state.locked", "inactive.state.soon")
				if !strings.Contains(r.body, template.HTMLEscapeString(e.text("user.inactive.app", "app", "mail"))) {
					t.Error("the coming lock of mail is not shown")
				}
				label := func(what string) string {
					return `aria-label="` + template.HTMLEscapeString(e.text("user.inactive.restore_label", "what", what)) + `"`
				}
				if got := strings.Contains(r.body, label(e.text("inactive.what.account"))); got != tc.account {
					t.Errorf("the whole account offered: %v", got)
				}
				if got := strings.Contains(r.body, label(e.text("user.inactive.app", "app", "chat"))); got != tc.app {
					t.Errorf("chat offered: %v", got)
				}
				if strings.Contains(r.body, label(e.text("user.inactive.app", "app", "mail"))) {
					t.Error("an access that is not locked is offered")
				}
				if got := strings.Contains(r.body, template.HTMLEscapeString(e.text("user.inactive.admin_only"))); got != tc.adminOnly {
					t.Errorf("the note of the administrator: %v", got)
				}
			})
		}
	}
}

// TestInactivity_Restore: giving access back asks the core with the
// account and the application, leads back to the card and says it there;
// an operator gives back a whole account with a role in the console
// never; an access given back meanwhile leads back with the notice of a
// change; a value the page never sends is refused before the core.
func TestInactivity_Restore(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory (CLAUDE.md, lessons)
	back := cardHref(dnKoval) + "&notice=access-restored"
	for _, tc := range []struct {
		name, role, panelRole string
		form                  url.Values
		code                  int
		call                  string
		notice                string
	}{
		{"account", core.RoleOperator, "", url.Values{"account": {dnKoval}}, http.StatusSeeOther, "restore-access " + dnKoval, back},
		{"app", core.RoleOperator, "", url.Values{"account": {dnKoval}, "profile": {"chat"}}, http.StatusSeeOther, "restore-access " + dnKoval + " chat", back},
		{"admin, an admin panel role", core.RoleAdmin, core.RoleViewer, url.Values{"account": {dnKoval}}, http.StatusSeeOther, "restore-access " + dnKoval, back},
		{"operator, an admin panel role", core.RoleOperator, core.RoleViewer, url.Values{"account": {dnKoval}}, http.StatusForbidden, "", ""},
		{"not locked", core.RoleOperator, "", url.Values{"account": {dnKoval}, "profile": {"mail"}}, http.StatusSeeOther, "restore-access " + dnKoval + " mail",
			cardHref(dnKoval) + "&notice=changed"},
		{"no account", core.RoleOperator, "", url.Values{"profile": {"chat"}}, http.StatusBadRequest, "", ""},
		{"long profile", core.RoleOperator, "", url.Values{"account": {dnKoval}, "profile": {strings.Repeat("a", 129)}}, http.StatusBadRequest, "", ""},
		{"viewer", core.RoleViewer, "", url.Values{"account": {dnKoval}}, http.StatusForbidden, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := actionEnv(t, tc.role)
			withInactiveCard(e, tc.panelRole)
			r := e.act(pathRestoreAccess, clone(tc.form))
			if r.Code != tc.code {
				t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
			}
			if tc.code != http.StatusSeeOther {
				return
			}
			if r.Header().Get("Location") != tc.notice || e.core.called(tc.call) != 1 {
				t.Fatalf("%q; calls %v", r.Header().Get("Location"), e.core.calls)
			}
			if tc.notice == back {
				e.has(e.get(back), "done.access_restored")
			}
		})
	}
	// A sensitive action: without a fresh 2FA check the page asks for a code
	// first and the core is not asked.
	e := actionEnv(t, core.RoleOperator)
	withInactiveCard(e, "")
	e.core.set(func(f *fakeCore) { f.stale = true })
	r := e.act(pathRestoreAccess, url.Values{"account": {dnKoval}})
	if e.core.called("restore-access "+dnKoval) != 0 || r.Code == http.StatusSeeOther && r.Header().Get("Location") == cardHref(dnKoval)+"&notice=access-restored" {
		t.Fatalf("restored without a fresh code: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestInactivity_Overview: the tile of the overview counts the coming
// locks and the locks and leads to the list of each; it is not shown
// while no rule is in force and nothing is locked.
func TestInactivity_Overview(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.overview.Inactivity = &core.OverviewInactive{Soon: 3, Locked: 2} })
	e.signIn()
	r := e.get(pathHome)
	e.has(r, "overview.inactive.title")
	for _, want := range []string{template.HTMLEscapeString(e.text("overview.inactive.soon", "n", "3")), template.HTMLEscapeString(e.text("overview.inactive.locked", "n", "2")),
		`href="/users/inactivity?state=inactive_soon"`, `href="/users/inactivity?state=inactive_locked"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the tile lacks %s", want)
		}
	}
	e.core.set(func(f *fakeCore) { f.overview.Inactivity = nil })
	if r := e.get(pathHome); strings.Contains(r.body, template.HTMLEscapeString(e.text("overview.inactive.title"))) {
		t.Error("a tile without a rule")
	}
}

// inactiveSettings is the lock for inactivity of the settings: a limit
// of whole accounts of 180 days in the file, a warning of 14 days.
func inactiveSettings() core.InactivitySettings {
	return core.InactivitySettings{ConfiguredAccountS: 180 * daySeconds, AccountS: 180 * daySeconds, ConfiguredWarningS: 14 * daySeconds, WarningS: 14 * daySeconds,
		MinS: daySeconds, MaxS: 3650 * daySeconds, MinWarningS: daySeconds, MaxWarningS: 90 * daySeconds}
}

// inactiveValues is the form of the settings with the fields of the lock
// for inactivity.
func inactiveValues(account, app, warning string) url.Values {
	v := settingsValues()
	v.Set(fieldInactiveAccount, account)
	v.Set(fieldInactiveApp, app)
	v.Set(fieldInactiveWarning, warning)
	return v
}

// TestInactivity_Settings: the limits and the warning are fields of the
// group policy in days, 0 for off; only changed values are stored,
// values out of bounds never reach the core and a value the core refuses
// marks its field (SPEC §34.5).
func TestInactivity_Settings(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(pathSettings)
	e.hasNot(r, "settings.inactive_lock_after.label")
	e.core.set(func(f *fakeCore) { f.settings.Policy.Inactivity = inactiveSettings() })
	r = e.get(pathSettings)
	webtest.CheckNoInline(t, "settings", r.body)
	for _, want := range []string{
		`name="inactive_lock_after" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="180"`,
		`name="app_inactive_after" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="0"`,
		`name="inactive_warning" type="number" inputmode="numeric" min="0" max="90" step="1" required value="14"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.has(r, "settings.inactive_lock_after.label", "settings.app_inactive_after.label", "settings.inactive_warning.label", "settings.inactive_warning.hint")

	cases := []struct {
		name                  string
		form                  url.Values
		account, app, warning *int64
	}{
		{"nothing changed", inactiveValues("180", "0", "14"), nil, nil, nil},
		{"applications", inactiveValues("180", "90", "14"), nil, ptr(90 * daySeconds), nil},
		{"accounts off, no warning", inactiveValues("0", "0", "0"), ptr(int64(0)), nil, ptr(int64(0))},
	}
	eq := func(a, b *int64) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
	for _, tc := range cases {
		r := e.act(pathSettings, tc.form)
		if r.Code != http.StatusSeeOther {
			t.Errorf("%s: %d", tc.name, r.Code)
			continue
		}
		o := e.core.put.Policy
		if o == nil {
			o = &core.PolicyOverride{}
		}
		if !eq(o.InactiveLockAfter, tc.account) || !eq(o.AppInactiveAfter, tc.app) || !eq(o.InactiveWarning, tc.warning) {
			t.Errorf("%s: stored %v %v %v", tc.name, o.InactiveLockAfter, o.AppInactiveAfter, o.InactiveWarning)
		}
	}

	// Out of bounds: the field is marked and the core is not asked.
	before := e.core.called("settings-put")
	for _, form := range []url.Values{inactiveValues("3651", "0", "14"), inactiveValues("180", "-1", "14"), inactiveValues("180", "0", "91"), inactiveValues("x", "0", "14")} {
		r := e.act(pathSettings, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `class="field-error"`) {
			t.Errorf("%v: %d", form, r.Code)
		}
	}
	if n := e.core.called("settings-put"); n != before {
		t.Errorf("refused values reached the core %d times", n-before)
	}

	// A warning the core refuses marks its field; the text of the core is
	// not shown.
	e.core.failWith("settings-put", &core.Error{Status: http.StatusBadRequest, Code: "bad_request",
		Message: "vault.policy.inactive_warning: must be shorter than 2160h"})
	r = e.act(pathSettings, inactiveValues("180", "0", "90"))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `<span class="field-error" id="s-inactive_warning-error">`) ||
		strings.Contains(r.body, `id="s-inactive_lock_after-error"`) || strings.Contains(r.body, "2160h") {
		t.Errorf("a warning the core refused: %d", r.Code)
	}
}

// inactiveAppEnv is the console with wiki under the lock for
// inactivity of the file: 90 days, the general warning, given back by
// the person.
func inactiveAppEnv(t *testing.T) *env {
	t.Helper()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.con.inactive = map[string]core.AppValues{"wiki": {InactiveAfter: ptr("2160h"), InactiveWarning: ptr(""), InactiveRestore: ptr(core.RestoreSelf)}}
	})
	return e
}

// wikiInactive is the change form of wiki with the lock for inactivity.
func wikiInactive(after, warning, restore string) url.Values {
	return url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {"CN=wiki-users,OU=Groups,DC=example,DC=org"}, "second_factor": {"1"},
		fPlace: {"own"}, fInactiveAfter: {after}, fInactiveWarning: {warning}, fInactiveRestore: {restore}}
}

// TestAppEdit_Inactivity: the change form of an application under the
// lock for inactivity sets the days without a sign-in, the warning and
// who gives the access back; an empty field takes the general value, 0
// turns it off, and each returns to the file (SPEC §34.5).
func TestAppEdit_Inactivity(t *testing.T) {
	t.Parallel()
	e := inactiveAppEnv(t)
	e.has(e.get(appHref("wiki")), "capp.card.file_inactive")
	r := e.get(pathAppEdit + "?name=wiki")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "edit", r.body)
	e.has(r, "capp.edit.inactive_part", "capp.field.inactive_after", "capp.field.inactive_warning", "capp.field.inactive_restore",
		"capp.restore.self", "capp.restore.admin")
	e.hasNot(r, "capp.reset")
	for _, want := range []string{`name="inactive_after" type="number" inputmode="numeric" min="0" max="3650" step="1" value="90"`,
		`name="inactive_warning" type="number" inputmode="numeric" min="0" max="90" step="1" value=""`, `<option value="self" selected>`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.hasNot(e.get(pathAppEdit+"?name=chat"), "capp.edit.inactive_part")

	cases := []struct {
		name   string
		form   url.Values
		status int
		want   core.AppValues
	}{
		{"as in the file", wikiInactive("90", "", "self"), http.StatusSeeOther, core.AppValues{}},
		{"changed", wikiInactive("30", "7", "admin"), http.StatusSeeOther,
			core.AppValues{InactiveAfter: ptr("720h"), InactiveWarning: ptr("168h"), InactiveRestore: ptr(core.RestoreAdmin)}},
		{"off", wikiInactive("0", "0", "self"), http.StatusSeeOther, core.AppValues{InactiveAfter: ptr("off"), InactiveWarning: ptr("off")}},
		{"general value", wikiInactive("", "", "self"), http.StatusSeeOther, core.AppValues{InactiveAfter: ptr("")}},
		{"unknown restore", wikiInactive("90", "", "user"), http.StatusBadRequest, core.AppValues{}},
		{"too long", wikiInactive("3651", "", "self"), http.StatusUnprocessableEntity, core.AppValues{}},
		{"warning too long", wikiInactive("90", "91", "self"), http.StatusUnprocessableEntity, core.AppValues{}},
		{"not a number", wikiInactive("a month", "", "self"), http.StatusUnprocessableEntity, core.AppValues{}},
	}
	for _, tc := range cases {
		e.core.set(func(f *fakeCore) { delete(f.con.edits, "wiki") })
		r := e.act(pathAppEdit, tc.form)
		if r.Code != tc.status {
			t.Errorf("%s: %d", tc.name, r.Code)
			continue
		}
		got := e.core.con.edits["wiki"]
		if !sameInactive(got, tc.want) {
			t.Errorf("%s: kept %+v", tc.name, got)
		}
		if tc.status == http.StatusUnprocessableEntity {
			if !strings.Contains(r.body, `class="field-error" id="inactive_`) || !strings.Contains(r.body, `value="`+template.HTMLEscapeString(tc.form.Get(fInactiveAfter))+`"`) {
				t.Errorf("%s: the field is not marked with what was typed", tc.name)
			}
		}
	}

	// Values set here are named with those of the file and return to
	// them one by one.
	e.act(pathAppEdit, wikiInactive("30", "7", "admin"))
	r = e.get(pathAppEdit + "?name=wiki")
	e.has(r, "capp.reset")
	if !strings.Contains(r.body, template.HTMLEscapeString(e.text("capp.set_here", "value", e.text("capp.inactive.general")))) {
		t.Error("the general value of the file is not named")
	}
	resets := []struct {
		field string
		check func(core.AppValues) bool
	}{
		{fInactiveAfter, func(v core.AppValues) bool { return v.InactiveAfter == nil && v.InactiveWarning != nil }},
		{fInactiveWarning, func(v core.AppValues) bool { return v.InactiveWarning == nil && v.InactiveRestore != nil }},
		{fInactiveRestore, func(v core.AppValues) bool { return v.InactiveRestore == nil }},
	}
	form := wikiInactive("30", "7", "admin")
	for _, rs := range resets {
		form.Set("reset", rs.field)
		if r := e.act(pathAppEdit, form); r.Code != http.StatusSeeOther || !rs.check(e.core.con.edits["wiki"]) {
			t.Errorf("reset %s: %d %+v", rs.field, r.Code, e.core.con.edits["wiki"])
		}
		switch rs.field {
		case fInactiveAfter:
			form.Set(fInactiveAfter, "90")
		case fInactiveWarning:
			form.Set(fInactiveWarning, "")
		}
	}
	// Even a broken value returns to the file with its reset.
	form = wikiInactive("oops", "", "self")
	form.Set("reset", fInactiveAfter)
	if r := e.act(pathAppEdit, form); r.Code != http.StatusSeeOther {
		t.Errorf("reset of a broken value: %d", r.Code)
	}
}

// sameInactive compares the lock for inactivity of two sets of values.
func sameInactive(a, b core.AppValues) bool {
	str := func(x, y *string) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	return sameValues(a, b) && str(a.InactiveAfter, b.InactiveAfter) && str(a.InactiveWarning, b.InactiveWarning) && str(a.InactiveRestore, b.InactiveRestore)
}

// TestInactivity_Users: the users page offers the filter of the lock for
// inactivity only while it counts someone or is chosen, and marks an
// account locked for inactivity; the people of an application show an
// access taken away, and its page leads to them (SPEC §34.3, §34.5).
func TestInactivity_Users(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.users.Counts[core.FilterInactive] = 0 })
	e.signIn()
	pill := template.HTMLEscapeString(e.text("users.filter.inactive"))
	if r := e.get(pathUsers); strings.Contains(r.body, pill) {
		t.Error("an empty filter of the lock is offered")
	}
	if r := e.get(pathUsers + "?filter=inactive"); r.Code != http.StatusOK || !strings.Contains(r.body, pill) {
		t.Errorf("the chosen filter is not shown: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) {
		f.users.Counts[core.FilterInactive] = 1
		f.users.Users[0].InactiveAccount = true
	})
	r := e.get(pathUsers)
	if !strings.Contains(r.body, pill) || !strings.Contains(r.body, template.HTMLEscapeString(e.text("users.access.inactive"))) {
		t.Error("the filter or the mark of the lock is missing")
	}
	if !strings.Contains(r.body, `href="/users?filter=inactive"`) {
		t.Error("the filter has no address")
	}

	// The people of an application: an access taken away for inactivity.
	e.core.set(func(f *fakeCore) {
		f.users.Users[0].InactiveAccount = false
		f.users.Users[0].InactiveApps = []string{"chat"}
	})
	r = e.get(pathUsers + "?app=chat")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	if !strings.Contains(r.body, template.HTMLEscapeString(e.text("users.access.inactive_app"))) {
		t.Error("the access taken away is not marked")
	}

	// The page of an application leads to its people without access for
	// inactivity while there are any.
	link := `href="/users?app=wiki&amp;filter=inactive"`
	e.core.set(func(f *fakeCore) { appsMockupState(f); f.users.Counts[core.FilterInactive] = 2 })
	r = e.get(appHref("wiki"))
	if r.Code != http.StatusOK || !strings.Contains(r.body, link) || !strings.Contains(r.body, template.HTMLEscapeString(e.text("apps.people.inactive", "n", "2"))) {
		t.Errorf("the page of the application has no link to its people locked for inactivity: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) { f.users.Counts[core.FilterInactive] = 0 })
	if r := e.get(appHref("wiki")); strings.Contains(r.body, link) {
		t.Error("a link to nobody locked for inactivity")
	}

	// Without own passwords there is no such filter.
	e.core.set(func(f *fakeCore) { f.mode = core.ModeProxy })
	if r := e.get(pathUsers + "?filter=inactive"); r.Code != http.StatusNotFound {
		t.Errorf("the filter in proxy: %d", r.Code)
	}
}
