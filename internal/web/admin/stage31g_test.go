package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// The permissions of the console in its pages (SPEC §32.11, TESTING 233).

// consoleEnv is a signed-in panel of the role whose file lets the
// console create applications, with helpdesk created.
func consoleEnv(t *testing.T, role string) *env {
	t.Helper()
	e := newEnv(t)
	e.core.role = role
	e.core.set(func(f *fakeCore) {
		appsMockupState(f)
		withHelpdesk(f)
	})
	e.signIn()
	return e
}

// newAppForm is a valid form of a new application.
func newAppForm() url.Values {
	return url.Values{"name": {"tickets"}, "title": {"Tickets"}, "listen": {":6641"}, "base": {"OU=Staff,DC=example,DC=org"},
		"attrs": {"uid, mail"}, "bind_dn": {"cn=tickets-reader,ou=services,dc=example,dc=org"}, "data_location": {"own"}}
}

// consoleForms are the forms of the applications of the console, with
// the call each makes.
var consoleForms = []struct {
	path string
	form url.Values
	call string
}{
	{pathAppNew, newAppForm(), "app-create tickets"},
	{pathAppEdit, url.Values{"name": {"helpdesk"}, "title": {"Help desk 2"}, "listen": {":6640"}, "base": {"OU=Staff,DC=example,DC=org"},
		"attrs": {"uid"}, "bind_dn": {"cn=helpdesk-reader,ou=services,dc=example,dc=org"}, "data_location": {"own"}}, "app-update helpdesk"},
	{pathAppEdit, url.Values{"name": {"wiki"}, "title": {"Wiki 2"}, "group": {"CN=wiki-users,OU=Groups,DC=example,DC=org"}, "data_location": {"own"}}, "app-edit wiki"},
	{pathAppPassword, url.Values{"name": {"helpdesk"}, "confirm": {"1"}}, "app-password helpdesk"},
	{pathAppDelete, url.Values{"name": {"helpdesk"}, "confirm": {"1"}}, "app-delete helpdesk"},
}

// TestConsoleApps_Guarded: every form asks for the session, its token,
// the role admin and a recent 2FA code; the code page carries the values
// on, and the call is made once.
func TestConsoleApps_Guarded(t *testing.T) {
	for _, a := range consoleForms {
		t.Run(a.path+" "+a.call, func(t *testing.T) {
			// No token of the session: refused, the core is not asked.
			e := consoleEnv(t, core.RoleAdmin)
			form := clone(a.form)
			form.Set("csrf", "wrong")
			if r := e.act(a.path, form); r.Code != http.StatusForbidden || e.core.called(a.call) != 0 {
				t.Errorf("a wrong token: %d; calls %v", r.Code, e.core.calls)
			}

			// Another role: refused before the core.
			for _, role := range []string{core.RoleViewer, core.RoleOperator} {
				e := consoleEnv(t, role)
				if r := e.act(a.path, clone(a.form)); r.Code != http.StatusForbidden || e.core.called(a.call) != 0 {
					t.Errorf("%s: %d; calls %v", role, r.Code, e.core.calls)
				}
			}

			// A 2FA check too old: the page of the code, then the call.
			e = consoleEnv(t, core.RoleAdmin)
			e.core.set(func(f *fakeCore) { f.stale = true })
			r := e.act(a.path, clone(a.form))
			if r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) {
				t.Fatalf("not the page of the code: %d", r.Code)
			}
			fields := stepUpFields(t, r.body)
			fields.Set("otp", testCode)
			r = e.act(a.path, fields)
			if (r.Code != http.StatusOK && r.Code != http.StatusSeeOther) || e.core.called(a.call) != 1 {
				t.Errorf("after the code: %d; calls %v", r.Code, e.core.calls)
			}
		})
	}
}

// TestConsoleApps_Create: the values are checked before the core is
// asked; a refusal of the core names its field; the password is shown
// once, on a page that is not kept.
func TestConsoleApps_Create(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	r := e.get(pathApps)
	e.has(r, "capp.list.create")
	r = e.get(pathAppNew)
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "new app", r.body)
	// helpdesk takes :6640: only :6641 is offered.
	if strings.Contains(r.body, `value=":6640"`) || !strings.Contains(r.body, `<option value=":6641" selected>`) {
		t.Error("the form offers a taken address, or not the free one")
	}

	for _, tc := range []struct {
		name, field, value, key string
	}{
		{"empty name", "name", "", "capp.error.name"},
		{"capital letters", "name", "Tickets", "capp.error.name"},
		{"too long", "name", strings.Repeat("a", 33), "capp.error.name"},
		{"no title", "title", " ", "capp.error.title"},
		{"another port", "listen", ":6640", "capp.error.listen"},
		{"no subtree", "base", "", "capp.error.base"},
		{"every field", "attrs", "uid, *", "capp.error.attrs"},
		{"no fields", "attrs", " , ", "capp.error.attrs"},
		{"no DN", "bind_dn", "", "capp.error.bind_dn"},
	} {
		form := newAppForm()
		form.Set(tc.field, tc.value)
		r := e.act(pathAppNew, form)
		if r.Code != http.StatusUnprocessableEntity || e.core.called("app-create") != 0 {
			t.Errorf("%s: %d; calls %v", tc.name, r.Code, e.core.calls)
		}
		e.has(r, tc.key)
		if !strings.Contains(r.body, `id="`+tc.field+`-error"`) {
			t.Errorf("%s: the field is not marked", tc.name)
		}
	}

	// The core refuses the filter, or the values with the file.
	form := newAppForm()
	form.Set("filter", "(uid=*")
	r = e.act(pathAppNew, form)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="filter-error"`) {
		t.Errorf("a filter the core refuses: %d", r.Code)
	}
	e.has(r, "capp.error.filter")
	form = newAppForm()
	form.Set("base", "OU=Clash,DC=example,DC=org")
	r = e.act(pathAppNew, form)
	if r.Code != http.StatusUnprocessableEntity {
		t.Errorf("values refused with the file: %d", r.Code)
	}
	e.has(r, "capp.error.config")

	// Created: the password once, the page not kept.
	r = e.act(pathAppNew, newAppForm())
	if r.Code != http.StatusOK || strings.Count(r.body, testAppPassword) != 1 {
		t.Fatalf("created: %d, the password shown %d times", r.Code, strings.Count(r.body, testAppPassword))
	}
	if cc := r.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("the page of the password is kept: %q", cc)
	}
	webtest.CheckNoInline(t, "password", r.body)
	e.has(r, "capp.password.once")
	if strings.Contains(e.get(appHref("tickets")).body, testAppPassword) {
		t.Error("the page of the application shows the password")
	}

	// Sent twice: its address is taken now; on another free address the
	// core refuses the name. No password is shown again.
	r = e.act(pathAppNew, newAppForm())
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="listen-error"`) || strings.Contains(r.body, testAppPassword) {
		t.Errorf("sent twice: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) { f.con.listen = append(f.con.listen, ":6642") })
	form = newAppForm()
	form.Set("listen", ":6642")
	before := e.core.called("app-create tickets")
	r = e.act(pathAppNew, form)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("app-create tickets") != before+1 {
		t.Errorf("a taken name: %d; calls %v", r.Code, e.core.calls)
	}
	if !strings.Contains(r.body, `id="name-error"`) || strings.Contains(r.body, testAppPassword) {
		t.Error("a taken name is not marked, or the password is shown again")
	}
	e.has(r, "capp.error.name_taken")
}

// TestConsoleApps_NotAllowed: without console_apps the console only
// shows: no button, the form is not served and the core is not asked.
func TestConsoleApps_NotAllowed(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.con.info.Apps = false })
	r := e.get(pathApps)
	e.hasNot(r, "capp.list.create")
	e.has(r, "capp.changes.read_only")
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var r resp
		if method == http.MethodGet {
			r = e.get(pathAppNew)
		} else {
			r = e.act(pathAppNew, newAppForm())
		}
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathApps+"?notice=not-allowed" {
			t.Errorf("%s: %d %q", method, r.Code, r.Header().Get("Location"))
		}
	}
	if e.core.called("app-create") != 0 {
		t.Errorf("the core was asked: %v", e.core.calls)
	}
	e.has(e.get(pathApps+"?notice=not-allowed"), "done.not_allowed")

	// The page of helpdesk keeps the export and says why it cannot be
	// changed; the change form leads back.
	r = e.get(appHref("helpdesk"))
	e.has(r, "capp.card.export")
	e.hasNot(r, "capp.card.reissue", "capp.card.delete")
	if strings.Contains(r.body, `href="`+pathAppEdit) {
		t.Error("the page of a locked application leads to its change form")
	}
	if r := e.get(pathAppEdit + "?name=helpdesk"); r.Code != http.StatusSeeOther {
		t.Errorf("the change form of a locked application: %d", r.Code)
	}
}

// TestConsoleApps_FileApp: an application of the file changes only
// where its console key allows; a password of the file is never
// reissued.
func TestConsoleApps_FileApp(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)

	// crm: console = "edit" is not set.
	r := e.get(appHref("crm"))
	e.hasNot(r, "capp.card.title", "capp.card.reissue")
	if r := e.get(pathAppEdit + "?name=crm"); r.Code != http.StatusSeeOther || r.Header().Get("Location") != appHref("crm")+"&notice=not-allowed" {
		t.Errorf("the change form of crm: %d %q", r.Code, r.Header().Get("Location"))
	}

	// wiki: the title, the group and the code; no reissue.
	r = e.get(appHref("wiki"))
	e.has(r, "capp.card.title", "capp.card.edit")
	e.hasNot(r, "capp.card.reissue", "capp.card.delete")
	r = e.get(pathAppEdit + "?name=wiki")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "edit", r.body)
	e.has(r, "capp.edit.secret_in_file", "capp.field.second")
	e.hasNot(r, "capp.reset")

	group := "CN=wiki-editors,OU=Groups,DC=example,DC=org"
	r = e.act(pathAppEdit, url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {group}, "second_factor": {"1"}, "data_location": {"own"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != appHref("wiki")+"&notice=app-saved" {
		t.Fatalf("saved: %d %q", r.Code, r.Header().Get("Location"))
	}
	if got := e.core.con.edits["wiki"]; got.Group == nil || *got.Group != group || got.Title != nil || got.SecondFactor != nil {
		t.Errorf("kept %+v", got)
	}
	r = e.get(pathAppEdit + "?name=wiki")
	e.has(r, "capp.reset")
	if !strings.Contains(r.body, e.text("capp.set_here", "value", "CN=wiki-users,OU=Groups,DC=example,DC=org")) {
		t.Error("the value of the file is not named")
	}

	// Back to the file.
	r = e.act(pathAppEdit, url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {group}, "second_factor": {"1"}, "data_location": {"own"}, "reset": {"group"}})
	if r.Code != http.StatusSeeOther {
		t.Fatalf("reset: %d", r.Code)
	}
	if _, ok := e.core.con.edits["wiki"]; ok {
		t.Error("the value of the file is kept as a change")
	}
	if r := e.act(pathAppEdit, url.Values{"name": {"wiki"}, "title": {"Wiki"}, "reset": {"listen"}}); r.Code != http.StatusBadRequest {
		t.Errorf("an unknown reset: %d", r.Code)
	}

	// Refused values: an empty group before the core, a group the core
	// refuses after.
	r = e.act(pathAppEdit, url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {""}})
	if r.Code != http.StatusUnprocessableEntity || e.core.called("app-edit") != 2 {
		t.Errorf("an empty group: %d; calls %v", r.Code, e.core.calls)
	}
	r = e.act(pathAppEdit, url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {"CN=bad"}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="group-error"`) {
		t.Errorf("a group the core refuses: %d", r.Code)
	}

	// A password set in the file: the core refuses, the page says the
	// state changed; nothing is shown.
	r = e.act(pathAppPassword, url.Values{"name": {"wiki"}, "confirm": {"1"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != appHref("wiki")+"&notice=changed" {
		t.Errorf("reissue of a file password: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestConsoleApps_ReissueDeleteExport: the reissue and the deletion ask
// for the box; the export is an attachment.
func TestConsoleApps_ReissueDeleteExport(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	r := e.get(appHref("helpdesk"))
	e.has(r, "capp.card.console", "capp.card.edit", "capp.card.export", "capp.card.reissue", "capp.card.delete")
	if !strings.Contains(r.body, `name="confirm" value="1" required`) {
		t.Error("the box of the confirmation is not required")
	}
	for _, path := range []string{pathAppPassword, pathAppDelete} {
		r := e.act(path, url.Values{"name": {"helpdesk"}})
		if r.Code != http.StatusSeeOther || !strings.HasSuffix(r.Header().Get("Location"), "notice=confirm-needed") {
			t.Errorf("%s without the box: %d %q", path, r.Code, r.Header().Get("Location"))
		}
	}
	if e.core.called("app-password") != 0 || e.core.called("app-delete") != 0 {
		t.Fatalf("the core was asked: %v", e.core.calls)
	}

	r = e.act(pathAppPassword, url.Values{"name": {"helpdesk"}, "confirm": {"1"}})
	if r.Code != http.StatusOK || strings.Count(r.body, testAppPassword) != 1 {
		t.Errorf("reissue: %d", r.Code)
	}
	e.has(r, "capp.password.once")

	r = e.get(pathAppExport + "?name=helpdesk")
	if r.Code != http.StatusOK || r.Header().Get("Content-Disposition") != `attachment; filename="helpdesk.toml"` ||
		r.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(r.body, "[profile.helpdesk]") {
		t.Errorf("export: %d %v", r.Code, r.Header())
	}
	if r := e.get(pathAppExport + "?name=wiki"); r.Code != http.StatusNotFound {
		t.Errorf("export of a file application: %d", r.Code)
	}

	r = e.act(pathAppDelete, url.Values{"name": {"helpdesk"}, "confirm": {"1"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathApps+"?notice=app-deleted" {
		t.Fatalf("delete: %d %q", r.Code, r.Header().Get("Location"))
	}
	// Sent twice: the page says the state changed.
	r = e.act(pathAppDelete, url.Values{"name": {"helpdesk"}, "confirm": {"1"}})
	if r.Code != http.StatusSeeOther || !strings.HasSuffix(r.Header().Get("Location"), "notice=changed") {
		t.Errorf("deleted twice: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestPinnedNotice: the values that do not apply are listed on every page
// with the key of the file; an administrator closes the list.
func TestPinnedNotice(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	inFile, stored := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	e.core.set(func(f *fakeCore) {
		f.con.info.Notice = &core.ConsoleNotice{Fingerprint: "abc123", Items: []core.Unapplied{
			{Kind: core.UnappliedTwice, Origin: core.OriginFile, Keys: []string{"vault.policy.min_length", "web.portal.org_name"}},
			{Kind: core.UnappliedTwice, Origin: core.OriginEnvironment, Keys: []string{"vault.link.ttl"}},
			{Kind: core.UnappliedTransition, Profile: "chat", Origin: core.OriginFile, File: &inFile, Stored: &stored},
			{Kind: core.UnappliedEdit, Profile: "crm", Key: "[web.admin] console_read_only = true", ReadOnly: true},
			{Kind: core.UnappliedAppListen, Profile: "helpdesk", Key: "[web.admin] console_listen", Value: `":6650"`},
			{Kind: core.UnappliedUnknown, Keys: []string{"upstream.ad.id_attribute"}, Value: "aldapctl console reset upstream.ad.id_attribute"},
			{Kind: "future", Detail: "x"},
		}}
	})
	for _, path := range []string{pathHome + "?notice=saved", pathApps, pathSettings, appHref("wiki") + "&notice=saved"} {
		r := e.get(path)
		e.has(r, "console.pinned.title", "console.pinned.close", "console.pinned.reset")
		for _, want := range []string{`<code>vault.policy.min_length, web.portal.org_name</code>`, `<code>vault.link.ttl</code>`, `<code>crm</code>`,
			`<code>chat</code>`, "1 Feb 2027", "1 Mar 2027",
			`<code>upstream.ad.id_attribute</code>`, `<code>aldapctl console reset upstream.ad.id_attribute</code>`,
			`<code>[web.admin] console_read_only = true</code>`, `<code>&#34;:6650&#34;</code>`, `name="fingerprint" value="abc123"`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s lacks %s", path, want)
			}
		}
		if !strings.Contains(r.body, e.text("console.pinned.invalid")) {
			t.Errorf("%s: an unknown kind is not shown", path)
		}
		webtest.CheckNoInline(t, path, r.body)
	}
	if r := e.get(appHref("wiki") + "&notice=saved"); !strings.Contains(r.body, `name="back" value="/apps/app?name=wiki"`) {
		t.Error("the form does not return to the page shown")
	}

	// Another role sees the list without the button.
	v := consoleEnv(t, core.RoleViewer)
	v.core.set(func(f *fakeCore) {
		f.con.info.Notice = &core.ConsoleNotice{Fingerprint: "abc123", Items: []core.Unapplied{{Kind: core.UnappliedApp, Profile: "helpdesk", Key: "k"}}}
	})
	r := v.get(pathHome)
	v.has(r, "console.pinned.title")
	v.hasNot(r, "console.pinned.close", "console.pinned.reset")
	for _, path := range []string{pathNoticeClose, pathNoticeReset} {
		if r := v.act(path, url.Values{"fingerprint": {"abc123"}}); r.Code != http.StatusForbidden {
			t.Errorf("%s by a viewer: %d", path, r.Code)
		}
	}

	// A list that changed meanwhile; a return address of another site.
	r = e.act(pathNoticeClose, url.Values{"fingerprint": {"old"}, "back": {"/settings"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/settings?notice=changed" {
		t.Errorf("an old list: %d %q", r.Code, r.Header().Get("Location"))
	}
	for _, back := range []string{"//evil.example.org/", "https://evil.example.org/", "/\\evil", ""} {
		r = e.act(pathNoticeClose, url.Values{"fingerprint": {"old"}, "back": {back}})
		if loc := r.Header().Get("Location"); loc != "/?notice=changed" {
			t.Errorf("back %q: %q", back, loc)
		}
	}
	if r := e.act(pathNoticeClose, url.Values{"fingerprint": {strings.Repeat("a", 65)}}); r.Code != http.StatusBadRequest {
		t.Errorf("a long fingerprint: %d", r.Code)
	}
	r = e.act(pathNoticeClose, url.Values{"fingerprint": {"abc123"}, "back": {"/apps"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/apps?notice=notice-closed" {
		t.Fatalf("closed: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.hasNot(e.get(pathHome), "console.pinned.title")

	// Nothing set in two places: no button to take it out. With it, the core
	// is asked for the set shown.
	notice := func(it core.Unapplied) {
		e.core.set(func(f *fakeCore) {
			f.con.info.Notice = &core.ConsoleNotice{Fingerprint: "def456", Items: []core.Unapplied{it}}
		})
	}
	notice(core.Unapplied{Kind: core.UnappliedApp, Profile: "helpdesk", Key: "k"})
	e.hasNot(e.get(pathHome), "console.pinned.reset")
	notice(core.Unapplied{Kind: core.UnappliedTwice, Origin: core.OriginFile, Keys: []string{"vault.link.ttl"}})
	r = e.act(pathNoticeReset, url.Values{"fingerprint": {"def456"}, "back": {"/apps"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/apps?notice=notice-reset" || e.core.called("notice-reset def456") != 1 {
		t.Errorf("taken out: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// closeKeys makes the keys of a group ones the console may not change,
// given by origin.
func closeKeys(f *fakeCore, origin string, prefixes ...string) {
	if f.settings.Closed == nil {
		f.settings.Closed = map[string]string{}
	}
	for _, key := range fieldKeys {
		for _, p := range prefixes {
			if strings.HasPrefix(key, p) {
				f.settings.Closed[key] = origin
			}
		}
	}
}

// TestSettings_ClosedKeys: a value the file or the environment gives has no
// field among the ones of its group, says where it is changed, and what a
// browser sends for it is not taken (SPEC §32.11).
func TestSettings_ClosedKeys(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	stored := 14
	e.core.set(func(f *fakeCore) {
		f.settings.Closed = map[string]string{"vault.policy.min_length": core.OriginFile, "web.portal.org_name": core.OriginEnvironment}
		f.settings.Policy.Stored.MinLength = &stored
	})
	r := e.get(pathSettings)
	if strings.Contains(r.body, `name="min_length"`) || strings.Contains(r.body, `name="org_name"`) || !strings.Contains(r.body, `name="max_length"`) ||
		!strings.Contains(r.body, `name="support_contacts"`) {
		t.Error("the fields do not follow the keys")
	}
	e.has(r, "settings.origin.file_only", "settings.origin.environment_only")
	e.hasNot(r, "settings.read_only")
	if !strings.Contains(r.body, e.text("settings.saved_here", "value", "14 characters")) {
		t.Error("the value saved earlier is not named")
	}
	form := settingsValues()
	form.Set("min_length", "20")
	form.Set("org_name", "New Org")
	form.Set("history", "7")
	if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", r.Code, r.body)
	}
	put := e.core.put
	if put.Policy == nil || put.Policy.MinLength == nil || *put.Policy.MinLength != 14 || put.Policy.History == nil || *put.Policy.History != 7 {
		t.Errorf("the policy sent: %+v", put.Policy)
	}
	if put.Page != nil && put.Page.OrgName != nil {
		t.Errorf("the name of the environment was sent: %q", *put.Page.OrgName)
	}
}

// TestFieldNames_Complete: every key of the page has its field in the form,
// so that a closed one keeps its value whatever the browser sends.
func TestFieldNames_Complete(t *testing.T) {
	t.Parallel()
	fields := (&settingsForm{}).fields()
	for name, key := range fieldKeys {
		if _, ok := fields[name]; !ok && !strings.HasPrefix(key, "privacy.") {
			t.Errorf("%s (%s) is no field of the form", name, key)
		}
	}
	for name := range fields {
		if fieldKeys[name] == "" {
			t.Errorf("%s has no key", name)
		}
	}
}

// TestTransition_OnlyEarlier: without console = "edit" the page says that
// only an earlier end is set there; an end the file gives has no form.
func TestTransition_OnlyEarlier(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.apps[0].Transition.Later = false })
	r := e.get(appHref("chat"))
	if !strings.Contains(r.body, `<code>profile.chat.console = &#34;edit&#34;</code>`) || !strings.Contains(r.body, `aria-describedby="td-hint td-only"`) ||
		!strings.Contains(r.body, `action="/apps/transition"`) {
		t.Error("the page does not say that a later end needs a permission")
	}
	e.core.set(func(f *fakeCore) { f.apps[0].Transition.Editable, f.apps[0].Transition.Overridden = false, true })
	r = e.get(appHref("chat"))
	e.has(r, "apps.date.configured")
	e.hasNot(r, "apps.date.stored")
	if strings.Contains(r.body, `action="/apps/transition"`) {
		t.Error("an end the file decides has a form")
	}
}

// TestSettings_ReadOnlyGroups: a group without a key the console may
// change is shown, not sent; a value saved earlier is named.
func TestSettings_ReadOnlyGroups(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	minLen := 14
	e.core.set(func(f *fakeCore) {
		f.settings.Editable = []string{core.GroupPortal}
		closeKeys(f, core.OriginFile, "vault.", "privacy.")
		f.settings.Policy.Stored.MinLength = &minLen
	})
	r := e.get(pathSettings)
	e.has(r, "settings.read_only")
	if strings.Contains(r.body, `name="min_length"`) || strings.Contains(r.body, `name="link_minutes"`) || !strings.Contains(r.body, `name="org_name"`) {
		t.Error("the fields do not follow the groups")
	}
	if !strings.Contains(r.body, e.text("settings.saved_here", "value", "14 characters")) {
		t.Error("the value saved earlier is not named")
	}
	if !strings.Contains(r.body, `name="subtitle_uk"`) || !strings.Contains(r.body, `name="subtitle_en"`) {
		t.Error("the subtitles of the header have no fields")
	}

	// The policy sent anyway is not taken: what is stored goes back.
	form := settingsValues()
	form.Set("min_length", "20")
	form.Set("org_name", "New Org")
	r = e.act(pathSettings, form)
	if r.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", r.Code, r.body)
	}
	put := e.core.put
	if put.Policy == nil || put.Policy.MinLength == nil || *put.Policy.MinLength != 14 || put.Page == nil || put.Page.OrgName == nil || *put.Page.OrgName != "New Org" {
		t.Errorf("sent %+v %+v", put.Policy, put.Page)
	}

	// No group at all: no form, and a sent one changes nothing.
	e.core.set(func(f *fakeCore) { f.settings.Editable = []string{} })
	r = e.get(pathSettings)
	if strings.Contains(r.body, `action="/settings"`) {
		t.Error("a form without a group the admin panel may change")
	}
	before := e.core.called("settings-put")
	r = e.act(pathSettings, settingsValues())
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSettings+"?notice=not-allowed" || e.core.called("settings-put") != before {
		t.Errorf("sent without groups: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestNotice_Fixed: while the console only shows, the texts are shown, not
// changed, and the page names the key.
func TestNotice_Fixed(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.core.set(func(f *fakeCore) {
		f.privacy.state.Fixed = true
		f.privacy.state.Saved = &core.NoticeTexts{Intro: core.NoticeLang{EN: "Saved intro", UK: "Збережений вступ"}}
	})
	r := e.get(pathNotice)
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	e.hasNot(r, "privacy.notice.save")
	if !strings.Contains(r.body, "readonly>Saved intro</textarea>") || !strings.Contains(r.body, "<code>[web.admin] console_read_only = true</code>") {
		t.Error("the saved texts are not shown read only with the key")
	}
}

// TestConsoleApps_MatchMockups compares the pages of the applications of
// the console with their mockups in both languages.
//
// The mockup shows the list of places closed: without the countries.
func TestConsoleApps_MatchMockups(t *testing.T) {
	skip := map[string]string{"en": "Skip to content", "uk": "Перейти до вмісту"}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range []struct {
			mockup string
			state  func(f *fakeCore)
			page   func(e *env) resp
		}{
			{"admin-apps-console.html", withHelpdesk, func(e *env) resp { return e.get(pathApps) }},
			{"admin-app-new.html", withHelpdesk, func(e *env) resp { return e.get(pathAppNew) }},
			{"admin-app-edit.html", withHelpdesk, func(e *env) resp {
				group := "CN=wiki-editors,OU=Groups,DC=example,DC=org"
				e.core.set(func(f *fakeCore) { f.con.edits["wiki"] = core.AppValues{Group: &group} })
				return e.get(pathAppEdit + "?name=wiki")
			}},
			{"admin-app-password.html", consoleApps, func(e *env) resp {
				form := newAppForm()
				form.Set("name", "helpdesk")
				form.Set("listen", ":6640")
				form.Set("bind_dn", "cn=helpdesk-reader,ou=services,dc=example,dc=org")
				return e.act(pathAppNew, form)
			}},
		} {
			t.Run(lang+"/"+tc.mockup, func(t *testing.T) {
				e := newEnv(t)
				e.lang = langHeader[lang]
				e.core.set(func(f *fakeCore) {
					appsMockupState(f)
					tc.state(f)
				})
				e.signIn()
				r := tc.page(e)
				if r.Code != http.StatusOK {
					t.Fatalf("%d", r.Code)
				}
				webtest.CheckNoInline(t, lang+tc.mockup, r.body)
				sameText(t, lang+"/"+tc.mockup, pageText(reCountries.ReplaceAllString(r.body, ""), false), mockupText(t, lang, tc.mockup), nil, []string{skip[lang]})
			})
		}
	}
}
