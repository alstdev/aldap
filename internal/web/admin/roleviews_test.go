package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestRoles_Menu: the menu has the pages the role opens, and no other
// (SPEC §42.1).
func TestRoles_Menu(t *testing.T) {
	t.Parallel()
	people := []string{pathHome, pathUsers, pathLocks, pathEvents}
	own := []string{pathDir, pathGroupList, pathFieldList}
	server := []string{pathApps, pathAdmins, pathSettings}
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		for _, mode := range []string{core.ModeProxy, core.ModeVault, core.ModeStandalone} {
			e := newEnv(t)
			if mode == core.ModeStandalone {
				e = dirAs(t, role)
			} else {
				e.core.role, e.core.mode = role, mode
				e.signIn()
			}
			r := e.get(pathHome)
			if r.Code != http.StatusOK {
				t.Fatalf("%s %s: %d", role, mode, r.Code)
			}
			_, menu, _ := strings.Cut(r.body, `<nav class="nav"`)
			menu, _, _ = strings.Cut(menu, "</nav>")
			for _, g := range []struct {
				paths []string
				want  bool
			}{{people, true}, {own, mode == core.ModeStandalone}, {[]string{pathImport}, mode == core.ModeStandalone && role == core.RoleAdmin}, {server, role == core.RoleAdmin}} {
				for _, path := range g.paths {
					if strings.Contains(menu, `href="`+path+`"`) != g.want {
						t.Errorf("%s %s: %s in the menu, want %v", role, mode, path, g.want)
					}
				}
			}
			if !strings.Contains(r.body, "· "+e.text("role."+role)+"<") {
				t.Errorf("%s: the role of the session is not shown", role)
			}
		}
	}
}

// serverCalls are the calls of the core about the server.
var serverCalls = []string{"apps", "admins", "settings", "breached", "guard", "indicators", "held "}

// TestRoles_Overview: a role below admin sees the counts about people and
// nothing about the server but the name of an alert (SPEC §42.2), and the
// page does not ask the core for more.
func TestRoles_Overview(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleViewer, core.RoleOperator} {
		e := actionEnv(t, role)
		e.core.set(func(f *fakeCore) { f.overview.Replicas[0].Held = true })
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", role, r.Code)
		}
		webtest.CheckNoInline(t, role, r.body)
		e.has(r, "overview.lead_people", "users.title", "overview.people.all", "overview.blocks.title",
			"overview.held.title", "overview.alert.tell")
		e.hasNot(r, "overview.lead", "overview.servers.title", "overview.copy.title", "overview.store.title", "overview.apps.title", "overview.events.title",
			"overview.warnings.title", "overview.check")
		for _, no := range []string{`href="/settings`, `href="/apps`, `href="/sync`, "dc1.example.org", "would lose access"} {
			if strings.Contains(r.body, no) {
				t.Errorf("%s: the overview has %q", role, no)
			}
		}
		for _, page := range []string{pathUsers, cardHref(dnKoval), pathLocks, pathEvents, pathEvents + "?show=" + showSignins, pathPasswordAge, pathInactivity} {
			if r := e.get(page); r.Code != http.StatusOK {
				t.Errorf("%s: %s: %d", role, page, r.Code)
			}
		}
		for _, c := range serverCalls {
			if e.core.called(c) != 0 || e.core.called("refused "+c) != 0 {
				t.Errorf("%s: a page about people asks the core for %q", role, c)
			}
		}
	}
}

// TestRoles_Events: the filters of the events about the server are for
// the role admin.
func TestRoles_Events(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		e := actionEnv(t, role)
		r := e.get(pathEvents)
		for _, g := range eventGroups {
			if g.value == "" {
				continue
			}
			want := !g.admin || role == core.RoleAdmin
			if strings.Contains(r.body, "show="+g.value+`"`) != want {
				t.Errorf("%s: the filter %q offered, want %v", role, g.value, want)
			}
			status := http.StatusOK
			if !want {
				status = http.StatusNotFound
			}
			if r := e.get(pathEvents + "?show=" + g.value); r.Code != status {
				t.Errorf("%s: %q: %d", role, g.value, r.Code)
			}
		}
	}
}

// TestRoles_Users: who has no 2FA is for the role operator and above, a
// moved user without a password for admin; an operator updates the copy
// of the directory of an application here, an administrator on the page
// of the applications.
func TestRoles_Users(t *testing.T) {
	t.Parallel()
	for role, want := range map[string]struct{ codes, syncs bool }{core.RoleViewer: {}, core.RoleOperator: {true, true}, core.RoleAdmin: {true, false}} {
		e := actionEnv(t, role)
		e.core.set(func(f *fakeCore) {
			counts := map[string]int{core.FilterAll: 3, core.FilterBlocked: 0}
			if want.codes {
				counts[core.FilterNoTOTP] = 1
			}
			f.users.Counts = counts
		})
		r := e.get(pathUsers)
		if got := strings.Contains(r.body, `<th scope="col">`+e.text("users.col.app")+`</th>`); got != want.codes {
			t.Errorf("%s: the column of 2FA: %v", role, got)
		}
		if got := strings.Contains(r.body, "filter="+core.FilterNoTOTP); got != want.codes {
			t.Errorf("%s: the filter of 2FA: %v", role, got)
		}
		if got := strings.Contains(r.body, `action="`+pathSyncNow+`"`); got != want.syncs {
			t.Errorf("%s: the update of the copy: %v", role, got)
		}
		status := map[bool]int{true: http.StatusOK, false: http.StatusNotFound}
		if r := e.get(pathUsers + "?filter=" + core.FilterNoTOTP); r.Code != status[want.codes] {
			t.Errorf("%s: the filter of 2FA: %d", role, r.Code)
		}
		if want.syncs {
			r := e.act(pathSyncNow, url.Values{"app": {"chat"}})
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathUsers+"?notice=sync-started" || e.core.called("sync chat") != 1 {
				t.Errorf("%s: the update: %d %q %v", role, r.Code, r.Header().Get("Location"), e.core.calls)
			}
			e.has(e.get(pathUsers+"?notice=sync-started"), "done.sync_started")
		}
	}
	for role, want := range map[string]int{core.RoleOperator: http.StatusNotFound, core.RoleAdmin: http.StatusOK} {
		if r := dirAs(t, role).get(pathUsers + "?filter=" + core.FilterMovedNoPassword); r.Code != want {
			t.Errorf("%s: moved users without a password: %d", role, r.Code)
		}
	}
}

// TestRoles_Hidden: the console says that a value is shown with the
// permission of the server where the core leaves it out.
func TestRoles_Hidden(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) { f.overview.Warnings = []core.SettingWarning{{Key: "vault.policy.min_length"}} })
		e.signIn()
		r := e.get(pathHome)
		if !strings.Contains(r.body, "<code>vault.policy.min_length</code>") {
			t.Errorf("%s: the key of the setting is not shown", lang)
		}
		e.has(r, "overview.weaker.unnamed")
	}
	e := dirAs(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.imp.info.Source = &core.ImportSource{Kind: "ad", Hidden: true} })
	r := e.get(pathImport)
	e.has(r, "import.server.hidden", "import.server.submit")
	e.hasNot(r, "import.server.base", "import.server.url")
}
