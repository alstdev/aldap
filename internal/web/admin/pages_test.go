package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// panelPages lists the pages of the panel with the call of the core that
// brings the data of each and the text of its item of the menu.
var panelPages = []struct {
	path, call, nav string
}{
	{pathUsers, "users", "nav.users"},
	{cardHref(dnKoval), "user", "nav.users"},
	{pathLocks, "locks", "nav.locks"},
	{pathEvents, "events", "nav.events"},
	{pathApps, "apps", "nav.apps"},
	{appHref("wiki"), "app", "nav.apps"},
	{pathTechLogins, "logins", "nav.apps"},
	{pathAdmins, "admins", "nav.admins"},
	{pathSettings, "settings", "nav.settings"},
}

// TestPages_RequireSession: no page of the panel is shown and no data is
// read without a session.
func TestPages_RequireSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, pg := range panelPages {
		r := e.get(pg.path)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
			t.Errorf("GET %s: %d %q", pg.path, r.Code, r.Header().Get("Location"))
		}
		if r.body != "" {
			t.Errorf("GET %s: the answer has a body", pg.path)
		}
	}
	if n := e.core.called(""); n != 0 {
		t.Errorf("%d calls of the core without a session", n)
	}
	// A cookie of a session the core does not know leads to the sign-in
	// page as well, and the cookie is removed.
	e.cookies[cookieSession], e.cookies[cookieCSRF] = "c29tZW9uZS1lbHNlLXNlc3Npb24taWQtMDEyMzQ1Njc4OWFiY2RlZg", testCSRF
	r := e.get(pathUsers)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=ended" || e.cookies[cookieSession] != "" {
		t.Errorf("unknown session: %d %q", r.Code, r.Header().Get("Location"))
	}
	if n := e.core.called("users"); n != 0 {
		t.Errorf("the list was read %d times with an unknown session", n)
	}
}

// TestPages_Shown: every page is served in both languages with the
// headers of SPEC §20.3, without inline scripts or styles, and marks its
// item of the menu (scenarios 91, 92).
func TestPages_Shown(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		for _, pg := range panelPages {
			name := lang + " " + pg.path
			r := e.get(pg.path)
			if r.Code != http.StatusOK {
				t.Errorf("%s: %d", name, r.Code)
				continue
			}
			h := r.Header()
			for header, want := range map[string]string{
				"Content-Security-Policy": web.ConsoleContentSecurityPolicy,
				"Referrer-Policy":         "same-origin",
				"X-Content-Type-Options":  "nosniff",
				"Cache-Control":           "no-store",
				"Content-Type":            "text/html; charset=utf-8",
			} {
				if h.Get(header) != want {
					t.Errorf("%s: %s = %q", name, header, h.Get(header))
				}
			}
			webtest.CheckNoInline(t, name, r.body)
			if !strings.Contains(r.body, `<html lang="`+lang+`"`) {
				t.Errorf("%s: the page does not name its language", name)
			}
			menu, _, _ := strings.Cut(r.body, "</nav>")
			if n := strings.Count(menu, `aria-current="page"`); n != 1 {
				t.Errorf("%s: %d current items of the menu", name, n)
			}
			if !strings.Contains(r.body, `aria-current="page">`+template.HTMLEscapeString(e.text(pg.nav))+`</a>`) {
				t.Errorf("%s: the current item of the menu is not %s", name, pg.nav)
			}
			e.has(r, "top.skip", "top.signout")
			if call, who := e.core.lastCall(); who.Session != testSession || who.Addr.String() != "203.0.113.7" {
				t.Errorf("%s: call %q of %+v", name, call, who)
			}
		}
	}
}

// TestPages_CoreFailures: a page whose data the core does not give shows
// the page of the failure, never a part of the data or the text of the
// core.
func TestPages_CoreFailures(t *testing.T) {
	t.Parallel()
	failures := []struct {
		name string
		err  error
		want int
		key  string
	}{
		{"down", core.ErrUnavailable, http.StatusServiceUnavailable, "error.down.title"},
		{"busy", coreError(503, "busy"), http.StatusServiceUnavailable, "error.down.title"},
		{"locked", coreError(503, "store_locked"), http.StatusInternalServerError, "error.failed.title"},
		{"forbidden", coreError(403, "forbidden"), http.StatusForbidden, "error.role.title"},
	}
	pages := append([]struct{ path, call, nav string }{}, panelPages...)
	// Blocks are read for the list of users and for the page of locks.
	pages = append(pages, struct{ path, call, nav string }{pathUsers, "blocks", ""}, struct{ path, call, nav string }{pathLocks, "blocks", ""})
	for _, pg := range pages {
		for _, f := range failures {
			name := pg.path + " " + pg.call + " " + f.name
			e := newEnv(t)
			e.signIn()
			e.core.failWith(pg.call, f.err)
			r := e.get(pg.path)
			if r.Code != f.want {
				t.Errorf("%s: %d, want %d", name, r.Code, f.want)
			}
			e.has(r, f.key, "error.home")
			if strings.Contains(r.body, "text of the core") || strings.Contains(r.body, "<table") {
				t.Errorf("%s: the page shows data or the text of the core", name)
			}
			if e.cookies[cookieSession] == "" {
				t.Errorf("%s: the session was dropped", name)
			}
			webtest.CheckNoInline(t, name, r.body)
		}
		// The session ends between the check and the reading of the data.
		e := newEnv(t)
		e.signIn()
		e.core.failWith(pg.call, coreError(401, "session_required"))
		r := e.get(pg.path)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=ended" || e.cookies[cookieSession] != "" {
			t.Errorf("%s %s: ended session: %d %q", pg.path, pg.call, r.Code, r.Header().Get("Location"))
		}
	}
}

// TestPages_ReadOnly: the pages that show take no form, and the form of
// the settings is refused without the token of the session.
func TestPages_ReadOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	calls := e.core.called("")
	for _, pg := range panelPages {
		want := http.StatusMethodNotAllowed
		if pg.path == pathSettings {
			want = http.StatusForbidden
		}
		if r := e.post(pg.path, url.Values{"account": {dnKoval}}); r.Code != want && r.Code != http.StatusNotFound {
			t.Errorf("POST %s: %d", pg.path, r.Code)
		}
	}
	if n := e.core.called("users") + e.core.called("user ") + e.core.called("settings"); n != 0 {
		t.Errorf("a form reached the data of the core (%d calls, %d before)", n, calls)
	}
}

func TestUsers_Query(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathUsers)
	if want := (core.UserQuery{Filter: core.FilterAll, Page: 1, PerPage: usersPerPage}); e.core.userQuery != want {
		t.Fatalf("query %+v, want %+v", e.core.userQuery, want)
	}
	// The first page of six accounts out of 1248: no way back, a way on.
	for _, want := range []string{
		`<a class="pill-link" href="/users" aria-current="true">All · 1,248</a>`,
		`<a class="pill-link" href="/users?filter=blocked">Blocked here · 7</a>`,
		`<a class="pill-link" href="/users?filter=no_password">No password · 146</a>`,
		`<span class="btn-plain" aria-disabled="true">Previous</span>`,
		`<a class="btn-plain" href="/users?page=2">Next</a>`,
		`1–6 of 1,248`,
		`href="/users/card?account=CN%3DOlena&#43;Koval%2COU%3DOffice%2CDC%3Dexample%2CDC%3Dorg" aria-label="Open: o.koval"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the first page lacks %s", want)
		}
	}
	if strings.Contains(r.body, `name="filter"`) {
		t.Error("the search form carries the default filter")
	}

	// A search, a filter and a page are passed on and kept in every link.
	r = e.get("/users?q=+koval+&filter=locked&page=3")
	if want := (core.UserQuery{Q: "koval", Filter: core.FilterLocked, Page: 3, PerPage: usersPerPage}); e.core.userQuery != want {
		t.Fatalf("query %+v, want %+v", e.core.userQuery, want)
	}
	for _, want := range []string{
		`name="q" type="search"`, `value="koval">`,
		`<input type="hidden" name="filter" value="locked">`,
		`<a class="pill-link" href="/users?q=koval">All · 1,248</a>`,
		`<a class="pill-link" href="/users?filter=locked&amp;q=koval" aria-current="true">Locked now · 3</a>`,
		`<a class="btn-plain" href="/users?filter=locked&amp;page=2&amp;q=koval">Previous</a>`,
		`<a class="btn-plain" href="/users?filter=locked&amp;page=4&amp;q=koval">Next</a>`,
		`51–56 of 1,248`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the third page lacks %s", want)
		}
	}

	// The last page has no way on.
	e.core.set(func(f *fakeCore) { f.users.Total = 31 })
	r = e.get("/users?page=2")
	for _, want := range []string{`<a class="btn-plain" href="/users">Previous</a>`, `<span class="btn-plain" aria-disabled="true">Next</span>`, `26–31 of 31`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the last page lacks %s", want)
		}
	}
}

// TestUsers_BadInput: an address nobody can reach by the links of the
// page is not found, and the core is not asked.
func TestUsers_BadInput(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	for _, target := range []string{
		"/users?filter=nothing", "/users?filter=ALL", "/users?page=0", "/users?page=-1", "/users?page=x", "/users?page=1.5",
		"/users?page=99999999999999999999", "/users?page=1048577", "/users?q=" + strings.Repeat("a", maxSearchLen+1),
	} {
		r := e.get(target)
		if r.Code != http.StatusNotFound {
			t.Errorf("GET %.40s: %d", target, r.Code)
		}
		e.has(r, "error.notfound.title")
	}
	if n := e.core.called("users"); n != 0 {
		t.Errorf("the core was asked %d times", n)
	}
	// The longest search text is served.
	if r := e.get("/users?q=" + strings.Repeat("a", maxSearchLen)); r.Code != http.StatusOK {
		t.Errorf("the longest search: %d", r.Code)
	}
}

// TestUsers_Escaping: the search text and the values of the directory are
// data, never markup.
func TestUsers_Escaping(t *testing.T) {
	t.Parallel()
	const evil = `"><script>alert(1)</script><img src=x>`
	e := newEnv(t)
	e.signIn()
	e.core.set(func(f *fakeCore) {
		f.users.Users[0].Account, f.users.Users[0].UPN, f.users.Users[0].DN = evil, evil+"@example.org", "CN="+evil
		f.blocks[0].By = evil
	})
	r := e.get("/users?q=" + url.QueryEscape(evil))
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	if e.core.userQuery.Q != evil {
		t.Errorf("the search text was changed: %q", e.core.userQuery.Q)
	}
	for _, bad := range []string{"<script>alert", "<img src=x", `value=""><`} {
		if strings.Contains(r.body, bad) {
			t.Errorf("the page has %q", bad)
		}
	}
	if !strings.Contains(r.body, template.HTMLEscapeString(evil)) {
		t.Error("the page does not show the escaped text")
	}
	webtest.CheckNoInline(t, "users", r.body)
}

func TestUsers_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathUsers)
	for _, want := range []string{
		// Who blocked the account and when comes from the block.
		`<span class="chip chip-bad">`, `<span class="cell-sub">by j.smith, 2 Dec</span>`,
		`Temporary lock until 10:46`, `Password link created, valid until 10:35`, `Set 12 days ago`, `Set 3 months ago`,
		`<time datetime="2026-12-10T09:12:00Z">Today, 09:12</time>`, `<time datetime="2026-12-10T10:31:00Z">Today, 10:31, failed</time>`,
		`<time datetime="2026-11-14T11:02:00Z">14 Nov</time>`, `<td>Never</td>`, `<td>Not set</td>`, `<td>Connected</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the list lacks %s", want)
		}
	}
	if e.core.called("blocks") != 1 {
		t.Errorf("blocks were read %d times", e.core.called("blocks"))
	}
	// The first two fields of user_fields stand in place of the UPN, and
	// the applications are named.
	for _, want := range []string{`<span class="cell-name">j.smith</span><span class="cell-line small">Jane Smith</span><span class="cell-sub">j.smith@example.org</span></td>
<td>chat, wiki</td>`, `<option value="wiki">wiki — Wiki</option>`, `<option value="" selected>All</option>`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the list lacks %s", want)
		}
	}

	// Other states of an account; without fields the second line is the
	// UPN or the DN.
	e.core.set(func(f *fakeCore) {
		u := f.users.Users
		for i := range u {
			u[i].Fields, u[i].Apps = nil, nil
		}
		u[0].PasswordSet, u[0].Access = nil, core.AccessExpired
		u[1].LockedUntil, u[1].LastFailure = nil, nil
		u[2].Access = core.AccessLockedAD
		u[4].Access = "something new"
		u[5].UPN, u[5].DN = "", u[5].Account
		f.users.Counts[core.FilterBlocked] = 0
	})
	r = e.get(pathUsers)
	e.has(r, "users.access.expired", "users.access.locked_ad", "users.access.locked", "users.password.set", "users.access.disabled")
	if strings.Contains(r.body, "something new") {
		t.Error("an unknown state of the directory is shown as it came")
	}
	if e.core.called("blocks") != 1 || strings.Contains(r.body, "by j.smith") {
		t.Error("blocks are read although no account is blocked")
	}
	if strings.Count(r.body, `<span class="cell-sub mono">`) != 5 {
		t.Errorf("an account without another name has a second line")
	}

	// Without a storage nothing says who blocked an account.
	e.core.set(func(f *fakeCore) { f.noStore, f.users.Counts[core.FilterBlocked] = true, 7 })
	if r = e.get(pathUsers); r.Code != http.StatusOK || strings.Contains(r.body, "by j.smith") {
		t.Errorf("without a storage: %d", r.Code)
	}

	// Nothing matches.
	e.core.set(func(f *fakeCore) { f.users.Users, f.users.Total = nil, 0 })
	r = e.get("/users?q=nobody")
	e.has(r, "users.none")
	if strings.Contains(r.body, `class="pager"`) || strings.Contains(r.body, "<table") {
		t.Error("an empty list has a table or pages")
	}
}

// TestUsers_Proxy: in proxy mode nothing about own passwords is shown
// (scenario 97).
func TestUsers_Proxy(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.core.mode, e.lang = core.ModeProxy, langHeader[lang]
		e.signIn()
		r := e.get(pathUsers)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		for _, key := range []string{"users.col.password", "users.col.app"} {
			if strings.Contains(r.body, `<th scope="col">`+e.text(key)+`</th>`) {
				t.Errorf("%s: the list has the column %s", lang, key)
			}
		}
		e.hasNot(r, "users.filter.no_password", "users.password.none", "users.app.connected")
		if strings.Contains(r.body, "no_password") {
			t.Errorf("%s: the page links the filter of own passwords", lang)
		}
		e.has(r, "users.col.user", "users.col.access", "users.col.last", "users.filter.locked")
		if r := e.get("/users?filter=no_password"); r.Code != http.StatusNotFound {
			t.Errorf("%s: the filter of own passwords: %d", lang, r.Code)
		}
		if e.core.called("users") != 1 {
			t.Errorf("%s: the core was asked for the filter of own passwords", lang)
		}

		r = e.get(cardHref(dnKoval))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: card %d", lang, r.Code)
		}
		e.hasNot(r, "user.app.title", "user.app.note", "users.password.none", "user.app.none")
		if strings.Contains(r.body, `id="pw-h"`) || strings.Contains(r.body, `id="au-h"`) {
			t.Errorf("%s: the card has the sections of own passwords", lang)
		}
		e.has(r, "user.access.title", "user.locks.title", "user.history.title")
	}
}

func TestUser_BadAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	for _, target := range []string{pathUser, pathUser + "?account=", pathUser + "?account=" + strings.Repeat("a", 513), pathUser + "?dn=" + url.QueryEscape(dnKoval)} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("GET %.50s: %d", target, r.Code)
		}
	}
	if n := e.core.called("user "); n != 0 {
		t.Errorf("the core was asked %d times", n)
	}
	// An account the core does not know.
	r := e.get(cardHref("CN=Nobody,DC=example,DC=org"))
	if r.Code != http.StatusNotFound {
		t.Errorf("unknown account: %d", r.Code)
	}
	e.has(r, "error.notfound.title", "error.home")
	if call, _ := e.core.lastCall(); call != "user CN=Nobody,DC=example,DC=org" {
		t.Errorf("call %q", call)
	}
}

func TestUser_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	// The card of the mockup: a temporary lock, a history of three rows.
	r := e.get(cardHref(dnKoval))
	for _, want := range []string{
		`<title>o.koval · Insigno ALDAP</title>`, `<a href="/users">Users</a>`,
		`<span class="mono small">o.koval@example.org</span>`, `Temporary lock until 10:46`,
		`<span class="strong">Enabled</span> <span class="fine muted">· checked 4 minutes ago</span>`, `<span class="strong">Not blocked</span>`,
		`<span class="strong">Until 10:46, after 10 failed sign-ins.</span>`,
		`<span class="strong">Set 3 months ago</span>`, `<span class="strong">Not connected</span>`,
		// The newest row first; who acted: the address of the failures, the
		// user, the administrator.
		`<td><time datetime="2026-12-10T10:31:00Z">Today, 10:31</time></td><td>System</td><td>Temporary lock after 10 failed sign-ins from 198.51.100.7</td>`,
		`<td><time datetime="2026-09-12T09:40:00Z">12 Sep, 09:40</time></td><td class="mono">o.koval</td>`,
		`<td><time datetime="2026-09-12T09:31:00Z">12 Sep, 09:31</time></td><td class="mono">j.smith</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the card lacks %s", want)
		}
	}
	if i, j := strings.Index(r.body, "2026-12-10T10:31"), strings.Index(r.body, "2026-09-12T09:31"); i < 0 || j < i {
		t.Error("the history is not newest first")
	}

	// A blocked account: who, when, why and until when.
	blocked := sampleUsers().Users[3]
	card := core.UserCard{User: blocked, Block: &sampleBlocks()[0], History: []core.Event{
		{TS: "not a time", Event: "local_block_set", Account: "a.marchenko", Data: map[string]any{"by": ""}},
	}}
	e.core.set(func(f *fakeCore) { f.cards[dnBlocked] = card })
	r = e.get(cardHref(dnBlocked))
	for _, want := range []string{
		`<span class="chip chip-bad">`, `<span class="strong">Blocked</span>`,
		`Blocked by j.smith, 2 Dec, 14:00. Reason: Left the company. Stays until an administrator removes it.`,
		`<span>No temporary lock.</span>`, `<span class="strong">Set</span>`, `<span class="strong">Connected</span>`,
		`<td>—</td><td>System</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the card of a blocked account lacks %s", want)
		}
	}
	e.hasNot(r, "user.checked")

	// A block with an end, an account the directory refuses, a lock
	// without a count, no history.
	until := day(12, 24, 9, 0)
	card.Block = &core.Block{Account: "a.marchenko", By: "api", Reason: "Vacation", Created: day(12, 9, 8, 0), Until: &until}
	card.Access, card.History = core.AccessDisabled, nil
	card.Locks = []core.Lock{{Target: core.TargetAccount, Key: "a.marchenko", Until: day(12, 11, 7, 30), Source: "manual"}}
	e.core.set(func(f *fakeCore) { f.cards[dnBlocked] = card })
	r = e.get(cardHref(dnBlocked))
	for _, want := range []string{
		`Blocked by api, 9 Dec, 08:00. Reason: Vacation. Ends 24 Dec, 09:00.`, `<span class="strong">Disabled in the directory</span>`,
		`<span class="strong">Until 11 Dec, 07:30.</span>`, `The service keeps no events of this user right now.`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the second card lacks %s", want)
		}
	}

	// An active account has no chip next to its name; one that is only
	// disabled in the directory has a neutral chip.
	card = core.UserCard{User: sampleUsers().Users[0]}
	e.core.set(func(f *fakeCore) { f.cards[dnBlocked] = card })
	if r = e.get(cardHref(dnBlocked)); strings.Contains(r.body, `class="chip`) {
		t.Error("an active account has a chip")
	}
	card.Access = core.AccessDisabled
	e.core.set(func(f *fakeCore) { f.cards[dnBlocked] = card })
	if r = e.get(cardHref(dnBlocked)); !strings.Contains(r.body, `<span class="chip">`) {
		t.Error("a disabled account has no neutral chip")
	}

	// Values of the directory are data, never markup.
	const evil = `<script>alert(1)</script>`
	card.Account, card.UPN = evil, evil
	card.Block, card.Blocked = &core.Block{By: evil, Reason: evil, Created: day(12, 9, 8, 0)}, true
	card.History = []core.Event{{TS: day(12, 9, 8, 0).Format(time.RFC3339), Event: evil, Data: map[string]any{"by": evil}}}
	e.core.set(func(f *fakeCore) { f.cards[dnBlocked] = card })
	r = e.get(cardHref(dnBlocked))
	if r.Code != http.StatusOK || strings.Contains(r.body, evil) || !strings.Contains(r.body, template.HTMLEscapeString(evil)) {
		t.Errorf("escaping: %d", r.Code)
	}
	webtest.CheckNoInline(t, "card", r.body)
}

func TestLocks_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathLocks)
	for _, want := range []string{
		`<td>Account</td><td class="mono">o.koval</td><td><time datetime="2026-12-10T10:46:00Z">10:46</time></td><td>10 failed sign-ins</td><td class="mono">chat</td>`,
		`<td>Address</td><td class="mono">203.0.113.24</td><td><time datetime="2026-12-10T11:15:00Z">11:15</time></td><td>—</td><td>—</td>`,
		`<a class="strong" href="/users/card?account=key-a.marchenko">a.marchenko</a>`,
		`<td>Left the company</td><td>j.smith</td><td><time datetime="2026-12-02T14:00:00Z">2 Dec, 14:00</time></td><td>Until removed</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	// The link is by the key: the DN may be that of another entry by now.

	// A block with an end and without a known entry of the directory.
	until := day(12, 24, 9, 0)
	e.core.set(func(f *fakeCore) {
		f.blocks = []core.Block{{Account: "old.account", Key: "key-old", Reason: "<b>x</b>", By: "api", Created: day(12, 9, 8, 0), Until: &until}}
	})
	r = e.get(pathLocks)
	for _, want := range []string{`<span class="strong">old.account</span>`, `<td>24 Dec, 09:00</td>`, `&lt;b&gt;x&lt;/b&gt;`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	// A block that outlived a restore of the store has no name yet.
	e.core.set(func(f *fakeCore) {
		f.blocks = []core.Block{{Key: "key-again", By: "insigno", Source: "restore", Created: day(12, 9, 8, 0)}}
	})
	r = e.get(pathLocks)
	e.has(r, "locks.blocks.restored", "user.history.system")
	if !strings.Contains(r.body, `<span class="strong">key-again</span>`) || strings.Contains(r.body, "insigno<") {
		t.Error("the block is not shown by its key and its origin")
	}

	// Nothing is locked, nobody is blocked and nothing is suspicious.
	e.core.set(func(f *fakeCore) { f.locks, f.blocks, f.indicators = nil, nil, nil })
	r = e.get(pathLocks)
	e.has(r, "locks.temp.none", "locks.blocks.none", "locks.blocks.title", "locks.suspects.none")
	if strings.Contains(r.body, "<table") {
		t.Error("an empty page has a table")
	}

	// Without a storage there are no blocks to show.
	e.core.set(func(f *fakeCore) { f.noStore = true })
	r = e.get(pathLocks)
	if r.Code != http.StatusOK {
		t.Fatalf("without a storage: %d", r.Code)
	}
	e.has(r, "locks.temp.title", "locks.temp.none")
	e.hasNot(r, "locks.blocks.title", "locks.blocks.none")
}

// TestLocks_Guard: the protection mode, the suspicious addresses and
// accounts and the learning of the usual activity (SPEC §29.9).
func TestLocks_Guard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathLocks)
	for _, want := range []string{
		// Off: the neutral chip, what the mode does, the button.
		`<span class="chip">`,
		`<input type="hidden" name="state" value="on">`,
		// The highest score first; a locked account offers no lock.
		`<td>Account</td><td class="mono">o.koval</td><td class="right">58</td><td>failed sign-ins, locked before</td>`,
		`<td>Address</td><td class="mono">198.51.100.7</td><td class="right">42</td><td>failed sign-ins, directory reconnaissance</td><td><time datetime="2026-12-10T10:50:00Z">10:50</time></td>`,
		`<a class="btn-plain btn-small" href="/locks?key=198.51.100.7&amp;target=ip#lh-h" aria-label="Lock: 198.51.100.7">Lock</a>`,
		`<span class="muted">Locked</span>`,
		// The form of a lock by hand: an address for 15 minutes.
		`<input type="radio" name="target" value="ip" checked>`, `<option value="15m0s" selected>15 minutes</option>`, `<option value="720h0m0s">30 days</option>`,
		`<option value="24h0m0s" selected>1 day</option>`, `<option value="168h0m0s">7 days</option>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	e.has(r, "locks.mode.off", "locks.mode.off_text", "locks.mode.turn_on", "locks.learn.title", "locks.learn.warning")
	e.hasNot(r, "locks.mode.on_text", "locks.mode.auto", "locks.mode.turn_off")
	if i, j := strings.Index(r.body, "o.koval</td><td class=\"right\">58"), strings.Index(r.body, "198.51.100.7</td><td class=\"right\">42"); i < 0 || j < i {
		t.Error("the suspects are not ordered by score")
	}

	// A suspicious account opens the form filled in.
	r = e.get(pathLocks + "?target=account&key=o.koval")
	for _, want := range []string{`<input type="radio" name="target" value="account" checked>`, `value="o.koval"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the filled form lacks %s", want)
		}
	}
	if r = e.get(pathLocks + "?key=" + strings.Repeat("x", maxAccountLen+1)); strings.Contains(r.body, `value="`+strings.Repeat("x", maxAccountLen+1)) {
		t.Error("a key longer than an account name fills the form")
	}

	// On by an attack, learning: the bad chip, the auto note, the end of
	// the learning.
	until := day(12, 11, 9, 30)
	e.core.set(func(f *fakeCore) {
		f.guard = core.Guard{Lockdown: true, Source: "ids", Anomaly: true, LearningUntil: &until}
	})
	r = e.get(pathLocks)
	e.has(r, "locks.mode.on", "locks.mode.on_text", "locks.mode.auto", "locks.mode.turn_off")
	for _, want := range []string{`<span class="chip chip-bad">`, `<input type="hidden" name="state" value="off">`, "Learning until 11 Dec, 09:30."} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	// Switched on by hand: no auto note. The detector off: no learning.
	e.core.set(func(f *fakeCore) { f.guard = core.Guard{Lockdown: true, Source: "panel"} })
	r = e.get(pathLocks)
	e.hasNot(r, "locks.mode.auto", "locks.learn.title", "locks.learn.submit")

	// A sign the page does not know is shown as it came, escaped.
	e.core.set(func(f *fakeCore) {
		f.indicators = []core.Indicator{{Target: core.TargetIP, Key: "203.0.113.9", Reasons: []string{"<new>"}}}
	})
	if r = e.get(pathLocks); !strings.Contains(r.body, "<td>&lt;new&gt;</td>") {
		t.Error("an unknown sign is not shown")
	}
	webtest.CheckNoInline(t, "locks", r.body)
}

// TestLock_Form: a lock by hand is sent with its values; a value the core
// refuses shows the form again with the message under the field, and a
// form that the page could not have sent is refused.
func TestLock_Form(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleOperator)
	r := e.act(pathLock, url.Values{"target": {core.TargetAccount}, "key": {" o.koval "}, "for": {"24h0m0s"}, "reason": {" ticket 7 "}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathLocks+"?notice=locked" || e.core.called("lock account o.koval 24h0m0s ticket 7") != 1 {
		t.Fatalf("lock: %d %q %v", r.Code, r.Header().Get("Location"), e.core.calls)
	}
	r = e.get(pathLocks + "?notice=locked")
	e.has(r, "done.locked")
	if !strings.Contains(r.body, "<td>ticket 7</td>") {
		t.Error("the reason of a lock by hand is not in the list")
	}

	for name, tc := range map[string]struct {
		form url.Values
		msg  string
	}{
		"an address that is not one": {url.Values{"target": {core.TargetIP}, "key": {"not-an-address"}, "for": {"15m0s"}}, "locks.add.ip_error"},
		"no account":                 {url.Values{"target": {core.TargetAccount}, "key": {"  "}, "for": {"15m0s"}}, "locks.add.account_error"},
	} {
		r = e.act(pathLock, tc.form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: %d", name, r.Code)
		}
		e.has(r, tc.msg)
		if !strings.Contains(r.body, `value="`+tc.form.Get("key")+`"`) && strings.TrimSpace(tc.form.Get("key")) != "" {
			t.Errorf("%s: the form lost the value", name)
		}
	}
	before := e.core.called("lock ")
	for name, form := range map[string]url.Values{
		"unknown target":       {"target": {"host"}, "key": {"o.koval"}, "for": {"15m0s"}},
		"length not offered":   {"target": {core.TargetIP}, "key": {"198.51.100.7"}, "for": {"2h0m0s"}},
		"no length":            {"target": {core.TargetIP}, "key": {"198.51.100.7"}},
		"key too long":         {"target": {core.TargetAccount}, "key": {strings.Repeat("a", maxAccountLen+1)}, "for": {"15m0s"}},
		"reason too long":      {"target": {core.TargetAccount}, "key": {"o.koval"}, "for": {"15m0s"}, "reason": {strings.Repeat("r", maxReasonLen+1)}},
		"lockdown maybe":       {"state": {"maybe"}},
		"learning not offered": {"for": {"720h0m0s"}},
	} {
		path := pathLock
		switch {
		case form.Has("state"):
			path = pathLockdown
		case !form.Has("target"):
			path = pathLearn
		}
		if r = e.act(path, form); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if n := e.core.called("lock "); n != before {
		t.Errorf("%d locks for forms the page could not have sent", n-before)
	}
	if e.core.called("lockdown ") != 0 || e.core.called("learn ") != 0 {
		t.Error("a refused form switched the mode or started learning")
	}

	// Updating a copy that is not kept: the page of the users, where the
	// role operator updates a copy, shows what is true now.
	r = e.act(pathSyncNow, url.Values{"app": {"wiki"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathUsers+"?notice=changed" {
		t.Errorf("sync of a copy that is not kept: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r = e.act(pathSyncNow, url.Values{"app": {""}}); r.Code != http.StatusBadRequest {
		t.Errorf("sync without an application: %d", r.Code)
	}
}

func TestEvents_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.set(func(f *fakeCore) { f.events[2].Profile = "chat" })
	r := e.get(pathEvents)
	if q := e.core.eventQuery; q.Limit != eventsShown || q.Types != nil {
		t.Fatalf("query %+v", q)
	}
	for _, want := range []string{
		`<a class="pill-link" href="/events" aria-current="true">All</a>`, `<a class="pill-link" href="/events?show=sign-ins">Sign-ins</a>`,
		`<td><time datetime="2026-12-10T10:42:00Z">10:42</time></td><td><span class="event-warn">`,
		`<td><span class="mono">o.koval</span><a class="cell-sub" href="/events?account=o.koval&amp;show=sign-ins" aria-label="All sign-ins of o.koval">All sign-ins of the person</a></td>` +
			`<td><span class="mono">198.51.100.7</span><a class="cell-sub" href="/events?address=198.51.100.7&amp;show=sign-ins" aria-label="All sign-ins from 198.51.100.7">All sign-ins from the address</a></td><td class="mono">chat</td>`,
		`<td>—</td><td>—</td><td>—</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if i, j := strings.Index(r.body, "2026-12-10T10:42"), strings.Index(r.body, "2026-12-10T09:41"); i < 0 || j < i {
		t.Error("the events are not newest first")
	}
	e.hasNot(r, "overview.events.none")
	if strings.Contains(r.body, "Only the newest") {
		t.Error("a short list says that it is cut")
	}

	// Every filter asks the core for its own types and marks itself.
	seen := map[string]bool{}
	for _, g := range eventGroups[1:] {
		if g.value == showSignins {
			continue // a selection of the history: TestEvents_SignIns
		}
		r = e.get(pathEvents + "?show=" + g.value)
		if r.Code != http.StatusOK || !reflect.DeepEqual(e.core.eventQuery.Types, g.types) || e.core.eventQuery.Limit != eventsShown {
			t.Errorf("show=%s: %d %+v", g.value, r.Code, e.core.eventQuery)
		}
		if !strings.Contains(r.body, `<a class="pill-link" href="/events?show=`+g.value+`" aria-current="true">`+e.text(g.key)+`</a>`) ||
			strings.Count(r.body, `aria-current="true"`) != 1 {
			t.Errorf("show=%s: the filter is not marked", g.value)
		}
		for _, typ := range g.types {
			if seen[typ] {
				t.Errorf("the type %s is in two filters", typ)
			}
			seen[typ] = true
		}
	}

	// A filter the page does not offer.
	calls := e.core.called("events")
	for _, target := range []string{"/events?show=nothing", "/events?show=Sign-ins", "/events?show=bind_ok"} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", target, r.Code)
		}
	}
	if e.core.called("events") != calls {
		t.Error("the core was asked for an unknown filter")
	}

	// A full page says that older events are not shown.
	e.core.set(func(f *fakeCore) {
		f.events = make([]core.Event, eventsShown)
		for i := range f.events {
			f.events[i] = core.Event{TS: day(12, 10, 9, 0).Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), Event: "bind_ok", Account: "j.smith"}
		}
	})
	r = e.get(pathEvents)
	if !strings.Contains(r.body, "Only the newest 200 events are shown.") || strings.Count(r.body, "<tr><td><time") != eventsShown {
		t.Error("a full page does not say that it is cut")
	}

	// Nothing to show; an event without a time keeps its row.
	e.core.set(func(f *fakeCore) { f.events = nil })
	e.has(e.get(pathEvents+"?show=attacks"), "overview.events.none")
}

func TestApps_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.set(func(f *fakeCore) {
		f.apps[0].Cache, f.apps[1].Cache, f.apps[2].Cache = "replica", "ttl", "none"
	})
	r := e.get(pathApps)
	for _, want := range []string{
		`<td><a class="cell-name mono" href="/apps/app?name=chat">chat</a><span class="cell-sub">Chat</span></td><td>File</td><td>6636</td><td class="right">1,108</td><td>Kept and updated<form method="post" action="/apps/sync">`,
		`<input type="hidden" name="app" value="chat"><button class="btn-plain btn-small" type="submit" aria-label="Update the directory copy now: chat">Update now</button></form></td><td>9 Jan 2027</td><td>Allowed</td></tr>`,
		`<td>File</td><td>6637</td><td class="right">212</td><td>Answers kept for a while</td><td>Ended</td><td>Allowed</td>`,
		`<td>File</td><td>6638</td><td class="right">—</td><td>Not kept</td><td>—</td><td>Read only</td>`,
		`<a href="/apps" aria-current="page">Applications</a>`, `<a href="/apps/logins">Technical logins</a>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	e.hasNot(r, "overview.apps.passwords", "overview.apps.second", "overview.apps.nopassword", "overview.apps.logins")

	// A kind of copy the page does not know is shown as it came, escaped;
	// so is a name for people.
	e.core.set(func(f *fakeCore) { f.apps[0].Cache, f.apps[0].Title = "<new>", "<b>Chat</b>" })
	if r = e.get(pathApps); !strings.Contains(r.body, "<td>&lt;new&gt;</td>") || !strings.Contains(r.body, "&lt;b&gt;Chat&lt;/b&gt;") {
		t.Error("an unknown kind of copy or a name is not shown escaped")
	}

	e.core.set(func(f *fakeCore) { f.apps = nil })
	r = e.get(pathApps)
	e.has(r, "overview.apps.none")
	if strings.Contains(r.body, "<table") {
		t.Error("an empty page has a table")
	}
}

// TestApps_Proxy: in proxy mode the pages of applications say nothing
// about own passwords (scenario 97).
func TestApps_Proxy(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.core.mode, e.lang = core.ModeProxy, langHeader[lang]
		e.signIn()
		r := e.get(pathApps)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		e.hasNot(r, "overview.apps.passwords", "overview.apps.second", "apps.date.title", "overview.apps.nopassword")
		e.has(r, "apps.col.app", "overview.apps.port", "apps.col.people", "apps.col.copy")
		r = e.get(appHref("chat"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		e.hasNot(r, "apps.date.title", "apps.tech.title")
		e.has(r, "apps.who.title", "apps.field.title", "apps.settings.title")
	}
}

func TestAdmins_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathAdmins)
	for _, want := range []string{
		`<h2 id="ad-h">Administrators · 1</h2>`, `<h2 id="op-h">Operators · 1</h2>`, `<h2 id="vw-h">Viewers · 1</h2>`,
		`<td><span class="cell-name mono">j.smith</span></td><td>Connected</td><td>Never</td>`,
		`<td><span class="cell-name mono">m.bondar</span></td><td>Link created, valid until 11:00</td><td>Never</td>`,
		`<span class="cell-name mono">s.lee</span><span class="cell-sub"><span class="chip">`, `<td>Not connected</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	e.has(r, "admins.note", "admins.lead")
	e.hasNot(r, "admins.col.password", "admins.lost.lead")
	if strings.Contains(r.body, "key-j.smith") {
		t.Error("the page shows the key of an account")
	}

	// Vault and standalone: the column of the console password, where the
	// link for the first sign-in shows; an app connected on the password
	// page alone does not open the console. The last sign-in is the time
	// for today and the date for another day.
	set := testNow.AddDate(0, 0, -3)
	today, before := testNow.Add(-time.Hour), testNow.AddDate(0, 0, -20)
	e.core.set(func(f *fakeCore) {
		f.admins = []core.Admin{
			{Account: "j.smith", Role: core.RoleAdmin, Access: core.AccessOK, TOTP: true, TOTPOrigin: "link", ConsolePassword: &set, ConsolePasswordApplies: true, LastConsole: &today},
			{Account: "o.koval", Role: core.RoleViewer, Access: core.AccessOK, TOTP: true, TOTPOrigin: "self", ConsolePasswordApplies: true, LastConsole: &before},
			{Account: "m.bondar", Role: core.RoleViewer, Access: core.AccessOK, ConsolePasswordApplies: true,
				Link: &core.LinkInfo{Purpose: purposeConsole, Expires: day(12, 10, 11, 0)}},
		}
	})
	r = e.get(pathAdmins)
	for _, want := range []string{
		`<th scope="col">Admin panel password</th>`, `<h2 id="vw-h">Viewers · 2</h2>`,
		`<span class="cell-name mono">j.smith</span></td><td>Set</td><td>Connected</td><td><time datetime="` + today.UTC().Format(time.RFC3339) + `">today, ` + today.Local().Format("15:04") + `</time></td>`,
		`<span class="cell-name mono">o.koval</span></td><td>Not set</td><td>Connected on the user page only</td><td><time datetime="` + before.UTC().Format(time.RFC3339) + `">20 Nov</time></td>`,
		`<span class="cell-name mono">m.bondar</span></td><td>Link created, valid until 11:00</td><td>Not connected</td><td>Never</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if !strings.Contains(r.body, `id="ad-h"`) || strings.Contains(r.body, `id="op-h"`) {
		t.Error("a section is shown without administrators of its role, or the other way round")
	}

	// A blocked administrator, a role the page does not know.
	e.core.set(func(f *fakeCore) {
		f.admins = []core.Admin{{Account: "x.new", Role: "<auditor>", Access: core.AccessOK, Blocked: true}}
	})
	r = e.get(pathAdmins)
	if !strings.Contains(r.body, `<h2 id="rl-0">&lt;auditor&gt; · 1</h2>`) || !strings.Contains(r.body, `<span class="cell-name mono">x.new</span><span class="cell-sub"><span class="chip chip-bad">`) {
		t.Error("a blocked administrator with an unknown role is not shown")
	}

	// Lost access: what happened, when, and when the data leave; a role
	// the page does not know keeps its name.
	since, deletes := day(12, 2, 9, 0), time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	e.core.set(func(f *fakeCore) {
		f.lostAdmins = []core.LostAdmin{
			{Account: "m.bondar", Key: "key-m.bondar", Role: core.RoleOperator, Group: "aldap-operators", State: core.LostActive, Since: since, Deletes: &deletes},
			{Account: "o.koval", Role: core.RoleViewer, State: core.LostActive, Since: since},
			{Account: "s.lee", Role: core.RoleAdmin, State: core.LostDisabled, Since: since},
			{Account: "a.marchenko", Role: core.RoleViewer, State: core.LostExpired, Since: since},
			{Account: "i.shevchenko", Role: "<auditor>", State: core.LostGone, Since: since},
			{Account: "x.new", Role: core.RoleViewer, Since: since},
			{Account: "p.waits", Key: "key-p.waits", Role: core.RoleAdmin, Waiting: true, Since: since},
		}
	})
	r = e.get(pathAdmins)
	e.has(r, "admins.wait.title", "admins.wait.lead", "admins.wait.confirm")
	for _, want := range []string{
		// Who waits for a confirmation is a section of its own.
		`<span class="cell-name mono">p.waits</span></td><td>Administrator</td><td><time datetime="` + since.UTC().Format(time.RFC3339) + `">2 Dec 2026</time></td><td><form method="post" action="/admins/lost">`,
		`<input type="hidden" name="account" value="key-p.waits"><button class="btn-plain btn-small" type="submit" aria-label="Confirm that p.waits has no role any more">`,
		`<h2 id="lo-h">Lost access · 6</h2>`,
		`<span class="cell-name mono">m.bondar</span></td><td>Operator</td><td>Removed from the directory group aldap-operators</td><td><time datetime="` + since.UTC().Format(time.RFC3339) + `">2 Dec 2026</time></td><td>1 Jan 2027</td>`,
		`<td>Viewer</td><td>Removed from the role group in the directory</td>`,
		`<td>Administrator</td><td>Disabled in the directory</td>`,
		`<td>The account ended in the directory</td>`,
		`<td>&lt;auditor&gt;</td><td>Deleted from the directory</td>`,
		`<td>Not checked in the directory yet</td><td><time datetime="` + since.UTC().Format(time.RFC3339) + `">2 Dec 2026</time></td><td>—</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	e.has(r, "admins.lost.lead")
	if strings.Contains(r.body, "key-m.bondar") || strings.Count(r.body, "key-p.waits") != 1 {
		t.Error("the page shows the key of an account")
	}

	// Nobody has a role, or nothing is configured for it: the page says
	// what administrators from the directory need.
	e.core.set(func(f *fakeCore) { f.noStore = true })
	r = e.get(pathAdmins)
	if r.Code != http.StatusOK || strings.Contains(r.body, "<table") {
		t.Fatalf("without a storage: %d", r.Code)
	}
	e.has(r, "admins.none", "admins.note")
}

// TestSettings_States: a console that may not change the settings shows
// the values in force, without a field; a role below admin does not open
// the page.
func TestSettings_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.role = core.RoleOperator
	e.signIn()
	if r := e.get(pathSettings); r.Code != http.StatusForbidden {
		t.Errorf("an operator: %d", r.Code)
	}
	e = newEnv(t)
	e.core.set(func(f *fakeCore) { f.settings.Editable = nil })
	e.signIn()
	r := e.get(pathSettings)
	for _, want := range []string{
		`<dt><span class="strong">Shortest password</span><span class="small muted">A new password must have at least this many characters.</span><span class="small muted">Default value</span></dt>`,
		`<dd>15 characters</dd>`, `<dd>128 characters</dd>`, `<dd>5 previous passwords</dd>`, `<dd>30 minutes</dd>`,
		`<dd>Words</dd>`, `<dd>5</dd>`, `<dd>20 characters</dd>`, `<dd>Example Org</dd>`, `<dd>help@example.org</dd>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if yes, no := strings.Count(r.body, "<dd>Yes</dd>"), strings.Count(r.body, "<dd>No</dd>"); yes != 1 || no != 6 {
		t.Errorf("%d switches on and %d off", yes, no)
	}
	e.has(r, "settings.policy.title", "settings.links.title", "settings.generator.title", "settings.page.title")
	e.hasNot(r, "settings.min_length.warning", "settings.breached.warning")
	if strings.Contains(r.body, "<form class=\"field") || strings.Contains(r.body, "<input class") {
		t.Error("the page has a field")
	}

	// Values weaker than recommended carry their warnings.
	e.core.set(func(f *fakeCore) {
		p := f.settings.Policy
		p.Effective = core.Policy{MinLength: 8, MaxLength: 64, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSymbol: true, ASCIIOnly: true}
		p.Configured = p.Effective
		p.Warnings = []string{"min_length", "breached_check", "something new"}
		f.settings.Link.EffectiveS, f.settings.Link.ConfiguredS = 7200, 7200
		f.settings.Page.Effective = core.UserPageSettings{Generator: core.Generator{Kind: "chars", Words: 4, Length: 24}}
		f.settings.Page.Configured = f.settings.Page.Effective
	})
	r = e.get(pathSettings)
	for _, want := range []string{
		`<dd>8 characters<span class="setting-warn">`, `Shorter than the recommended 15 characters.`,
		`New passwords are not compared with the list of leaked passwords.`,
		`<dd>64 characters</dd>`, `<dd>Not checked</dd>`, `<dd>2 hours</dd>`, `<dd>Characters</dd>`, `<dd>24 characters</dd>`, `<dd>—</dd>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if yes, no := strings.Count(r.body, "<dd>Yes</dd>"), strings.Count(r.body, "<dd>No</dd>"); yes != 5 || no != 2 {
		t.Errorf("%d switches on and %d off", yes, no)
	}
	if strings.Contains(r.body, "something new") || strings.Contains(r.body, "15 characters<") {
		t.Error("the page shows an unknown warning or a value that is not in force")
	}

	// Without a storage the lifetime of links is all the core answers.
	e.core.set(func(f *fakeCore) { f.noStore = true })
	r = e.get(pathSettings)
	if r.Code != http.StatusOK {
		t.Fatalf("without a storage: %d", r.Code)
	}
	e.has(r, "settings.links.title")
	e.hasNot(r, "settings.policy.title", "settings.generator.title", "settings.page.title")
}

// TestSettings_Proxy: in proxy mode the page has only the lifetime of
// links (scenario 97).
func TestSettings_Proxy(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.core.mode, e.lang = core.ModeProxy, langHeader[lang]
		e.signIn()
		r := e.get(pathSettings)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		e.has(r, "settings.links.title", "settings.link.label")
		e.hasNot(r, "settings.policy.title", "settings.generator.title", "settings.page.title", "settings.min_length.label")
	}
}

// TestOverview_LinksToPages: the overview leads to the full lists.
func TestOverview_LinksToPages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	for _, want := range []string{`href="/locks"`, `href="/events"`, `href="/users"`, `href="/apps"`, `href="/admins"`, `href="/settings"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the overview lacks %s", want)
		}
	}
	e.has(r, "overview.blocks.all", "overview.events.all")
}

// TestUsers_MovedFilter: the list offers the moved users without a
// password only in standalone and only while there are any; outside
// standalone its address is not found.
func TestUsers_MovedFilter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	if r := e.get("/users?filter=moved_no_password"); r.Code != http.StatusNotFound || e.core.called("users") != 0 {
		t.Errorf("vault: %d", r.Code)
	}
	d := dirEnv(t, "en")
	d.core.set(func(f *fakeCore) { f.users.Counts[core.FilterMovedNoPassword] = 0 })
	if r := d.get(pathUsers); strings.Contains(r.body, "moved_no_password") {
		t.Error("a filter of nobody")
	}
	d.core.set(func(f *fakeCore) { f.users.Counts[core.FilterMovedNoPassword] = 125 })
	if r := d.get(pathUsers); !strings.Contains(r.body, `<a class="pill-link" href="/users?filter=moved_no_password">Moved, no password · 125</a>`) {
		t.Error("the list lacks the filter")
	}
	d.core.set(func(f *fakeCore) { f.users.Counts[core.FilterMovedNoPassword] = 0 })
	r := d.get("/users?filter=moved_no_password")
	if r.Code != http.StatusOK || d.core.userQuery.Filter != core.FilterMovedNoPassword ||
		!strings.Contains(r.body, `href="/users?filter=moved_no_password" aria-current="true">Moved, no password · 0</a>`) {
		t.Errorf("the chosen filter: %d %+v", r.Code, d.core.userQuery)
	}
}

// TestCard_PasswordStates: the card says where the own password came
// from and whether it must be changed, and for a moved user without one
// until when signing in with the password of the server keeps it.
func TestCard_PasswordStates(t *testing.T) {
	t.Parallel()
	future, past := dirNow.Add(40*24*time.Hour), dirNow.Add(-time.Hour)
	const (
		kept  = "user.password.captured"
		moved = "user.password.moved"
		must  = "user.password.must_note"
		until = "user.password.capture_until"
	)
	cases := []struct {
		name  string
		own   bool
		moved bool
		pw    *core.PasswordInfo
		until *time.Time
		notes []string
		chip  bool
	}{
		{"kept, must change", true, true, &core.PasswordInfo{Via: core.ViaCapture, MustChange: true}, nil, []string{kept, must}, true},
		{"kept", true, true, &core.PasswordInfo{Via: core.ViaCapture}, nil, []string{kept}, false},
		{"imported", true, true, &core.PasswordInfo{Via: core.ViaImport, Imported: true}, nil, []string{moved}, false},
		{"imported, must change", true, true, &core.PasswordInfo{Via: core.ViaImport, MustChange: true}, nil, []string{moved, must}, true},
		{"set with a link", true, false, &core.PasswordInfo{Via: "link"}, nil, nil, false},
		{"moved, kept until", false, true, nil, &future, []string{until}, false},
		{"moved, the day passed", false, true, nil, &past, nil, false},
		{"no password, a stale mark", false, false, &core.PasswordInfo{Via: core.ViaCapture, MustChange: true}, nil, nil, false},
	}
	for _, tc := range cases {
		e := dirEnv(t, "en")
		e.core.set(func(f *fakeCore) {
			c := f.dir.cards[idKoval]
			acct := *c.Account
			acct.OwnPassword, acct.Moved, acct.Password, acct.CaptureUntil = tc.own, tc.moved, tc.pw, tc.until
			if !tc.own {
				acct.PasswordSet = nil
			}
			c.Account = &acct
			f.dir.cards[idKoval] = c
		})
		r := e.get(dirUserHref(idKoval))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", tc.name, r.Code)
		}
		var want []string
		for _, key := range tc.notes {
			want = append(want, strings.ReplaceAll(e.text(key), "{date}", "22 Jan 2027"))
		}
		if len(want) > 0 && !strings.Contains(r.body, `<span class="small muted">`+template.HTMLEscapeString(strings.Join(want, " "))+`</span>`) {
			t.Errorf("%s: no note %q", tc.name, strings.Join(want, " "))
		}
		for _, key := range []string{kept, moved, must, until} {
			text := strings.SplitN(e.text(key), "{", 2)[0]
			if strings.Contains(r.body, template.HTMLEscapeString(text)) != slices.Contains(tc.notes, key) {
				t.Errorf("%s: %s shown is not %v", tc.name, key, slices.Contains(tc.notes, key))
			}
		}
		if got := strings.Contains(r.body, "chip chip-warn") && strings.Contains(r.body, e.text("user.password.must_change")); got != tc.chip {
			t.Errorf("%s: the chip «Must be changed» is %v", tc.name, got)
		}
	}
}
