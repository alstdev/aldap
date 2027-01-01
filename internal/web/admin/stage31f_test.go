package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// appsMockupState puts the sample applications into the state of the
// mockups of Stage 31: copies of chat and wiki, and dates of their
// transition periods. The administrator of the mockups closed the
// explanation of the ways to confirm a sign-in.
func appsMockupState(f *fakeCore) {
	f.drafts.seen = []string{core.GuideApproveMode}
	last := time.Date(2027, 6, 30, 12, 0, 0, 0, time.UTC)
	f.apps[0].Cache, f.apps[1].Cache, f.apps[2].Cache = "replica", "replica", "none"
	f.apps[0].Transition = &core.Transition{Until: &last, Active: true, Editable: true, Later: true}
	f.apps[1].Transition.Overridden = true
}

// TestApps_MatchMockups compares the pages of the applications with
// their mockups in both languages (SPEC §32.9).
func TestApps_MatchMockups(t *testing.T) {
	cases := []struct {
		mockup, path string
		setup        func(f *fakeCore)
	}{
		{"admin-apps.html", pathApps, appsMockupState},
		{"admin-app.html", appHref("wiki"), func(f *fakeCore) {
			appsMockupState(f)
			last := time.Date(2027, 6, 30, 12, 0, 0, 0, time.UTC)
			f.apps[1].Transition = &core.Transition{Until: &last, Active: true, Editable: true, Later: true, Overridden: true}
		}},
		{"admin-tech-accounts.html", pathTechLogins, appsMockupState},
	}
	skip := map[string]string{"en": "Skip to content", "uk": "Перейти до вмісту"}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			t.Run(lang+"/"+tc.mockup, func(t *testing.T) {
				e := newEnv(t)
				e.lang = langHeader[lang]
				e.core.set(tc.setup)
				e.signIn()
				r := e.get(tc.path)
				if r.Code != http.StatusOK {
					t.Fatalf("%d", r.Code)
				}
				webtest.CheckNoInline(t, lang+tc.path, r.body)
				sameText(t, lang+"/"+tc.mockup, pageText(r.body, false), mockupText(t, lang, tc.mockup), nil, []string{skip[lang]})
			})
		}
	}
}

// TestApp_People: the page of an application lists its people with a
// search and pages; an application without a copy says why it has none.
func TestApp_People(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(appsMockupState)
	e.signIn()
	r := e.get(appHref("wiki") + "&q=koval&page=2")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	if q := e.core.userQuery; q.App != "wiki" || q.Q != "koval" || q.Page != 2 || q.PerPage != appPeoplePerPage || q.Filter != core.FilterAll {
		t.Errorf("the query is %+v", q)
	}
	for _, want := range []string{`<input type="hidden" name="name" value="wiki">`, `value="koval"`,
		`href="/apps/app?name=wiki&amp;q=koval#pp-h"`, `<a class="cell-name mono" href="/users/card?account=CN%3DOlena`,
		`<td>Group wiki-users</td>`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	// No copy: no people, and the list is not asked for.
	before := e.core.called("users")
	r = e.get(appHref("crm"))
	e.has(r, "apps.people.no_copy")
	if e.core.called("users") != before || strings.Contains(r.body, `name="q"`) {
		t.Error("an application without a copy lists people")
	}

	// Addresses the page never links.
	for _, target := range []string{pathApp, pathApp + "?name=", appHref(strings.Repeat("a", 129)), appHref("wiki") + "&page=0", appHref("wiki") + "&page=x",
		appHref("wiki") + "&q=" + strings.Repeat("a", maxSearchLen+1), appHref("nope")} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
}

// TestApp_Check: an administrator checks what an application sees; the
// values are checked before the core is asked, and the answer is shown
// on the page with the form kept.
func TestApp_Check(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(appHref("wiki"))
	e.has(r, "apps.test.title", "apps.test.run")
	e.hasNot(r, "apps.test.result")

	r = e.act(pathAppTest, url.Values{"app": {"wiki"}, "filter": {" (uid=j.smith) "}, "base": {"dc=example,dc=org"}, "scope": {"one"}, "attrs": {"uid, mail"}})
	if r.Code != http.StatusOK || e.core.called("app-test wiki (uid=j.smith)") != 1 {
		t.Fatalf("%d; calls %v", r.Code, e.core.calls)
	}
	e.has(r, "apps.test.result")
	for _, want := range []string{e.text("apps.test.denied", "attrs", "userPassword"), "(&amp;(uid=j.smith)(memberOf=CN=wiki-users,OU=Groups,DC=example,DC=org))",
		`<span class="mono small">uid=j.smith,dc=example,dc=org</span>`, `<dt class="mono">mail</dt><dd>j.smith@example.org</dd>`,
		`value="(uid=j.smith)"`, `<option value="one" selected>`, `value="uid, mail"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the answer lacks %s", want)
		}
	}
	if !strings.Contains(r.body, e.h.Renderer().Bundle().Catalog(ui.PickLang("", e.lang)).N("apps.test.found", 1)) {
		t.Error("the answer does not count the entries")
	}

	// Values the core is not asked with.
	before := e.core.called("app-test")
	for name, form := range map[string]url.Values{
		"no filter":      {"app": {"wiki"}, "filter": {""}},
		"not a filter":   {"app": {"wiki"}, "filter": {"uid=j.smith"}},
		"a long filter":  {"app": {"wiki"}, "filter": {"(" + strings.Repeat("a", maxTestFilter) + ")"}},
		"a long base":    {"app": {"wiki"}, "filter": {"(uid=a)"}, "base": {strings.Repeat("a", maxTestBase+1)}},
		"too many attrs": {"app": {"wiki"}, "filter": {"(uid=a)"}, "attrs": {strings.Repeat("a ", maxTestAttrs+1)}},
	} {
		r := e.act(pathAppTest, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if e.core.called("app-test") != before {
		t.Error("the core was asked with values the form refuses")
	}
	// A filter the core refuses: the form again with its message.
	r = e.act(pathAppTest, url.Values{"app": {"wiki"}, "filter": {"(uid"}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, e.text("apps.test.filter_error")) {
		t.Errorf("a refused filter: %d", r.Code)
	}
	// An unknown application, and a form without one.
	if r := e.act(pathAppTest, url.Values{"filter": {"(uid=a)"}}); r.Code != http.StatusBadRequest {
		t.Errorf("no application: %d", r.Code)
	}

	// An operator and a viewer have no form.
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := actionEnv(t, role)
		if r := e.get(appHref("wiki")); strings.Contains(r.body, `action="/apps/test"`) {
			t.Errorf("%s: the page offers the check", role)
		}
	}
}

// TestUsers_AppFilter: the list of users is narrowed to the people of an
// application, and every link of the list keeps it.
func TestUsers_AppFilter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathUsers + "?app=wiki&q=a")
	if r.Code != http.StatusOK || e.core.userQuery.App != "wiki" {
		t.Fatalf("%d, query %+v", r.Code, e.core.userQuery)
	}
	for _, want := range []string{`<option value="wiki" selected>wiki — Wiki</option>`, `href="/users?app=wiki&amp;filter=blocked&amp;q=a"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the list lacks %s", want)
		}
	}
	if r := e.get(pathUsers + "?app=" + strings.Repeat("a", 129)); r.Code != http.StatusNotFound {
		t.Errorf("a long name: %d", r.Code)
	}
	e.core.failWith("users", coreError(http.StatusNotFound, "not_found"))
	if r := e.get(pathUsers + "?app=nope"); r.Code != http.StatusNotFound {
		t.Errorf("an unknown application: %d", r.Code)
	}
}

// TestTechLogins_States: failed attempts stand out; a list without
// technical logins says so.
func TestTechLogins_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathTechLogins)
	for _, want := range []string{`<span class="event-warn">3</span>`, `<td class="right">0</td>`, `<a href="/apps/logins" aria-current="page">`,
		`<time datetime="2026-12-09T23:15:00Z">`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	e.core.set(func(f *fakeCore) { f.apps = nil })
	e.has(e.get(pathTechLogins), "apps.logins.none")
}

// TestWhoText: the sentence of who an application includes.
func TestWhoText(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	base := &panelPage{Page: e.h.render.NewPage(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), "")}
	cases := []struct {
		name string
		sel  core.Selection
		want string
	}{
		{"everyone", core.Selection{}, "People in the whole directory."},
		{"a subtree", core.Selection{Sources: []core.Search{{Base: "ou=staff,dc=example,dc=org"}}},
			"People in the subtree ou=staff,dc=example,dc=org."},
		{"nested group", core.Selection{Sources: []core.Search{{Base: "dc=example,dc=org"}}, Groups: []string{"cn=wiki-users,dc=example,dc=org"}, Nested: true},
			"People in the subtree dc=example,dc=org who are members of the directory group wiki-users, directly or through other groups."},
		{"everything", core.Selection{Sources: []core.Search{{Base: "ou=a,dc=example,dc=org", Filter: "(x=1)"}, {Base: "ou=b,dc=example,dc=org"}},
			Groups: []string{"cn=a,dc=example,dc=org", "cn=b,dc=example,dc=org"}, AnyGroups: []string{"cn=c,dc=example,dc=org"}, Conditions: []string{"(title=*)"},
			Exclude: "(uid=svc*)", DisabledExcluded: true},
			"People in the subtrees ou=a,dc=example,dc=org; ou=b,dc=example,dc=org who are members of each of the directory groups a, b and " +
				"who are members of one of the directory groups c and who match (title=*). Some subtrees have a filter of their own. " +
				"People who match (uid=svc*) are not included. Accounts disabled in the directory are not included."},
	}
	for _, tc := range cases {
		if got := whoText(base, &tc.sel); got != tc.want {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}

// TestDirectory_DateOfBirth: the form of a user sends the date of birth;
// a date the core refuses is named at its field with what to enter, and
// the value sent is kept (TESTING 232).
func TestDirectory_DateOfBirth(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	form := newUserForm()
	form.Set("uid", "n.new")
	form.Set("dob", "1990-02-30")
	r := e.act(pathDirUserNew, form)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="dob-error"`) || !strings.Contains(r.body, `value="1990-02-30"`) {
		t.Fatalf("impossible date: %d", r.Code)
	}
	e.has(r, "dir.form.error.dob")
	form.Set("dob", "1990-04-12")
	if r := e.act(pathDirUserNew, form); r.Code != http.StatusSeeOther {
		t.Fatalf("a date: %d", r.Code)
	}
	var got string
	e.core.set(func(f *fakeCore) { got = deref(f.dir.userIn.DateOfBirth) })
	if got != "1990-04-12" {
		t.Errorf("the core got %q", got)
	}
	card := e.get(dirUserHref(idKoval))
	if !strings.Contains(card.body, "12 Apr 1990") {
		t.Error("the card lacks the date of birth")
	}
}

// TestTechLogins_ManyAddresses: the page names the latest addresses with
// refused sign-ins of a technical login and tells how many it leaves out.
func TestTechLogins_ManyAddresses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	l := core.TechLogin{Profile: "crm", Failures: 25, Since: testNow}
	for i := range 25 {
		l.Addresses = append(l.Addresses, core.AddressFailures{Address: fmt.Sprintf("192.0.2.%d", 200+i), Failures: 1, Last: testNow.Add(-time.Duration(i) * time.Minute)})
	}
	p := &panelPage{Page: e.h.render.NewPage(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), "")}
	v := loginOf(p, &l)
	if len(v.From) != maxLoginFrom || v.From[0].Address != "192.0.2.200" || !strings.Contains(v.More, "15") {
		t.Errorf("%d addresses, more %q", len(v.From), v.More)
	}
}
