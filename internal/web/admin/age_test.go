package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// sampleAges is a list of the age of passwords: a main password and a
// console password that expire soon, a password of wiki that expired.
func sampleAges() core.PasswordExpiryList {
	soon, later, gone := day(12, 14, 9, 0), day(12, 20, 9, 0), day(12, 1, 9, 0)
	return core.PasswordExpiryList{On: true, Expiring: 2, Expired: 1, Passwords: []core.PasswordExpiry{
		{Account: "o.koval", Kind: core.AgeKindApp, Profile: "wiki", State: core.AgeExpired, Date: &gone},
		{Account: "j.doe", Kind: core.AgeKindMain, State: core.AgeDate, Date: &soon},
		{Account: "m.bondar", Kind: core.AgeKindConsole, State: core.AgeDate, Date: &later},
	}}
}

// ageEnv is a signed-in console with the sample list of the age.
func ageEnv(t *testing.T, role string) *env {
	t.Helper()
	e := newEnv(t)
	e.core.role = role
	e.core.set(func(f *fakeCore) { f.ages = sampleAges() })
	e.signIn()
	return e
}

// TestPasswordAge_List: the list shows the passwords whose age ends soon
// or ended, by kind and by state, to every role; an address the page
// never links is refused.
func TestPasswordAge_List(t *testing.T) {
	t.Parallel()
	e := ageEnv(t, core.RoleViewer)
	cases := []struct {
		name     string
		path     string
		status   int
		kind     string
		accounts []string
		absent   []string
	}{
		{"all", pathPasswordAge, http.StatusOK, "", []string{"o.koval", "j.doe", "m.bondar"}, nil},
		{"expired", pathPasswordAge + "?state=expired", http.StatusOK, "", []string{"o.koval"}, []string{"j.doe", "m.bondar"}},
		{"expiring", pathPasswordAge + "?state=expiring", http.StatusOK, "", []string{"j.doe", "m.bondar"}, []string{"o.koval"}},
		{"main", pathPasswordAge + "?kind=main", http.StatusOK, core.AgeKindMain, []string{"j.doe"}, []string{"o.koval", "m.bondar"}},
		{"app expired", pathPasswordAge + "?kind=app&state=expired", http.StatusOK, core.AgeKindApp, []string{"o.koval"}, []string{"j.doe"}},
		{"unknown kind", pathPasswordAge + "?kind=other", http.StatusNotFound, "", nil, nil},
		{"unknown state", pathPasswordAge + "?state=locked", http.StatusNotFound, "", nil, nil},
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
		if q := e.core.ageQuery; q.Kind != tc.kind || q.Account != "" || q.Within != nil {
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

	// Every row names its password, the application by its title, its
	// state and its date, and opens the card of the person.
	r := e.get(pathPasswordAge)
	e.has(r, "age.title", "age.lead", "age.kind.main_one", "age.kind.console_one", "age.kind.app_one", "age.state.expired", "age.state.expiring")
	for _, want := range []string{`<span class="cell-sub">Wiki</span>`, `<time datetime="2026-12-01T09:00:00Z">`, `href="` + template.HTMLEscapeString(cardHref("j.doe")) + `"`,
		`href="/users/password-age" aria-current="true"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the list lacks %s", want)
		}
	}
	if strings.Contains(r.body, `href="/users/password-age?state=expired" aria-current="true"`) {
		t.Error("a filter that is not chosen is marked")
	}
	// The counts of the filters are of the kind chosen.
	r = e.get(pathPasswordAge + "?kind=main")
	for _, s := range []struct{ key, n string }{{"age.filter.all", "1"}, {"age.filter.expiring", "1"}, {"age.filter.expired", "0"}} {
		if !strings.Contains(r.body, template.HTMLEscapeString(e.text("users.filter.count", "name", e.text(s.key), "n", s.n))) {
			t.Errorf("the filter %s does not count %s", s.key, s.n)
		}
	}
	if !strings.Contains(r.body, `href="/users/password-age?kind=main&amp;state=expired"`) {
		t.Error("a filter of the state drops the kind")
	}
}

// TestPasswordAge_Empty: an empty list says why, and only the role
// admin is led to the limits when none is set; without own passwords
// the page does not exist.
func TestPasswordAge_Empty(t *testing.T) {
	expiring := sampleAges()
	expiring.Passwords = expiring.Passwords[1:]
	cases := []struct {
		name     string
		role     string
		list     core.PasswordExpiryList
		path     string
		key      string
		settings bool
	}{
		{"nothing soon", core.RoleViewer, core.PasswordExpiryList{On: true}, pathPasswordAge, "age.none", false},
		{"none expired", core.RoleViewer, expiring, pathPasswordAge + "?state=expired", "age.none_expired", false},
		{"no limit, admin", core.RoleAdmin, core.PasswordExpiryList{}, pathPasswordAge, "age.none_off", true},
		{"no limit, operator", core.RoleOperator, core.PasswordExpiryList{}, pathPasswordAge, "age.none_off", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.core.role = tc.role
			e.core.set(func(f *fakeCore) { f.ages = tc.list })
			e.signIn()
			r := e.get(tc.path)
			if r.Code != http.StatusOK {
				t.Fatalf("%d", r.Code)
			}
			e.has(r, tc.key)
			if strings.Contains(r.body, "<table") {
				t.Error("an empty list has a table")
			}
			if got := strings.Contains(r.body, `href="/settings#s-max_age"`); got != tc.settings {
				t.Errorf("link to the settings: %v", got)
			}
		})
	}
	t.Run("proxy", func(t *testing.T) {
		e := newEnv(t)
		e.core.mode = core.ModeProxy
		e.signIn()
		if r := e.get(pathPasswordAge); r.Code != http.StatusNotFound {
			t.Errorf("%d", r.Code)
		}
		e.hasNot(e.get(pathUsers), "users.age")
	})
}

// TestPasswordAge_Links: the users page and the tile of the overview
// lead to the list; the tile counts every password and marks expired
// ones.
func TestPasswordAge_Links(t *testing.T) {
	t.Parallel()
	e := ageEnv(t, core.RoleViewer)
	r := e.get(pathUsers)
	e.has(r, "users.age")
	if !strings.Contains(r.body, `<a class="btn-plain" href="/users/password-age">`) {
		t.Error("the users page does not lead to the list")
	}
	e.hasNot(e.get(pathHome), "overview.age.title")

	cases := []struct {
		name string
		age  core.OverviewAge
		bad  bool
	}{
		{"expired", core.OverviewAge{Expiring: 2, Expired: 1}, true},
		{"soon only", core.OverviewAge{Expiring: 3}, false},
	}
	for _, tc := range cases {
		e.core.set(func(f *fakeCore) { f.overview.PasswordAge = &tc.age })
		r := e.get(pathHome)
		e.has(r, "overview.age.title", "overview.age.all")
		expired := template.HTMLEscapeString(e.text("overview.age.expired", "n", strconv.Itoa(tc.age.Expired)))
		if !strings.Contains(r.body, template.HTMLEscapeString(e.text("overview.age.expiring", "n", strconv.Itoa(tc.age.Expiring)))) ||
			!strings.Contains(r.body, expired) {
			t.Errorf("%s: the tile does not count", tc.name)
		}
		if got := strings.Contains(r.body, `<span class="strong">`+expired+`</span>`); got != tc.bad {
			t.Errorf("%s: expired marked %v", tc.name, got)
		}
		if !strings.Contains(r.body, `href="/users/password-age"`) {
			t.Errorf("%s: the tile does not lead to the list", tc.name)
		}
	}
}

// ageSettings are the limits of the age of the samples: none set, a
// warning of 14 days.
func ageSettings() core.AgeSettings {
	return core.AgeSettings{ConfiguredWarningS: 14 * daySeconds, WarningS: 14 * daySeconds,
		MinMaxS: daySeconds, MaxMaxS: 3650 * daySeconds, MinWarningS: daySeconds, MaxWarningS: 90 * daySeconds}
}

// ageValues is the form of the settings with the fields of the age.
func ageValues(maxAge, consoleMaxAge, warning string) url.Values {
	v := settingsValues()
	v.Set(fieldMaxAge, maxAge)
	v.Set(fieldConsoleMaxAge, consoleMaxAge)
	v.Set(fieldExpireWarning, warning)
	return v
}

// TestPasswordAge_Settings: the limits are fields of the group policy in
// days; a limit that is on carries the warning, only changed values are
// stored, values out of bounds never reach the core and a value the
// core refuses marks its field.
func TestPasswordAge_Settings(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(pathSettings)
	e.hasNot(r, "settings.max_age.label")
	e.core.set(func(f *fakeCore) { f.settings.Policy.Age = ageSettings() })
	r = e.get(pathSettings)
	webtest.CheckNoInline(t, "settings", r.body)
	for _, want := range []string{
		`name="max_age" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="0"`,
		`name="console_max_age" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="0"`,
		`name="expire_warning" type="number" inputmode="numeric" min="1" max="90" step="1" required value="14"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.has(r, "settings.max_age.label", "settings.console_max_age.label", "settings.expire_warning.label", "settings.unit.days")
	e.hasNot(r, "settings.age.warning")

	cases := []struct {
		name                   string
		form                   url.Values
		maxAge, console, alert *int64
	}{
		{"nothing changed", ageValues("0", "0", "14"), nil, nil, nil},
		{"main limit", ageValues("90", "0", "14"), ptr(90 * daySeconds), nil, nil},
		{"console limit and warning", ageValues("0", "365", "30"), nil, ptr(365 * daySeconds), ptr(30 * daySeconds)},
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
		if !eq(o.MaxAge, tc.maxAge) || !eq(o.ConsoleMaxAge, tc.console) || !eq(o.ExpireWarning, tc.alert) {
			t.Errorf("%s: stored %v %v %v", tc.name, o.MaxAge, o.ConsoleMaxAge, o.ExpireWarning)
		}
	}

	// Out of bounds: the field is marked and the core is not asked.
	before := e.core.called("settings-put")
	for _, form := range []url.Values{ageValues("3651", "0", "14"), ageValues("0", "-1", "14"), ageValues("0", "0", "0"), ageValues("0", "0", "91"), ageValues("x", "0", "14")} {
		r := e.act(pathSettings, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `class="field-error"`) {
			t.Errorf("%v: %d", form, r.Code)
		}
	}
	if n := e.core.called("settings-put"); n != before {
		t.Errorf("refused values reached the core %d times", n-before)
	}

	// A value the core refuses marks its field; the text of the core is
	// not shown.
	e.core.failWith("settings-put", &core.Error{Status: http.StatusBadRequest, Code: "bad_request",
		Message: "vault.policy.console_max_age: must be 0 (no limit) or between 24h and 87600h"})
	r = e.act(pathSettings, ageValues("0", "30", "14"))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `<span class="field-error" id="s-console_max_age-error">`) ||
		strings.Contains(r.body, `id="s-max_age-error"`) || strings.Contains(r.body, "87600h") {
		t.Errorf("a limit the core refused: %d", r.Code)
	}

	// A limit in force carries the warning; a saved value shows in the
	// field.
	e.core.set(func(f *fakeCore) {
		f.settings.Policy.Age.MaxS = 90 * daySeconds
		f.settings.Policy.Stored.MaxAge = ptr(90 * daySeconds)
		f.settings.Policy.Warnings = []string{core.WarningMaxAge}
		delete(f.fail, "settings-put")
	})
	r = e.get(pathSettings)
	e.has(r, "settings.age.warning")
	if strings.Count(r.body, template.HTMLEscapeString(e.text("settings.age.warning"))) != 1 {
		t.Error("the warning is not on the main limit only")
	}
	if !strings.Contains(r.body, `name="max_age" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="90"`) {
		t.Error("the saved limit is not in the field")
	}
	// The value in force kept as it is keeps the stored one.
	if r := e.act(pathSettings, ageValues("90", "0", "14")); r.Code != http.StatusSeeOther || e.core.put.Policy == nil ||
		!eq(e.core.put.Policy.MaxAge, ptr(90*daySeconds)) {
		t.Errorf("the stored limit is dropped: %d", r.Code)
	}
}

// TestPickDays_Cases: a value of the age in days is stored only when it
// differs from the value in force and from the file.
func TestPickDays_Cases(t *testing.T) {
	t.Parallel()
	stored := ptr(30 * daySeconds)
	cases := []struct {
		name                  string
		days, effective, file int64
		stored, want          *int64
	}{
		{"unchanged, stored", 30, 30 * daySeconds, 0, stored, stored},
		{"unchanged, file", 0, 0, 0, nil, nil},
		{"back to the file", 0, 30 * daySeconds, 0, stored, nil},
		{"new value", 60, 30 * daySeconds, 0, stored, ptr(60 * daySeconds)},
		{"off over the file", 0, 90 * daySeconds, 90 * daySeconds, nil, ptr(int64(0))},
	}
	for _, tc := range cases {
		got := pickDays(tc.days, tc.effective, tc.file, tc.stored)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// passwordsEnv is the console of the applications with wiki checking
// its passwords itself.
func passwordsEnv(t *testing.T) *env {
	t.Helper()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.con.passwords = map[string]core.AppValues{"wiki": {Password: ptr(core.AppTakesMain), AppPassword: ptr(core.AppGenerated), AppPasswordMaxAgeS: ptr(int64(0))}}
	})
	return e
}

// wikiForm is the change form of wiki with its passwords.
func wikiForm(takes, setBy, age string) url.Values {
	return url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {"CN=wiki-users,OU=Groups,DC=example,DC=org"}, "second_factor": {"1"},
		fPlace: {"own"}, fPassword: {takes}, fAppPassword: {setBy}, fAppAge: {age}}
}

// TestAppEdit_Passwords: the change form of an application that checks
// its passwords itself sets which passwords it takes, how the password
// of the application is set and its age; each returns to the file.
func TestAppEdit_Passwords(t *testing.T) {
	t.Parallel()
	e := passwordsEnv(t)
	e.has(e.get(appHref("wiki")), "capp.card.file_passwords")
	e.hasNot(e.get(appHref("chat")), "capp.card.file_passwords")
	r := e.get(pathAppEdit + "?name=wiki")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "edit", r.body)
	e.has(r, "capp.edit.passwords_part", "capp.field.password", "capp.field.app_password", "capp.field.app_password_max_age",
		"capp.takes.main_or_per_profile", "capp.set_by.own")
	e.hasNot(r, "capp.reset")
	for _, want := range []string{`<option value="main" selected>`, `<option value="generated" selected>`,
		`name="app_password_max_age" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="0"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.hasNot(e.get(pathAppEdit+"?name=chat"), "capp.edit.passwords_part")

	cases := []struct {
		name   string
		form   url.Values
		status int
		want   core.AppValues
	}{
		{"as in the file", wikiForm("main", "generated", "0"), http.StatusSeeOther, core.AppValues{}},
		{"changed", wikiForm("main_or_per_profile", "own", "90"), http.StatusSeeOther,
			core.AppValues{Password: ptr("main_or_per_profile"), AppPassword: ptr("own"), AppPasswordMaxAgeS: ptr(90 * daySeconds)}},
		{"unknown choice", wikiForm("everything", "own", "90"), http.StatusBadRequest, core.AppValues{}},
		{"unknown way", wikiForm("main", "mailed", "90"), http.StatusBadRequest, core.AppValues{}},
		{"too long", wikiForm("main", "own", "3651"), http.StatusUnprocessableEntity, core.AppValues{}},
		{"not a number", wikiForm("main", "own", "a month"), http.StatusUnprocessableEntity, core.AppValues{}},
	}
	for _, tc := range cases {
		e.core.set(func(f *fakeCore) { delete(f.con.edits, "wiki") })
		r := e.act(pathAppEdit, tc.form)
		if r.Code != tc.status {
			t.Errorf("%s: %d", tc.name, r.Code)
			continue
		}
		got := e.core.con.edits["wiki"]
		if !sameValues(got, tc.want) {
			t.Errorf("%s: kept %+v", tc.name, got)
		}
		if tc.status == http.StatusUnprocessableEntity {
			if !strings.Contains(r.body, `<span class="field-error" id="app_password_max_age-error">`+template.HTMLEscapeString(e.text("capp.error.app_password_max_age", "max", "3,650"))) ||
				!strings.Contains(r.body, `value="`+template.HTMLEscapeString(tc.form.Get(fAppAge))+`"`) {
				t.Errorf("%s: the field is not marked with what was typed", tc.name)
			}
			if _, choice, _ := strings.Cut(r.body, `name="app_password"`); !strings.Contains(strings.SplitN(choice, "</select>", 2)[0], `<option value="own" selected>`) {
				t.Errorf("%s: the choice sent is lost", tc.name)
			}
		}
	}

	// Values set here are named with those of the file and return to
	// them one by one.
	e.act(pathAppEdit, wikiForm("main_or_per_profile", "own", "90"))
	r = e.get(pathAppEdit + "?name=wiki")
	e.has(r, "capp.reset")
	for _, want := range []string{e.text("capp.set_here", "value", e.text("capp.takes.main")), e.text("capp.set_here", "value", e.text("settings.age.none"))} {
		if !strings.Contains(r.body, template.HTMLEscapeString(want)) {
			t.Errorf("the form lacks %q", want)
		}
	}
	if !strings.Contains(r.body, `name="app_password_max_age" type="number" inputmode="numeric" min="0" max="3650" step="1" required value="90"`) {
		t.Error("the age set here is not in the field")
	}
	resets := []struct {
		field string
		check func(core.AppValues) bool
	}{
		{fAppAge, func(v core.AppValues) bool { return v.AppPasswordMaxAgeS == nil && v.Password != nil }},
		{fPassword, func(v core.AppValues) bool { return v.Password == nil && v.AppPassword != nil }},
		{fAppPassword, func(v core.AppValues) bool { return v.AppPassword == nil }},
	}
	form := wikiForm("main_or_per_profile", "own", "90")
	for _, rs := range resets {
		form.Set("reset", rs.field)
		if r := e.act(pathAppEdit, form); r.Code != http.StatusSeeOther || !rs.check(e.core.con.edits["wiki"]) {
			t.Errorf("reset %s: %d %+v", rs.field, r.Code, e.core.con.edits["wiki"])
		}
		switch rs.field {
		case fAppAge:
			form.Set(fAppAge, "0")
		case fPassword:
			form.Set(fPassword, "main")
		}
	}
	// Even a broken age returns to the file with its reset.
	form = wikiForm("main", "generated", "oops")
	form.Set("reset", fAppAge)
	if r := e.act(pathAppEdit, form); r.Code != http.StatusSeeOther {
		t.Errorf("reset of a broken age: %d", r.Code)
	}

	// An application without passwords of its own: nothing to reset.
	chat := url.Values{"name": {"chat"}, "title": {"Chat"}, "group": {"CN=chat-users,OU=Groups,DC=example,DC=org"}, "reset": {fPassword}}
	if r := e.act(pathAppEdit, chat); r.Code != http.StatusBadRequest {
		t.Errorf("reset on chat: %d", r.Code)
	}
}

// sameValues compares two sets of values of an application by value.
func sameValues(a, b core.AppValues) bool {
	str := func(x, y *string) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	num := func(x, y *int64) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	on := func(x, y *bool) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	return str(a.Title, b.Title) && str(a.Group, b.Group) && on(a.SecondFactor, b.SecondFactor) && str(a.Password, b.Password) &&
		str(a.AppPassword, b.AppPassword) && num(a.AppPasswordMaxAgeS, b.AppPasswordMaxAgeS)
}

// TestRestricted_Session: a session whose console password is past its
// age opens the page of the own console sign-in only, with the change
// of the password and the sign-out; every other page and form leads
// there.
func TestRestricted_Session(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.step = core.StepSetPassword
	r := e.do(http.MethodPost, pathSignIn, url.Values{"csrf": {e.formToken()}, "account": {core.KindDirectory},
		"username": {testUser}, "password": {testPassword}, "otp": {testCode}, "key": {testBrowserKey}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathAccount {
		t.Fatalf("sign-in: %d %q", r.Code, r.Header().Get("Location"))
	}
	for _, path := range []string{pathHome, pathUsers, pathPasswordAge, pathSettings, pathApps, pathLocks, pathEvents, pathAdmins} {
		if r := e.get(path); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathAccount {
			t.Errorf("GET %s: %d %q", path, r.Code, r.Header().Get("Location"))
		}
	}
	if r := e.act(pathBlock, url.Values{"account": {dnKoval}, "reason": {"On leave"}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathAccount {
		t.Errorf("POST block: %d %q", r.Code, r.Header().Get("Location"))
	}
	if n := e.core.called("block"); n != 0 {
		t.Errorf("the core was asked to block %d times", n)
	}
	// The licenses of the footer stay open.
	if r := e.get(pathLicenses); r.Code != http.StatusOK || strings.Contains(r.body, `class="nav"`) {
		t.Errorf("licenses: %d", r.Code)
	}

	r = e.get(pathAccount)
	if r.Code != http.StatusOK {
		t.Fatalf("account: %d", r.Code)
	}
	webtest.CheckNoInline(t, "account", r.body)
	e.has(r, "account.expired", "account.password.title", "top.signout")
	e.hasNot(r, "connect.key.title")
	if strings.Contains(r.body, `class="nav"`) || strings.Contains(r.body, `role="timer"`) {
		t.Error("the page offers the menu or the countdown")
	}

	r = e.act(pathAccountPassword, url.Values{"current": {testPassword}, "otp": {testCode}, "password": {consoleOther}, "repeat": {consoleOther}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=console-password" || e.core.consolePassword != consoleOther {
		t.Fatalf("change: %d %q", r.Code, r.Header().Get("Location"))
	}

	// A session without the step sees the page as before.
	e = newEnv(t)
	e.signIn()
	r = e.get(pathAccount)
	e.hasNot(r, "account.expired")
	e.has(r, "connect.key.title")
}
