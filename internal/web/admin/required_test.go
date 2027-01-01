package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// withMarks marks the own password of the sample card as found in the
// list of breached passwords, and the password of chat as well.
func withMarks(e *env) {
	withAppPasswords(e)
	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.Password = &core.PasswordInfo{PasswordMarks: core.PasswordMarks{Breached: true}}
		c.AppPasswords[0].Breached = true
		f.cards[dnKoval] = c
	})
}

// withConsoleRole gives the sample account the role viewer in the
// console, with a console password found in the list of breached
// passwords.
func withConsoleRole(e *env) {
	set := testNow.AddDate(0, 0, -30)
	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.PanelRole, c.Key = core.RoleViewer, "key-o.koval"
		c.ConsolePassword = &core.PasswordMarks{Breached: true}
		f.cards[dnKoval] = c
		f.admins = append(f.admins, core.Admin{Account: "o.koval", Key: "key-o.koval", Role: core.RoleViewer, Access: core.AccessOK,
			ConsolePassword: &set, ConsolePasswordApplies: true})
	})
}

// requireOpen is the address of the confirmation of «Require a change»
// on the sample card.
func requireOpen(kind, profile string) string {
	return attrEscape.Replace(requireHref(cardHref(dnKoval), kind, profile))
}

// TestRequireChange_Card: the card marks a password found in the list of
// breached passwords for every role; the roles operator and admin are
// offered «Require a change» of the own password and of each password of
// an application the application still takes, always confirmed first
// (SPEC §31.9).
func TestRequireChange_Card(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory (CLAUDE.md, lessons)
	for _, lang := range []string{"en", "uk"} {
		for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
			t.Run(lang+" "+role, func(t *testing.T) {
				e := actionEnv(t, role)
				e.lang = langHeader[lang]
				withMarks(e)
				r := e.get(cardHref(dnKoval))
				if r.Code != http.StatusOK {
					t.Fatalf("%d", r.Code)
				}
				webtest.CheckNoInline(t, lang+" "+role, r.body)
				e.has(r, "user.password.breached", "user.password.breached_note", "user.app_passwords.breached_note")
				e.hasNot(r, "user.password.must_change", "user.app_passwords.required_note")
				if strings.Contains(r.body, `action="`+pathRequireChange+`"`) {
					t.Error("the card requires a change with one click")
				}
				operator := role != core.RoleViewer
				for _, href := range []string{requireOpen(core.AgeKindMain, ""), requireOpen(core.AgeKindApp, "chat")} {
					if got := strings.Contains(r.body, `href="`+href+`"`); got != operator {
						t.Errorf("%s offered: %v", href, got)
					}
				}
				// The password of mail is not taken any more: no change of
				// it is offered.
				if strings.Contains(r.body, `href="`+requireOpen(core.AgeKindApp, "mail")+`"`) {
					t.Error("a change of a password the application does not take")
				}
				if operator {
					e.has(r, "user.require.open")
					if !strings.Contains(r.body, `aria-label="`+template.HTMLEscapeString(e.text("user.require.label", "name", "Team chat"))+`"`) {
						t.Error("the button of chat does not name the application")
					}
				} else {
					e.hasNot(r, "user.require.open")
				}
			})
		}
	}
}

// TestRequireChange_Marked: a password that must be changed carries the
// mark and says why; it is not offered «Require a change» again.
func TestRequireChange_Marked(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, cause, note string
	}{
		{"admin", core.CauseAdmin, "user.password.required_admin"},
		{"breached", core.CauseBreached, "user.password.required_breached"},
	}
	e := actionEnv(t, core.RoleAdmin)
	withAppPasswords(e)
	for _, tc := range cases {
		e.core.set(func(f *fakeCore) {
			c := f.cards[dnKoval]
			c.Password = &core.PasswordInfo{PasswordMarks: core.PasswordMarks{Breached: tc.cause == core.CauseBreached, Required: tc.cause}}
			c.AppPasswords[0].Required = tc.cause
			f.cards[dnKoval] = c
		})
		r := e.get(cardHref(dnKoval))
		e.has(r, "user.password.must_change", tc.note, "user.app_passwords.required_note")
		e.hasNot(r, "user.password.must_note")
		for _, pw := range []struct{ kind, profile string }{{core.AgeKindMain, ""}, {core.AgeKindApp, "chat"}} {
			if strings.Contains(r.body, `href="`+requireOpen(pw.kind, pw.profile)+`"`) {
				t.Errorf("%s: %s %s offered again", tc.name, pw.kind, pw.profile)
			}
			if r := e.get(requireHref(cardHref(dnKoval), pw.kind, pw.profile)); r.Code != http.StatusOK || strings.Contains(r.body, `action="`+pathRequireChange+`"`) {
				t.Errorf("%s: %s %s: %d, or a confirmation", tc.name, pw.kind, pw.profile, r.Code)
			}
		}
	}
	// A password the own policy asks to change keeps its note: the
	// applications still accept it, and a change may be required.
	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.Password = &core.PasswordInfo{Via: core.ViaImport, Imported: true, MustChange: true}
		f.cards[dnKoval] = c
	})
	r := e.get(cardHref(dnKoval))
	e.has(r, "user.password.must_change", "user.password.must_note")
	if !strings.Contains(r.body, `href="`+requireOpen(core.AgeKindMain, "")+`"`) {
		t.Error("no change offered of a password the policy asks to change")
	}
}

// TestRequireChange_Confirm: the confirmation names the password and
// says what follows; it is not shown for a password the card does not
// offer, for the role viewer, or for an address the card never links.
func TestRequireChange_Confirm(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleOperator)
	withMarks(e)
	r := e.get(requireHref(cardHref(dnKoval), core.AgeKindMain, ""))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `action="`+pathRequireChange+`"`) || !strings.Contains(r.body, `name="kind" value="main"`) ||
		strings.Contains(r.body, `name="profile"`) || !strings.Contains(r.body, `name="csrf" value="`+testCSRF+`"`) ||
		!strings.Contains(r.body, `name="account" value="`+dnKoval+`"`) {
		t.Fatalf("the confirmation of the own password: %d", r.Code)
	}
	webtest.CheckNoInline(t, "confirm", r.body)
	e.has(r, "user.require.confirm_main", "user.require.warning_main", "user.require.submit", "action.cancel")
	r = e.get(requireHref(cardHref(dnKoval), core.AgeKindApp, "chat"))
	if !strings.Contains(r.body, `name="kind" value="app"`) || !strings.Contains(r.body, `name="profile" value="chat"`) ||
		!strings.Contains(r.body, template.HTMLEscapeString(e.text("user.require.confirm_app", "name", "Team chat"))) {
		t.Error("the confirmation of the password of chat")
	}
	e.has(r, "user.require.warning_app")
	// Passwords the card does not offer a change of: the card without
	// the confirmation.
	for _, href := range []string{requireHref(cardHref(dnKoval), core.AgeKindApp, "mail"), requireHref(cardHref(dnKoval), core.AgeKindApp, "files"),
		requireHref(cardHref(dnKoval), core.AgeKindConsole, "")} {
		if r := e.get(href); r.Code != http.StatusOK || strings.Contains(r.body, `action="`+pathRequireChange+`"`) {
			t.Errorf("%s: %d, or a confirmation", href, r.Code)
		}
	}
	v := actionEnv(t, core.RoleViewer)
	withMarks(v)
	if r := v.get(requireHref(cardHref(dnKoval), core.AgeKindMain, "")); r.Code != http.StatusOK || strings.Contains(r.body, `action="`+pathRequireChange+`"`) {
		t.Errorf("viewer: %d, or a confirmation", r.Code)
	}
	// Addresses the card never links.
	for _, href := range []string{
		cardHref(dnKoval) + "&open=require",
		cardHref(dnKoval) + "&open=require&kind=other",
		cardHref(dnKoval) + "&open=require&kind=app",
		cardHref(dnKoval) + "&open=require&kind=main&profile=chat",
		cardHref(dnKoval) + "&open=block&kind=main",
		requireHref(cardHref(dnKoval), core.AgeKindApp, strings.Repeat("a", maxProfileLen+1)),
	} {
		if r := e.get(href); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", href, r.Code)
		}
	}
}

// TestRequireChange_Act: the core asks for a new password of the kind of
// the form; the card then says so and shows the mark. A form whose kind
// and application do not go together never reaches the core.
func TestRequireChange_Act(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory (CLAUDE.md, lessons)
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleOperator)
			e.lang = langHeader[lang]
			withMarks(e)
			r := e.act(pathRequireChange, url.Values{"account": {dnKoval}, "kind": {core.AgeKindMain}})
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != cardHref(dnKoval)+"&notice=change-required" ||
				e.core.called("require-change "+dnKoval+" main") != 1 {
				t.Fatalf("main: %d %q; calls %v", r.Code, r.Header().Get("Location"), e.core.calls)
			}
			r = e.get(r.Header().Get("Location"))
			e.has(r, "done.change_required", "user.password.must_change", "user.password.required_admin")
			if strings.Contains(r.body, `href="`+requireOpen(core.AgeKindMain, "")+`"`) {
				t.Error("a change is offered again")
			}
			r = e.act(pathRequireChange, url.Values{"account": {dnKoval}, "kind": {core.AgeKindApp}, "profile": {"chat"}})
			if r.Code != http.StatusSeeOther || e.core.called("require-change "+dnKoval+" app chat") != 1 {
				t.Errorf("app: %d; calls %v", r.Code, e.core.calls)
			}
			e.has(e.get(r.Header().Get("Location")), "user.app_passwords.required_note")
			// A password that is gone: the card says what is true now.
			r = e.act(pathRequireChange, url.Values{"account": {dnKoval}, "kind": {core.AgeKindApp}, "profile": {"files"}})
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != cardHref(dnKoval)+"&notice=changed" {
				t.Errorf("gone: %d %q", r.Code, r.Header().Get("Location"))
			}
		})
	}
	e := actionEnv(t, core.RoleAdmin)
	withMarks(e)
	for _, form := range []url.Values{
		{"account": {dnKoval}},
		{"account": {dnKoval}, "kind": {"other"}},
		{"account": {dnKoval}, "kind": {core.AgeKindApp}},
		{"account": {dnKoval}, "kind": {core.AgeKindMain}, "profile": {"chat"}},
		{"account": {dnKoval}, "kind": {core.AgeKindConsole}, "profile": {"chat"}},
		{"account": {dnKoval}, "kind": {core.AgeKindApp}, "profile": {strings.Repeat("a", maxProfileLen+1)}},
		{"kind": {core.AgeKindMain}},
	} {
		if r := e.act(pathRequireChange, form); r.Code != http.StatusBadRequest || e.core.called("require-change ") != 0 {
			t.Errorf("%v: %d; calls %v", form, r.Code, e.core.calls)
		}
	}
}

// TestRequireChange_Console: only the role admin requires a change of a
// password of an account with a role in the console, and of its console
// password; an operator is offered neither, and the core refuses the
// form.
func TestRequireChange_Console(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	withMarks(e)
	withConsoleRole(e)
	r := e.get(cardHref(dnKoval))
	e.has(r, "console.require", "console.password.breached_note", "user.require.open")
	if !strings.Contains(r.body, `href="`+requireOpen(core.AgeKindConsole, "")+`"`) {
		t.Fatal("no change of the admin panel password offered")
	}
	r = e.get(requireHref(cardHref(dnKoval), core.AgeKindConsole, ""))
	if !strings.Contains(r.body, `name="kind" value="console"`) {
		t.Fatal("no confirmation of the admin panel password")
	}
	e.has(r, "user.require.confirm_console", "user.require.warning_console")
	r = e.act(pathRequireChange, url.Values{"account": {dnKoval}, "kind": {core.AgeKindConsole}})
	if r.Code != http.StatusSeeOther || e.core.called("require-change "+dnKoval+" console") != 1 {
		t.Fatalf("console: %d; calls %v", r.Code, e.core.calls)
	}
	r = e.get(r.Header().Get("Location"))
	e.has(r, "console.password.required_note", "user.password.must_change")
	e.hasNot(r, "console.require")

	o := actionEnv(t, core.RoleOperator)
	withMarks(o)
	withConsoleRole(o)
	r = o.get(cardHref(dnKoval))
	// The state of the passwords of an account with a role is for the role
	// admin only (SPEC §43.11).
	o.has(r, "user.password.admin_only")
	o.hasNot(r, "user.password.breached", "console.password.breached_note", "console.require")
	if strings.Contains(r.body, `href="`+requireOpen(core.AgeKindMain, "")+`"`) || strings.Contains(r.body, `href="`+requireOpen(core.AgeKindConsole, "")+`"`) {
		t.Error("an operator is offered a change on an account with a role")
	}
	if r := o.act(pathRequireChange, url.Values{"account": {dnKoval}, "kind": {core.AgeKindMain}}); r.Code != http.StatusForbidden {
		t.Errorf("operator: %d", r.Code)
	}
}

// TestRequireChange_Standalone: the card of a user of the own directory
// offers the same action and the same confirmation.
func TestRequireChange_Standalone(t *testing.T) {
	t.Parallel()
	e := dirEnv(t, "en")
	r := e.get(dirUserHref(idKoval))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `href="`+attrEscape.Replace(requireHref(dirUserHref(idKoval), core.AgeKindMain, ""))+`"`) {
		t.Fatalf("%d, or no change offered", r.Code)
	}
	r = e.get(requireHref(dirUserHref(idKoval), core.AgeKindMain, ""))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `action="`+pathRequireChange+`"`) || !strings.Contains(r.body, `name="kind" value="main"`) {
		t.Errorf("%d, or no confirmation on the card of the directory", r.Code)
	}
	webtest.CheckNoInline(t, "standalone", r.body)
	if r := e.get(dirUserHref(idKoval) + "&open=require&kind=app"); r.Code != http.StatusNotFound {
		t.Errorf("an application without a name: %d", r.Code)
	}
}

// markedAges is the sample list of the age with a password that must be
// changed and two found in the list of breached passwords: one of them
// listed for its age, the other one only for the mark.
func markedAges(f *fakeCore) {
	f.ages = sampleAges()
	f.ages.MustChange, f.ages.Breached = 1, 2
	must := core.PasswordExpiry{Account: "a.marchenko", Kind: core.AgeKindMain, State: core.AgeMustChange, Breached: true}
	f.ages.Passwords = append(f.ages.Passwords, must)
	f.breachedAges = []core.PasswordExpiry{must, {Account: "s.lee", Kind: core.AgeKindConsole, State: core.AgeNever, Breached: true}}
}

// TestPasswordAge_Marks: the list shows the passwords that must be
// changed and those found in the list of breached passwords, each with
// its filter and its count; a password listed for the mark only falls
// under no filter of the age.
func TestPasswordAge_Marks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(markedAges)
	e.signIn()
	cases := []struct {
		name             string
		path             string
		accounts, absent []string
	}{
		{"all", pathPasswordAge, []string{"o.koval", "j.doe", "m.bondar", "a.marchenko", "s.lee"}, nil},
		{"must change", pathPasswordAge + "?state=must_change", []string{"a.marchenko"}, []string{"o.koval", "j.doe", "s.lee"}},
		{"breached", pathPasswordAge + "?state=breached", []string{"a.marchenko", "s.lee"}, []string{"o.koval", "j.doe", "m.bondar"}},
		{"expiring", pathPasswordAge + "?state=expiring", []string{"j.doe", "m.bondar"}, []string{"a.marchenko", "s.lee"}},
	}
	for _, tc := range cases {
		r := e.get(tc.path)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", tc.name, r.Code)
		}
		webtest.CheckNoInline(t, tc.name, r.body)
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
	if q := e.core.ageQuery; q.Breached {
		t.Errorf("the list of the age was asked %+v", q)
	}
	r := e.get(pathPasswordAge)
	e.has(r, "age.state.must_change", "user.password.breached", "age.filter.must_change", "age.filter.breached")
	for _, s := range []struct{ key, n string }{{"age.filter.all", "5"}, {"age.filter.must_change", "1"}, {"age.filter.breached", "2"}, {"age.filter.expiring", "2"}} {
		if !strings.Contains(r.body, template.HTMLEscapeString(e.text("users.filter.count", "name", e.text(s.key), "n", s.n))) {
			t.Errorf("the filter %s does not count %s", s.key, s.n)
		}
	}
	// The passwords without a limit come last.
	if strings.Index(r.body, ">s.lee<") < strings.Index(r.body, ">m.bondar<") {
		t.Error("a password without a limit is listed before a date")
	}

	// Empty filters say what they look for, also without a limit.
	for _, tc := range []struct {
		list core.PasswordExpiryList
		path string
		key  string
	}{
		{sampleAges(), pathPasswordAge + "?state=must_change", "age.none_must_change"},
		{sampleAges(), pathPasswordAge + "?state=breached", "age.none_breached"},
		{core.PasswordExpiryList{}, pathPasswordAge + "?state=breached", "age.none_breached"},
	} {
		e.core.set(func(f *fakeCore) { f.ages, f.breachedAges = tc.list, nil })
		r := e.get(tc.path)
		e.has(r, tc.key)
		e.hasNot(r, "age.none_off")
	}
}

// TestOverview_Marks: the tile of the marks counts the passwords that
// must be changed and those found in the list of breached passwords,
// each leading to the list with its filter; it is not shown while no
// password is marked.
func TestOverview_Marks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.hasNot(e.get(pathHome), "overview.marks.title")
	e.core.set(func(f *fakeCore) { f.overview.PasswordMarks = &core.OverviewMarks{} })
	e.hasNot(e.get(pathHome), "overview.marks.title")
	e.core.set(func(f *fakeCore) { f.overview.PasswordMarks = &core.OverviewMarks{MustChange: 1, Breached: 3} })
	r := e.get(pathHome)
	e.has(r, "overview.marks.title")
	for _, want := range []string{
		`<a class="link strong" href="/users/password-age?state=must_change">` + template.HTMLEscapeString(e.text("overview.marks.must_change", "n", "1")) + `</a>`,
		`<a class="link" href="/users/password-age?state=breached">` + template.HTMLEscapeString(e.text("overview.marks.breached", "n", "3")) + `</a>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the tile lacks %s", want)
		}
	}
	e.core.set(func(f *fakeCore) { f.overview.PasswordMarks = &core.OverviewMarks{Breached: 1} })
	if r := e.get(pathHome); !strings.Contains(r.body, `<a class="link" href="/users/password-age?state=must_change">`) {
		t.Error("no password must be changed, and the count is marked")
	}
}

// onSignInValues is the form of the settings with the choice for a
// sign-in with a breached password.
func onSignInValues(v string) url.Values {
	out := settingsValues()
	out.Set(fieldOnSignIn, v)
	return out
}

// TestBreachedOnSignIn_Settings: the group policy chooses what a sign-in
// with a breached password does, a warning or nothing; a change of the
// password at once is set only in the configuration file, and the page
// then shows it without a field and keeps what is stored.
func TestBreachedOnSignIn_Settings(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	e.hasNot(e.get(pathSettings), "settings.breached_on_sign_in.label")
	e.core.set(func(f *fakeCore) {
		f.settings.Policy.Breached.ConfiguredOnSignIn, f.settings.Policy.Breached.OnSignIn = core.OnSignInWarn, core.OnSignInWarn
	})
	r := e.get(pathSettings)
	webtest.CheckNoInline(t, "settings", r.body)
	e.has(r, "settings.breached_on_sign_in.label", "settings.breached_on_sign_in.hint", "settings.breached_on_sign_in.warn", "settings.breached_on_sign_in.off")
	for _, want := range []string{`name="breached_on_sign_in" value="warn" checked>`, `name="breached_on_sign_in" value="off">`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}

	cases := []struct {
		name, value string
		want        *string
	}{
		{"unchanged", core.OnSignInWarn, nil},
		{"off", core.OnSignInOff, ptr(core.OnSignInOff)},
	}
	for _, tc := range cases {
		r := e.act(pathSettings, onSignInValues(tc.value))
		if r.Code != http.StatusSeeOther || e.core.put.Policy == nil {
			t.Fatalf("%s: %d", tc.name, r.Code)
		}
		if got := e.core.put.Policy.BreachedOnSignIn; (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: stored %v", tc.name, got)
		}
	}

	// Values the console never stores do not reach the core.
	before := e.core.called("settings-put")
	for _, v := range []string{core.OnSignInMustChange, "", "block"} {
		r := e.act(pathSettings, onSignInValues(v))
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, template.HTMLEscapeString(e.text("settings.breached_on_sign_in.error"))) {
			t.Errorf("%q: %d", v, r.Code)
		}
	}
	if n := e.core.called("settings-put"); n != before {
		t.Errorf("refused values reached the core %d times", n-before)
	}

	// A refusal of the core marks the field; its text is not shown.
	e.core.failWith("settings-put", &core.Error{Status: http.StatusBadRequest, Code: "bad_request",
		Message: `vault.policy.breached_on_sign_in = "must_change" in the file: the admin panel cannot change it`})
	r = e.act(pathSettings, onSignInValues(core.OnSignInOff))
	if r.Code != http.StatusUnprocessableEntity || strings.Contains(r.body, "the admin panel cannot change it") {
		t.Errorf("a value the core refused: %d", r.Code)
	}
	e.has(r, "settings.breached_on_sign_in.error")

	// The file asks for a change at once: no field, and the stored value
	// is kept.
	e.core.set(func(f *fakeCore) {
		delete(f.fail, "settings-put")
		b := &f.settings.Policy.Breached
		b.ConfiguredOnSignIn, b.OnSignIn = core.OnSignInMustChange, core.OnSignInMustChange
		f.settings.Policy.Stored.BreachedOnSignIn = ptr(core.OnSignInOff)
	})
	r = e.get(pathSettings)
	e.has(r, "settings.breached_on_sign_in.label", "settings.breached_on_sign_in.must_change", "settings.breached_on_sign_in.fixed")
	if strings.Contains(r.body, `name="breached_on_sign_in"`) {
		t.Error("a field for a value the file sets")
	}
	if r := e.act(pathSettings, settingsValues()); r.Code != http.StatusSeeOther || e.core.put.Policy == nil ||
		e.core.put.Policy.BreachedOnSignIn == nil || *e.core.put.Policy.BreachedOnSignIn != core.OnSignInOff {
		t.Errorf("the stored value is dropped: %d", r.Code)
	}

	// Without the comparison there is nothing to choose.
	e.core.set(func(f *fakeCore) { f.settings.Policy.Breached.Off = true })
	e.hasNot(e.get(pathSettings), "settings.breached_on_sign_in.label")
}

// TestBreachedWith_OnSignIn: the value saved in the console applies
// unless the file asks for a change at once.
func TestBreachedWith_OnSignIn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file string
		stored     *string
		want       string
	}{
		{"file", core.OnSignInWarn, nil, core.OnSignInWarn},
		{"stored", core.OnSignInWarn, ptr(core.OnSignInOff), core.OnSignInOff},
		{"file must change", core.OnSignInMustChange, ptr(core.OnSignInOff), core.OnSignInMustChange},
	}
	for _, tc := range cases {
		b := breachedWith(core.BreachedSettings{ConfiguredOnSignIn: tc.file, OnSignIn: core.OnSignInWarn}, core.PolicyOverride{BreachedOnSignIn: tc.stored})
		if b.OnSignIn != tc.want {
			t.Errorf("%s: %q", tc.name, b.OnSignIn)
		}
	}
	if b := breachedWith(core.BreachedSettings{}, core.PolicyOverride{BreachedOnSignIn: ptr(core.OnSignInOff)}); b.OnSignIn != "" {
		t.Errorf("a core without the choice: %q", b.OnSignIn)
	}
}

// TestRestricted_Cause: the page of the own console sign-in says why the
// console password must be changed.
func TestRestricted_Cause(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory (CLAUDE.md, lessons)
	cases := []struct {
		cause, key string
		not        []string
	}{
		{core.CauseExpired, "account.expired", []string{"account.required_admin", "account.required_breached"}},
		{"", "account.expired", []string{"account.required_admin"}},
		{core.CauseAdmin, "account.required_admin", []string{"account.expired", "account.required_breached"}},
		{core.CauseBreached, "account.required_breached", []string{"account.expired", "account.required_admin"}},
	}
	for _, tc := range cases {
		t.Run(tc.key+" "+tc.cause, func(t *testing.T) {
			e := newEnv(t)
			e.signIn()
			e.core.set(func(f *fakeCore) { f.step, f.cause = core.StepSetPassword, tc.cause })
			r := e.get(pathAccount)
			if r.Code != http.StatusOK {
				t.Fatalf("%d", r.Code)
			}
			e.has(r, tc.key)
			e.hasNot(r, tc.not...)
		})
	}
}

// TestEventText_Marks: the events of marked passwords name the kind of
// the password and the administrator who asked for a change, in both
// languages; the history of a card names the administrator in its own
// column.
func TestEventText_Marks(t *testing.T) {
	t.Parallel()
	b, err := ui.LoadBundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	ev := func(typ string, data map[string]any) core.Event { return core.Event{Event: typ, Data: data} }
	for _, lang := range ui.Langs {
		cat := b.Catalog(lang)
		for _, c := range []struct {
			ev   core.Event
			want string
		}{
			{ev("password_breached", map[string]any{"kind": "main"}), cat.T("event.password_breached")},
			{ev("password_breached", map[string]any{"kind": "console"}), cat.T("event.password_breached_console")},
			{ev("password_breached", map[string]any{"kind": "app"}), cat.T("event.password_breached_app")},
			{ev("password_breached", nil), cat.T("event.password_breached")},
			{ev("password_must_change", map[string]any{"kind": "main", "cause": "breached"}), cat.T("event.password_must_change")},
			{ev("password_must_change", map[string]any{"kind": "console", "cause": "breached"}), cat.T("event.password_must_change_console")},
			{ev("password_must_change", map[string]any{"kind": "main", "cause": "admin", "by": "j.smith"}), cat.T("event.password_must_change_by", "by", "j.smith")},
			{ev("password_must_change", map[string]any{"kind": "console", "cause": "admin", "by": "j.smith"}), cat.T("event.password_must_change_console_by", "by", "j.smith")},
			{ev("password_must_change", map[string]any{"kind": "app", "cause": "admin", "by": "j.smith"}), cat.T("event.password_must_change_app_by", "by", "j.smith")},
			{ev("breached_passwords_found", map[string]any{"count": float64(3)}), cat.N("event.breached_passwords_found_n", 3)},
			{ev("breached_passwords_found", nil), cat.T("event.breached_passwords_found")},
			{ev("technical_login_failed", map[string]any{"count": float64(3)}), cat.T("event.technical_login_failed") + ": " + cat.N("count.wrong_passwords", 3)},
			{ev("technical_login_failed", nil), cat.T("event.technical_login_failed")},
		} {
			if got := eventText(cat, c.ev); got != c.want || strings.HasPrefix(got, "event.") {
				t.Errorf("%s %s %v: %q, want %q", lang, c.ev.Event, c.ev.Data, got, c.want)
			}
		}
		e := ev("password_must_change", map[string]any{"kind": "app", "cause": "admin", "by": "j.smith"})
		if got := historyText(cat, e); got != cat.T("event.password_must_change_app") {
			t.Errorf("%s: the history names the administrator in the text: %q", lang, got)
		}
	}
}
