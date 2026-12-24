package portal

import (
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// script returns the script of the pages as the server serves it.
func (e *env) script() []byte {
	e.t.Helper()
	page := e.get(pathSignIn).body
	j := strings.Index(page, "aldap.js")
	if j < 0 {
		e.t.Fatal("the script is not linked")
	}
	r := e.get(page[strings.LastIndex(page[:j], ui.AssetsPrefix) : j+len("aldap.js")])
	if r.Code != http.StatusOK {
		e.t.Fatalf("script: %d", r.Code)
	}
	return []byte(r.body)
}

// newPasswordPage returns the «New password» page of a password link.
func (e *env) newPasswordPage() string {
	e.t.Helper()
	r := e.post(pathLink, linkForm(testUser, testLink))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="new-password"`) {
		e.t.Fatalf("new user page: %d", r.Code)
	}
	return r.body
}

// run runs the script against one page.
func (e *env) run(c webtest.ScriptCase) []any {
	e.t.Helper()
	return webtest.RunScript(e.t, e.script(), []webtest.ScriptCase{c})[0]
}

func same(t *testing.T, got, want []any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

// TestScript_LinkCode: the code of a password link is taken from the
// address into the field and out of the address; a code the person has
// typed is kept; anything that is not a code is left alone.
func TestScript_LinkCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.get(pathLink).body
	read := []webtest.Step{{"get", "#c", "value"}, {"get", "#c-got", "shown"}, {"location"}}
	got := e.run(webtest.ScriptCase{HTML: page, URL: "/set-password#" + testLink,
		Steps: append(append([]webtest.Step{}, read...), webtest.Step{"type", "#c", "ABCD"}, webtest.Step{"get", "#c-got", "shown"})})
	same(t, got, []any{testLink, true, "/set-password", false})

	// Without a code in the address nothing changes.
	same(t, e.run(webtest.ScriptCase{HTML: page, URL: "/set-password", Steps: read}), []any{"", false, "/set-password"})

	// What follows # is not a code: it is neither used nor removed.
	for _, hash := range []string{"#" + strings.Repeat("A", 65), "#a%20b", "#<b>", "#"} {
		got := e.run(webtest.ScriptCase{HTML: page, URL: "/set-password" + hash, Steps: read})
		want := "/set-password" + hash
		if hash == "#" {
			want = "/set-password"
		}
		same(t, got[:2], []any{"", false})
		if got[2] != want && got[2] != "/set-password"+strings.ReplaceAll(hash, "<b>", "%3Cb%3E") {
			t.Errorf("%q: the address became %q", hash, got[2])
		}
	}

	// The page written again after a refusal keeps what was typed; the
	// code leaves the address all the same.
	refused := e.post(pathLink, linkForm(testUser, "WRONG-CODE")).body
	if !strings.Contains(refused, `value="WRONG-CODE"`) {
		t.Fatal("the refused code is not written back")
	}
	same(t, e.run(webtest.ScriptCase{HTML: refused, URL: "/set-password#" + testLink, Steps: read}), []any{"WRONG-CODE", false, "/set-password"})
}

// TestScript_Eye: the button with an eye is offered only by the script; it
// shows and hides the password, and a shown password is hidden again
// before the form is sent.
func TestScript_Eye(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.newPasswordPage()
	if !regexp.MustCompile(`<button class="eye"[^>]* hidden>`).MatchString(page) {
		t.Fatal("the eye is offered without the script")
	}
	eye := `[data-eye="n"]`
	state := []webtest.Step{{"get", "#n", "type"}, {"get", eye, "@aria-pressed"}, {"get", eye, "@aria-label"}, {"get", eye, "@title"}}
	click := []webtest.Step{{"click", eye}}
	steps := slices.Concat([]webtest.Step{{"get", eye, "shown"}}, state, click, state, click, state, click,
		[]webtest.Step{{"submit", "form[data-once]"}, {"get", "#n", "type"}, {"get", eye, "@aria-pressed"}})
	show, hide := e.text("portal.password.show"), e.text("portal.password.hide")
	same(t, e.run(webtest.ScriptCase{HTML: page, Steps: steps}), []any{true,
		"password", "false", show, show,
		"text", "true", hide, hide,
		"password", "false", show, show,
		true, "password", "false"})

	// The sign-in page has the same button.
	signIn := e.get(pathSignIn).body
	got := e.run(webtest.ScriptCase{HTML: signIn, Steps: []webtest.Step{{"click", "[data-eye]"}, {"all", `input[type="text"]`, "@name"}}})
	same(t, got, []any{[]any{"username", "password"}})
}

// TestScript_Once: a form is sent once; a page taken from the history can
// be sent again.
func TestScript_Once(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	form := "form[data-once]"
	for name, page := range map[string]string{"link": e.get(pathLink).body, "new password": e.newPasswordPage()} {
		got := e.run(webtest.ScriptCase{HTML: page, Steps: []webtest.Step{{"submit", form}, {"submit", form}, {"submit", form}, {"pageshow"}, {"submit", form}, {"submit", form}}})
		if !reflect.DeepEqual(got, []any{true, false, false, true, false}) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// ruleStates reads the state of every rule of the «New password» page.
var ruleStates = []webtest.Step{{"all", "[data-rule]", "@data-rule"}, {"all", "[data-rule]", "@data-state"}, {"all", "svg.icon[role]", "@aria-label"}}

// TestScript_LiveRules: the rules are marked while the password is
// typed, with the number of characters typed so far.
func TestScript_LiveRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.newPasswordPage()
	names := []any{core.RuleMinLength, core.RuleUpper, core.RuleLower, core.RuleDigit, core.RuleSymbol, core.RuleASCII, core.RuleOrgWords}
	todo, ok := e.text("portal.new.state.todo"), e.text("portal.new.state.ok")
	count := func(n int) string { return " " + e.text("portal.new.count", "n", n) }
	cases := []struct {
		name, typed string
		// states holds true for every rule the password meets, in the
		// order of names.
		states []bool
		count  string
	}{
		{"nothing typed", "", []bool{false, false, false, false, false, false, false}, ""},
		{"small letters", "abc", []bool{false, false, true, false, false, true, true}, count(3)},
		{"every class, too short", "Ab1!", []bool{false, true, true, true, true, true, true}, count(4)},
		{"every rule", "Maple-Tiger-Cloud-River-47", []bool{true, true, true, true, true, true, true}, count(26)},
		{"long without classes", "aaaaaaaaaaaaaaa", []bool{true, false, true, false, false, true, true}, count(15)},
		{"a space is not a symbol", "A a 1          ", []bool{true, true, true, true, false, true, true}, count(15)},
		{"letters of another alphabet", "Жук1!", []bool{false, true, true, true, true, false, true}, count(5)},
		{"characters, not bytes", "🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂", []bool{true, false, false, false, false, false, true}, count(15)},
		{"a word of the organization", "My-ALDAP-Password-7", []bool{true, true, true, true, true, true, false}, count(19)},
		{"every symbol counts", "~", []bool{false, false, false, false, true, true, true}, count(1)},
	}
	pages := make([]webtest.ScriptCase, 0, len(cases))
	for _, c := range cases {
		steps := slices.Concat([]webtest.Step{{"type", "#n", c.typed}}, ruleStates,
			[]webtest.Step{{"get", ".rule-count", "text"}, {"get", ".rule-count", "shown"}})
		pages = append(pages, webtest.ScriptCase{HTML: page, Steps: steps})
	}
	for i, got := range webtest.RunScript(t, e.script(), pages) {
		c := cases[i]
		var states, labels []any
		for _, met := range c.states {
			if met {
				states, labels = append(states, "ok"), append(labels, ok)
			} else {
				states, labels = append(states, nil), append(labels, todo)
			}
		}
		want := []any{names, states, labels, c.count, c.typed != ""}
		if c.typed == "" {
			// Nothing was typed after the page loaded: the count is as written.
			want[3] = got[3]
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\ngot  %#v\nwant %#v", c.name, got, want)
		}
	}

	// A rule the server marked as broken is checked anew on the first
	// character typed.
	e.core.set(func(f *fakeCore) { f.broken = []string{core.RuleUpper, core.RuleMinLength} })
	refused := e.post(pathLinkNew, linkPasswordForm(testUser, testLink, "short1!")).body
	if !strings.Contains(refused, `data-state="bad"`) {
		t.Fatal("the refused rules are not marked")
	}
	got := e.run(webtest.ScriptCase{HTML: refused, Steps: append([]webtest.Step{{"all", "[data-rule]", "@data-state"}, {"type", "#n", "A"}}, ruleStates[1])})
	same(t, got, []any{[]any{"bad", "bad", "ok", "ok", "ok", "ok", "ok"}, []any{nil, "ok", nil, nil, nil, "ok", "ok"}})
}

var (
	wordsPassword = regexp.MustCompile(`^(?:[A-Z][a-z]{2,8}([-._+=]))(?:[A-Z][a-z]{2,8}[-._+=])*[0-9]{2}$`)
	charsPassword = regexp.MustCompile(`^[A-HJ-NP-Za-km-z2-9!#$%&*+\-.=?@_]+$`)
)

// generate presses «Generate» n times and returns the passwords.
func generate(t *testing.T, e *env, page string, kind string, n int) []string {
	t.Helper()
	steps := make([]webtest.Step, 0, 1+2*n)
	steps = append(steps, webtest.Step{"click", `[data-kind="` + kind + `"]`})
	for range n {
		steps = append(steps, webtest.Step{"click", "[data-generate]"}, webtest.Step{"get", "#n", "value"})
	}
	out := make([]string, 0, n)
	for _, v := range e.run(webtest.ScriptCase{HTML: page, Steps: steps}) {
		out = append(out, v.(string))
	}
	return out
}

// TestScript_Generator: the generator is offered only where the browser
// has a source of random numbers; a generated password is shown, entered
// in both fields and meets the rules of the page.
func TestScript_Generator(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.newPasswordPage()
	if !regexp.MustCompile(`<div class="gen"[^>]* hidden>`).MatchString(page) {
		t.Fatal("the generator is offered without the script")
	}
	same(t, e.run(webtest.ScriptCase{HTML: page, NoCrypto: true, Steps: []webtest.Step{{"get", ".gen", "shown"}}}), []any{false})

	button := "[data-generate]"
	steps := []webtest.Step{{"get", ".gen", "shown"}, {"get", ".generated", "shown"}, {"get", button, "text"}, {"get", `[data-kind="words"]`, "@aria-pressed"},
		{"get", `[data-copy="generated"]`, "shown"},
		{"click", button},
		{"get", "#n", "value"}, {"get", "#r", "value"}, {"get", "#generated", "text"}, {"get", ".generated", "shown"}, {"get", button, "text"},
		{"get", "#n", "type"}, {"get", "#r", "type"}, {"get", `[data-eye="n"]`, "@aria-pressed"}, {"get", `[data-copy="generated"]`, "shown"},
		ruleStates[1], {"get", ".rule-count", "text"},
		// Another kind: a new password at once, of that kind.
		{"click", `[data-kind="chars"]`}, {"get", "#n", "value"}, {"get", "#r", "value"},
		{"get", `[data-kind="chars"]`, "@aria-pressed"}, {"get", `[data-kind="words"]`, "@aria-pressed"},
		{"click", `[data-copy="generated"]`}, {"copied"}, {"get", "#generated", "text"},
		{"submit", "form[data-once]"}, {"get", "#n", "type"}}
	got := e.run(webtest.ScriptCase{HTML: page, Clipboard: true, Steps: steps})
	first, second := got[5].(string), got[17].(string)
	want := []any{true, false, e.text("portal.new.generator.generate"), "true", false,
		first, first, first, true, e.text("portal.new.generator.again"),
		"text", "password", "true", true,
		[]any{"ok", "ok", "ok", "ok", "ok", "ok", "ok"}, " " + e.text("portal.new.count", "n", len(first)),
		second, second, "true", "false",
		[]any{second}, second,
		true, "password"}
	same(t, got, want)
	if !wordsPassword.MatchString(first) || len(first) < 15 {
		t.Errorf("words password %q", first)
	}
	if !charsPassword.MatchString(second) || len(second) != 20 {
		t.Errorf("chars password %q", second)
	}

	// The starting kind and the sizes come from the settings.
	e = newEnv(t)
	e.core.set(func(f *fakeCore) { f.info.Generator = core.Generator{Kind: core.GeneratorChars, Words: 6, Length: 31} })
	page = e.newPasswordPage()
	for _, p := range generate(t, e, page, "chars", 20) {
		if !charsPassword.MatchString(p) || len(p) != 31 {
			t.Errorf("chars password %q", p)
		}
	}
	for _, p := range generate(t, e, page, "words", 20) {
		if !wordsPassword.MatchString(p) || strings.Count(p, p[len(p)-3:len(p)-2]) != 6 {
			t.Errorf("words password %q: want 6 words with one separator", p)
		}
	}
}

// TestScript_GeneratorBounds: a generated password is never shorter than
// the least length, never longer than the greatest one, and never holds
// the user name.
func TestScript_GeneratorBounds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		policy   core.Policy
		gen      core.Generator
		username string
		// words is false where a words password cannot fit: the kind is
		// not offered.
		words bool
	}{
		{"a long least length", core.Policy{MinLength: 64, MaxLength: 128}, core.Generator{Kind: core.GeneratorWords, Words: 3, Length: 8}, testUser, true},
		{"the greatest length equals the least", core.Policy{MinLength: 20, MaxLength: 20}, core.Generator{Kind: core.GeneratorWords, Words: 3, Length: 64}, testUser, true},
		{"no room for words", core.Policy{MinLength: 8, MaxLength: 12}, core.Generator{Kind: core.GeneratorWords, Words: 4, Length: 20}, testUser, false},
		{"a user name that is a common word", core.Policy{MinLength: 15, MaxLength: 128, DenyUsername: true}, core.Generator{Kind: core.GeneratorWords, Words: 8, Length: 128}, "the@example.org", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.core.set(func(f *fakeCore) { f.info.Policy, f.info.Generator, f.linkUser = c.policy, c.gen, c.username })
			r := e.post(pathLink, linkForm(c.username, testLink))
			if r.Code != http.StatusOK {
				t.Fatalf("status %d", r.Code)
			}
			name := strings.Split(c.username, "@")[0]
			check := func(kind string, passwords []string) {
				for _, p := range passwords {
					if len(p) < c.policy.MinLength || len(p) > c.policy.MaxLength {
						t.Errorf("%s password %q has %d characters, want %d-%d", kind, p, len(p), c.policy.MinLength, c.policy.MaxLength)
					}
					if strings.Contains(strings.ToLower(p), name) {
						t.Errorf("%s password %q holds the user name", kind, p)
					}
				}
			}
			check("chars", generate(t, e, r.body, "chars", 40))
			shown := e.run(webtest.ScriptCase{HTML: r.body, Steps: []webtest.Step{{"get", `[data-kind="words"]`, "shown"}, {"get", `[data-kind="chars"]`, "@aria-pressed"}}})
			same(t, shown, []any{c.words, map[bool]string{true: "false", false: "true"}[c.words]})
			if !c.words {
				return
			}
			passwords := generate(t, e, r.body, "words", 150)
			check("words", passwords)
			for _, p := range passwords {
				if !wordsPassword.MatchString(p) {
					t.Errorf("words password %q", p)
				}
			}
		})
	}
}

// TestScript_SecondPages: the script serves the pages of a signed-in
// person as it serves the «New password» page: forms are sent once, each
// password field has its own button, the generator fills the two fields
// of the new password and leaves the current one alone.
func TestScript_SecondPages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	change, app := e.get(pathChange).body, e.act(pathApp, nil).body
	e.core.set(func(f *fakeCore) { f.account.TOTP = true })
	e.act(pathSignOut, nil)
	e.post(pathSignIn, signInForm(testUser, testPassword))
	code := e.get(pathCode).body
	// The pages are run in a browser of their own: this one waits for a
	// code and is not shown the sign-in page the script is read from.
	e = newEnv(t)
	form := "form[data-once]"
	for name, page := range map[string]string{"code": code, "change": change, "app": app} {
		if strings.Count(page, "data-once") != 1 {
			t.Fatalf("%s: %d forms that are sent once", name, strings.Count(page, "data-once"))
		}
		got := e.run(webtest.ScriptCase{HTML: page, Steps: []webtest.Step{{"submit", form}, {"submit", form}, {"pageshow"}, {"submit", form}}})
		if !reflect.DeepEqual(got, []any{true, false, true}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	// Two password fields, two buttons: each shows its own field.
	got := e.run(webtest.ScriptCase{HTML: change, Steps: []webtest.Step{
		{"all", "[data-eye]", "shown"}, {"click", `[data-eye="current"]`}, {"get", "#current", "type"}, {"get", "#n", "type"},
		{"click", `[data-eye="n"]`}, {"get", "#current", "type"}, {"get", "#n", "type"}, {"get", "#r", "type"},
	}})
	same(t, got, []any{[]any{true, true}, "text", "password", "text", "text", "password"})
	got = e.run(webtest.ScriptCase{HTML: app, Steps: []webtest.Step{{"click", `[data-eye="p"]`}, {"get", "#p", "type"}}})
	same(t, got, []any{"text"})
	// The generator and the rules work on the new password.
	got = e.run(webtest.ScriptCase{HTML: change, Steps: []webtest.Step{
		{"type", "#current", testPassword}, {"get", "[data-generator]", "shown"}, {"click", "[data-generate]"},
		{"get", "#generated", "text"}, {"get", "#n", "value"}, {"get", "#r", "value"}, {"get", "#current", "value"},
		{"all", "[data-rule]", "@data-state"},
	}})
	password, _ := got[1].(string)
	if got[0] != true || len(password) < 15 || got[2] != password || got[3] != password || got[4] != testPassword {
		t.Fatalf("the generator on the change page: %v", got)
	}
	for _, state := range got[5].([]any) {
		if state != "ok" {
			t.Errorf("a generated password breaks a rule: %v", got[5])
			break
		}
	}
}
