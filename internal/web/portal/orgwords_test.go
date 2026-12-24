package portal

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// denied reads the words the script of a page looks for.
func denied(t *testing.T, page string) []string {
	t.Helper()
	m := regexp.MustCompile(`data-denied="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		return nil
	}
	return strings.Fields(m[1])
}

// TestOrgWords_Page: the rule is listed on every page of a new password,
// with the words of the organization and those of the person; its text
// says which words an administrator chose alone, and without words there
// is no rule (scenario 465).
func TestOrgWords_Page(t *testing.T) {
	t.Parallel()
	pages := map[string]func(e *env) resp{
		"link": func(e *env) resp { return e.post(pathLink, linkForm(testUser, testLink)) },
		"first password": func(e *env) resp {
			e.core.set(func(f *fakeCore) { f.step = core.StepSetPassword })
			e.signIn()
			return e.get(pathNew)
		},
		"change": func(e *env) resp {
			e.signIn()
			return e.get(pathChange)
		},
	}
	for name, open := range pages {
		e := newEnv(t)
		e.core.set(func(f *fakeCore) { f.words = []string{"harbor"} })
		r := open(e)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: status %d", name, r.Code)
		}
		e.has(r, "portal.new.rule.org_words")
		if got, want := denied(t, r.body), []string{"insigno", "aldap", "example", "harbor"}; !slices.Equal(got, want) {
			t.Errorf("%s: words %q, want %q", name, got, want)
		}
		e.core.set(func(f *fakeCore) { f.info.Policy.DenyOrgWords, f.info.Words, f.words = false, []string{"lviv"}, nil })
		e.set(func() { e.now = e.now.Add(infoTTL + 1) })
		r = open(e)
		e.has(r, "portal.new.rule.deny_words")
		e.hasNot(r, "portal.new.rule.org_words")
		if got := denied(t, r.body); !slices.Equal(got, []string{"lviv"}) {
			t.Errorf("%s: the own words alone: %q", name, got)
		}
		e.core.set(func(f *fakeCore) { f.info.Words = nil })
		e.set(func() { e.now = e.now.Add(infoTTL + 1) })
		r = open(e)
		e.hasNot(r, "portal.new.rule.deny_words", "portal.new.rule.org_words")
		if strings.Contains(r.body, "data-denied") || strings.Contains(r.body, `data-rule="org_words"`) {
			t.Errorf("%s: a rule without words", name)
		}
	}
}

// TestOrgWords_Refused: without the script the core refuses the password;
// the page names the words found, marks the rule and keeps the words of
// the person of a link for the next try. The password is not written back.
func TestOrgWords_Refused(t *testing.T) {
	t.Parallel()
	const password = "S3CR3T-Example-Harbor-9"
	e := newEnv(t)
	e.core.set(func(f *fakeCore) {
		f.words, f.broken, f.found = []string{"harbor"}, []string{core.RuleOrgWords}, []string{"example", "harbor"}
	})
	page := e.post(pathLink, linkForm(testUser, testLink))
	if !strings.Contains(page.body, `<input type="hidden" name="own_words" value="harbor">`) {
		t.Fatal("the form of a link does not carry the words of the person")
	}
	form := linkPasswordForm(testUser, testLink, password)
	form.Set("own_words", "harbor")
	r := e.post(pathLinkNew, form)
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", r.Code)
	}
	for _, want := range []string{e.text("portal.new.error.org_words", "words", "example, harbor"), e.text("portal.new.found", "words", "example, harbor"),
		`name="own_words" value="harbor"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if !regexp.MustCompile(`data-rule="org_words"[^>]* data-state="bad"`).MatchString(r.body) {
		t.Error("the rule is not marked")
	}
	if strings.Contains(r.body, password) || strings.Contains(r.body, "text of the core") {
		t.Error("the page holds the password or the text of the core")
	}
	if got := denied(t, r.body); !slices.Contains(got, "harbor") {
		t.Errorf("the script looks for %q", got)
	}
	// With another broken rule of the list the message points to the list,
	// where the words are named.
	e.core.set(func(f *fakeCore) { f.broken = []string{core.RuleMinLength, core.RuleOrgWords} })
	r = e.post(pathLinkNew, form)
	e.has(r, "portal.new.error.rules")
	if !strings.Contains(r.body, e.text("portal.new.found", "words", "example, harbor")) {
		t.Error("the rule does not name the words")
	}
	// What the form carries is escaped and bounded.
	form.Set("own_words", `"><b>x`)
	if r = e.post(pathLinkNew, form); strings.Contains(r.body, "<b>x") {
		t.Error("the words of the form are written as they are")
	}
	form.Set("own_words", strings.Repeat("a", maxOwnWords+1))
	if r = e.post(pathLinkNew, form); strings.Contains(r.body, strings.Repeat("a", maxOwnWords+1)) {
		t.Error("the words of the form have no bound")
	}
}

// TestNotice_LinkCode: after the notice of a link the page of the new
// password asks for the 2FA code and has the words of the person, as
// without the notice.
func TestNotice_LinkCode(t *testing.T) {
	t.Parallel()
	e := noticeEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.linkCode, f.words = true, []string{"harbor"} })
	e.post(pathLink, linkForm(testUser, testLink))
	f := linkForm(testUser, testLink)
	f.Set("version", "4")
	r := e.post(pathLinkNotice, f)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	for _, want := range []string{`name="with_code" value="1"`, `name="otp"`, `name="own_words" value="harbor"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page after the notice lacks %q", want)
		}
	}
}

// TestScript_OrgWords: a word of the organization is found while the
// password is typed, whatever its case, and named; taken out, the rule is
// met again.
func TestScript_OrgWords(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.words = []string{"harbor"} })
	page := e.newPasswordPage()
	rule, found := `[data-rule="org_words"]`, ".rule-found"
	read := []webtest.Step{{"get", rule, "@data-state"}, {"get", found, "shown"}, {"get", found, "text"}}
	typed := func(s string) []webtest.Step { return append([]webtest.Step{{"type", "#n", s}}, read...) }
	got := e.run(webtest.ScriptCase{HTML: page, Steps: slices.Concat(typed("ExAmPlE"), typed("my-HARBOR-example"), typed("exampl"))})
	same(t, got, []any{
		nil, true, e.text("portal.new.found", "words", "example"),
		nil, true, e.text("portal.new.found", "words", "example, harbor"),
		"ok", false, ""})
}

// TestScript_GeneratorOrgWords: neither kind of the generator gives a
// password with a word of the list, whatever the settings are.
func TestScript_GeneratorOrgWords(t *testing.T) {
	t.Parallel()
	runs := frequentRuns(t, 200)
	for _, c := range []struct {
		name  string
		words []string
	}{
		{"names", []string{"insigno", "aldap", "example"}},
		{"200 words", runs},
	} {
		for _, gen := range []core.Generator{{Kind: core.GeneratorWords, Words: 3, Length: 8}, {Kind: core.GeneratorWords, Words: 4, Length: 20}, {Kind: core.GeneratorChars, Words: 8, Length: 128}} {
			t.Run(fmt.Sprintf("%s/%s-%d-%d", c.name, gen.Kind, gen.Words, gen.Length), func(t *testing.T) {
				t.Parallel()
				e := newEnv(t)
				e.core.set(func(f *fakeCore) { f.info.Words, f.info.Generator = c.words, gen })
				page := e.newPasswordPage()
				for _, kind := range []string{"words", "chars"} {
					passwords := generate(t, e, page, kind, 60)
					if len(passwords) != 60 || passwords[0] == "" {
						t.Fatalf("%s: no password", kind)
					}
					for _, p := range passwords {
						if i := slices.IndexFunc(c.words, func(w string) bool { return strings.Contains(strings.ToLower(p), w) }); i >= 0 {
							t.Errorf("%s password %q has the word %q", kind, p, c.words[i])
						}
					}
				}
			})
		}
	}
}

// frequentRuns are the n four-letter runs that take the most words out of
// the list of the generator: the worst words an administrator can deny.
func frequentRuns(t *testing.T, n int) []string {
	t.Helper()
	left := strings.Fields(wordList)
	out := make([]string, 0, n)
	for range n {
		count := map[string]int{}
		best := ""
		for _, w := range left {
			seen := map[string]bool{}
			for i := 0; i+4 <= len(w); i++ {
				if run := w[i : i+4]; !seen[run] {
					seen[run] = true
					count[run]++
					if c := count[run]; c > count[best] || c == count[best] && run < best {
						best = run
					}
				}
			}
		}
		out = append(out, best)
		left = slices.DeleteFunc(left, func(w string) bool { return strings.Contains(w, best) })
	}
	return out
}

// TestWordList_Denied: the worst 200 words of the administrator leave over
// 4096 words of the list, so a password of three words and two digits has
// at least 42 bits, and one of the usual four at least 54.
func TestWordList_Denied(t *testing.T) {
	t.Parallel()
	runs := frequentRuns(t, 200)
	left := slices.DeleteFunc(strings.Fields(wordList), func(w string) bool {
		return slices.ContainsFunc(runs, func(run string) bool { return strings.Contains(w, run) })
	})
	if len(left) < 4096 {
		t.Errorf("%d words stay", len(left))
	}
}
