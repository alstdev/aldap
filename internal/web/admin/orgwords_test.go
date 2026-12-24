package admin

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// withWords gives the fake the words of the organization.
func withWords(e *env) {
	e.core.set(func(f *fakeCore) {
		p := f.settings.Policy
		p.Configured.DenyOrgWords, p.Effective.DenyOrgWords = true, true
		p.Words = core.OrgWordsSettings{MaxWords: config.VaultMaxDenyWords, MinLength: config.VaultMinDenyWord, MaxLength: config.VaultMaxDenyWord,
			Words: []core.OrgWord{{Word: "insigno", Sources: []string{"product"}}, {Word: "example", Sources: []string{"org_name", "page_host"}},
				{Word: "wiki", Sources: []string{"profile"}}}}
	})
}

func wordsForm() url.Values {
	form := settingsValues()
	form.Set(fieldDenyOrgWords, "1")
	form.Set(fieldDenyWords, "")
	return form
}

// TestOrgWords_Form: the page shows the collected words with where they
// come from, to read only, and the field of the own words; what is saved
// is what changed (scenario 464).
func TestOrgWords_Form(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		withWords(e)
		e.lang = langHeader[lang]
		r := e.get(pathSettings)
		webtest.CheckNoInline(t, "settings", r.body)
		contains(t, lang, r.body, e.text("settings.auto_words.source.product", "words", "insigno"), e.text("settings.auto_words.source.org_name", "words", "example"),
			e.text("settings.auto_words.source.page_host", "words", "example"), e.text("settings.auto_words.source.profile", "words", "wiki"))
		e.has(r, "settings.deny_org_words.label", "settings.deny_org_words.hint", "settings.auto_words.label", "settings.auto_words.hint", "settings.deny_words.label", "settings.deny_words.hint")
		e.hasNot(r, "settings.deny_org_words.warning", "settings.deny_words.latin")
		if strings.Contains(r.body, `name="auto_words"`) {
			t.Error("the collected words are a field of the form")
		}
		if !regexp.MustCompile(`name="deny_org_words"[^>]* checked`).MatchString(r.body) || !strings.Contains(r.body, `<textarea class="input input-area mono" id="s-deny_words" name="deny_words"`) {
			t.Error("the fields of the words are not in the form")
		}
	}

	e := actionEnv(t, core.RoleAdmin)
	withWords(e)
	save := func(form url.Values) core.PolicyOverride {
		t.Helper()
		if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
			t.Fatalf("%d %v", r.Code, regexp.MustCompile(`<span class="field-error"[^<]*</span>`).FindAllString(r.body, -1))
		}
		return *e.core.put.Policy
	}
	if o := save(wordsForm()); o.DenyOrgWords != nil || o.DenyWords != nil {
		t.Errorf("nothing changed: %+v", o)
	}
	form := wordsForm()
	form.Set(fieldDenyWords, " Lviv \r\n\r\nharbor\r\nLVIV\r\n")
	if o := save(form); o.DenyWords == nil || !slices.Equal(*o.DenyWords, []string{"Lviv", "harbor"}) || o.DenyOrgWords != nil {
		t.Errorf("words added: %+v", o)
	}
	form = wordsForm()
	form.Del(fieldDenyOrgWords)
	if o := save(form); o.DenyOrgWords == nil || *o.DenyOrgWords || o.DenyWords != nil {
		t.Errorf("the rule turned off: %+v", o)
	}
	// Words of the file: taken out here they stay out, and the words of
	// the file put back forget what is stored.
	e.core.set(func(f *fakeCore) {
		p := f.settings.Policy
		p.Configured.DenyWords, p.Effective.DenyWords = []string{"lviv"}, []string{"lviv"}
	})
	if o := save(wordsForm()); o.DenyWords == nil || len(*o.DenyWords) != 0 {
		t.Errorf("the words of the file taken out: %+v", o)
	}
	e.core.set(func(f *fakeCore) {
		p := f.settings.Policy
		p.Effective.DenyWords, p.Stored.DenyWords = []string{}, &[]string{}
	})
	form.Set(fieldDenyOrgWords, "1")
	form.Set(fieldDenyWords, "lviv")
	if o := save(form); o.DenyWords != nil {
		t.Errorf("the words of the file put back: %+v", o)
	}
}

// TestOrgWords_Off: a rule turned off has a warning next to it, and the
// collected words are not used; Latin letters are asked for where the
// passwords are Latin.
func TestOrgWords_Off(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	withWords(e)
	e.core.set(func(f *fakeCore) {
		p := f.settings.Policy
		p.Effective.DenyOrgWords, p.Effective.ASCIIOnly, p.Warnings = false, true, []string{"deny_org_words"}
	})
	r := e.get(pathSettings)
	e.has(r, "settings.deny_org_words.warning", "settings.auto_words.off", "settings.deny_words.latin")
	if strings.Contains(r.body, "insigno") {
		t.Error("words that are not used are shown")
	}
}

// TestOrgWords_Refused: a line that is no word, a word too short or too
// long and the two hundred and first word are refused with the reason,
// and what was typed stays in the field.
func TestOrgWords_Refused(t *testing.T) {
	t.Parallel()
	many := make([]string, 201)
	for i := range many {
		many[i] = fmt.Sprintf("word%d", i)
	}
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		withWords(e)
		e.lang = langHeader[lang]
		cat := e.h.Renderer().Bundle().Catalog(lang)
		size := func(line int, word string) string {
			return cat.T("settings.deny_words.error_size", "line", line, "word", word, "min", 4, "max", 64)
		}
		for _, tc := range []struct{ value, message string }{
			{"harbor\nabc", size(2, "abc")},
			{strings.Repeat("a", 65), size(1, strings.Repeat("a", 40)+"…")},
			{"harbor\n\nnew york", cat.T("settings.deny_words.error_shape", "line", 3, "word", "new york")},
			{"<b>harbor", cat.T("settings.deny_words.error_shape", "line", 1, "word", "<b>harbor")},
			{strings.Join(many, "\n"), cat.N("settings.deny_words.error_count", 200)},
		} {
			before := e.core.called("settings-put")
			form := wordsForm()
			form.Set(fieldDenyWords, tc.value)
			r := e.act(pathSettings, form)
			if r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != before {
				t.Errorf("%s %.40q: %d, sent %v", lang, tc.value, r.Code, e.core.called("settings-put") != before)
			}
			if !strings.Contains(r.body, `<span class="field-error" id="s-deny_words-error">`+template.HTMLEscapeString(tc.message)+`</span>`) {
				t.Errorf("%s %.40q: the field is not marked with %q", lang, tc.value, tc.message)
			}
			if !strings.Contains(r.body, ">"+template.HTMLEscapeString(tc.value)+"</textarea>") {
				t.Errorf("%s %.40q: the typed words are lost", lang, tc.value)
			}
		}
		// Exactly two hundred words are taken.
		form := wordsForm()
		form.Set(fieldDenyWords, strings.Join(many[:200], "\n"))
		if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
			t.Errorf("%s: 200 words: %d", lang, r.Code)
		}
	}
}

// TestOrgWords_SameRules: the page and the core agree on what a word is.
func TestOrgWords_SameRules(t *testing.T) {
	t.Parallel()
	s := core.OrgWordsSettings{MaxWords: config.VaultMaxDenyWords, MinLength: config.VaultMinDenyWord, MaxLength: config.VaultMaxDenyWord}
	for _, w := range []string{"abcd", "abc", "львів", "лев", "ab-cd", "ab_cd", "2024", "a\u0301bcd", "\xff\xfeabcd", strings.Repeat("я", 64), strings.Repeat("я", 65), "ab.cd", "abcd1"} {
		_, _, ok := wordLines(w, s)
		if want := config.CheckDenyWord(w) == nil; ok != want {
			t.Errorf("%q: the page says %v, the core %v", w, ok, want)
		}
	}
}

// TestOrgWords_OldCore: a core without the words shows no field, and the
// form keeps what is stored.
func TestOrgWords_OldCore(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.settings.Policy.Stored.DenyWords = &[]string{"harbor"} })
	if r := e.get(pathSettings); strings.Contains(r.body, "deny_words") || strings.Contains(r.body, "deny_org_words") {
		t.Error("fields of an older core")
	}
	if r := e.act(pathSettings, wordsForm()); r.Code != http.StatusSeeOther {
		t.Fatalf("status %d", r.Code)
	}
	if o := e.core.put.Policy; o.DenyWords == nil || !slices.Equal(*o.DenyWords, []string{"harbor"}) {
		t.Errorf("stored words are lost: %+v", o)
	}
}

// TestOrgWords_ConsolePassword: a console password with a word of the
// organization is refused with the word, by a link and on the account
// page.
func TestOrgWords_ConsolePassword(t *testing.T) {
	t.Parallel()
	const password = "S3CR3T-my-example-console-9"
	e := newEnv(t)
	e.signIn()
	form := url.Values{"current": {testPassword}, "otp": {testCode}, "password": {password}, "repeat": {password}}
	r := e.act(pathAccount+"/password", form)
	if want := e.text("connect.password.error.org_words", "words", "example"); r.Code != http.StatusBadRequest || !strings.Contains(r.body, want) || strings.Contains(r.body, password) {
		t.Errorf("account: %d, the word is named: %v", r.Code, strings.Contains(r.body, want))
	}
}
