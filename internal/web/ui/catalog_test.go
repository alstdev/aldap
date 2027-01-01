package ui

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	"aldap/internal/web/webtest"
)

func bundle(t *testing.T) *Bundle {
	t.Helper()
	b, err := LoadBundle(func(lang, key string) { t.Errorf("text %s is missing in %s", key, lang) })
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var rePlaceholder = regexp.MustCompile(`\{[a-z_]+\}`)

// placeholders lists the placeholders of the texts. The forms of the name
// of the password of the directory count as one: which form a sentence
// needs depends on the language.
func placeholders(texts ...string) []string {
	set := map[string]bool{}
	for _, t := range texts {
		for _, p := range rePlaceholder.FindAllString(t, -1) {
			for _, f := range passwordForms {
				if p == f[0] {
					p = "{password}"
				}
			}
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// TestCatalogs_Complete: both languages have the same keys, every plural
// text has exactly the forms its language needs, and a text uses the same
// placeholders in both languages (SPEC §20.4).
func TestCatalogs_Complete(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	en, uk := b.Catalog(LangEN), b.Catalog(LangUK)
	if !reflect.DeepEqual(en.Keys(), uk.Keys()) {
		miss := func(a, b *Catalog) (out []string) {
			for _, k := range a.Keys() {
				if !b.Has(k) {
					out = append(out, k)
				}
			}
			return out
		}
		t.Fatalf("the catalogs differ:\nonly in en: %v\nonly in uk: %v", miss(en, uk), miss(uk, en))
	}
	if len(en.Keys()) < 100 {
		t.Fatalf("only %d keys were loaded", len(en.Keys()))
	}
	for _, lang := range Langs {
		c := b.Catalog(lang)
		want := append([]string(nil), PluralForms(lang)...)
		sort.Strings(want)
		for key, forms := range c.PluralKeys() {
			if !reflect.DeepEqual(forms, want) {
				t.Errorf("%s: %s has the forms %v, want %v", lang, key, forms, want)
			}
		}
		for _, text := range c.Texts() {
			if strings.TrimSpace(text) == "" || text != strings.TrimSpace(text) {
				t.Errorf("%s: empty text or spaces around %q", lang, text)
			}
			if strings.ContainsAny(text, "<>") {
				t.Errorf("%s: markup in the text %q", lang, text)
			}
		}
	}
	if !reflect.DeepEqual(en.PluralKeys() == nil, uk.PluralKeys() == nil) || len(en.PluralKeys()) != len(uk.PluralKeys()) {
		t.Fatalf("plural texts: %d in en, %d in uk", len(en.PluralKeys()), len(uk.PluralKeys()))
	}
	for _, key := range en.Keys() {
		_, plural := en.PluralKeys()[key]
		if _, ukPlural := uk.PluralKeys()[key]; plural != ukPlural {
			t.Errorf("%s is a plural text in one language only", key)
			continue
		}
		var a, c []string
		if plural {
			a, c = placeholders(mapValues(en.plurals[key])...), placeholders(mapValues(uk.plurals[key])...)
		} else {
			a, c = placeholders(en.texts[key]), placeholders(uk.texts[key])
		}
		if !reflect.DeepEqual(a, c) {
			t.Errorf("%s: placeholders %v in en, %v in uk", key, a, c)
		}
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// reWordApostrophe matches a typewriter apostrophe in a word; standing
// alone, it is a character a value may hold.
var reWordApostrophe = regexp.MustCompile("\\pL['`]|['`]\\pL")

// TestCatalogs_Ukrainian: the Ukrainian texts are Ukrainian (letters of
// other alphabets and the typewriter apostrophe in a word are mistakes),
// and the English ones carry no Cyrillic.
func TestCatalogs_Ukrainian(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	for _, text := range b.Catalog(LangUK).Texts() {
		if strings.ContainsAny(text, "ыэъёЫЭЪЁ`") || reWordApostrophe.MatchString(text) {
			t.Errorf("uk: %q", text)
		}
	}
	en := b.Catalog(LangEN)
	for _, key := range en.Keys() {
		if key == "menu.lang.uk" || key == "privacy.notice.lang_uk" {
			continue // the name of a language is written in that language
		}
		for _, r := range en.texts[key] {
			if unicode.Is(unicode.Cyrillic, r) {
				t.Errorf("en: %s = %q", key, en.texts[key])
				break
			}
		}
	}
	if got := b.Catalog(LangUK).T("menu.lang.en"); got != "English" {
		t.Errorf("menu.lang.en in uk = %q", got)
	}
}

// wordsNotInGlossary are the words the interface does not use, with the word
// of the glossary (docs/glossary.md) that replaces them.
var wordsNotInGlossary = map[string][]struct {
	word    *regexp.Regexp
	instead string
}{
	LangUK: {
		{regexp.MustCompile(`консол`), "адмінпанель, командний рядок"},
		{regexp.MustCompile(`(^|[^а-яіїєґ])панел`), "адмінпанель"},
		{regexp.MustCompile(`адмінк`), "адмінпанель"},
		{regexp.MustCompile(`термінал`), "командний рядок"},
		{regexp.MustCompile(`код[а-яіїєґ]* 2fa`), "2FA-код"},
		{regexp.MustCompile(`застосун[а-яіїєґ]* автентифікації`), "застосунок-автентифікатор"},
		{regexp.MustCompile(`акаунт`), "обліковий запис"},
		{regexp.MustCompile(`(сервісн|технічн)[а-яіїєґ]* облік`), "службовий обліковий запис"},
		{regexp.MustCompile(`сесі[яїюйє]`), "сеанс"},
		{regexp.MustCompile(`тимчасов[а-яіїєґ]* призупин`), "тимчасове блокування"},
		{regexp.MustCompile(`термін[а-яіїєґ]* дії`), "строк дії"},
		{regexp.MustCompile(`за замовчуванням`), "типово"},
	},
	LangEN: {
		{regexp.MustCompile(`\bconsoles?\b`), "admin panel"},
		{regexp.MustCompile(`(^|[^n]|[^i]n|[^m]in) panels?\b`), "admin panel"},
		{regexp.MustCompile(`\badministrator panel`), "admin panel"},
		{regexp.MustCompile(`\bemergency admin\b`), "emergency administrator"},
		{regexp.MustCompile(`\bauthenticator( [^a]|[^ ]|$)`), "authenticator app"},
		{regexp.MustCompile(`\borganiz|\bcolor|\blicense|\bcatalog\b`), "the British spelling"},
	},
}

// reCode is a name of the configuration inside a text: it is written as it is.
var reCode = regexp.MustCompile(`\{\w+\}|(?:console|color|catalog|license|panel)[_=]\S*|\S*[_.](?:console|color|catalog|license|panel)\S*|\b(?:main|read|edit), console\b|\bconsole (?:or|and|= )`)

// TestCatalogs_Glossary keeps the interface to the words of
// docs/glossary.md (SPEC §20.4).
func TestCatalogs_Glossary(t *testing.T) {
	b, err := LoadBundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	for lang, words := range wordsNotInGlossary {
		c := b.Catalog(lang)
		for _, key := range c.Keys() {
			text := strings.ToLower(reCode.ReplaceAllString(c.texts[key], ""))
			for _, w := range words {
				if w.word.MatchString(text) {
					t.Errorf("%s: %s = %q: write %s", lang, key, c.texts[key], w.instead)
				}
			}
		}
	}
}

// sources returns the templates and the Go files (tests excluded) of the
// web packages.
func sources(t *testing.T) (templates, code map[string]string) {
	t.Helper()
	templates, code = map[string]string{}, map[string]string{}
	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		switch {
		case strings.HasSuffix(p, ".html"):
			templates[p] = string(data)
		case strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") && !strings.Contains(p, "webtest"):
			code[p] = string(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(templates) < 6 || len(code) < 10 {
		t.Fatalf("found %d templates and %d Go files", len(templates), len(code))
	}
	return templates, code
}

var (
	reTemplateKey = regexp.MustCompile(`\.(?:T|N) "([^"]+)"`)
	reGoLiteral   = regexp.MustCompile(`"((?:[a-z0-9_]+\.)+[a-z0-9_]*)"`)
	reGoCall      = regexp.MustCompile(`\.(?:T|N)\("([^"]+)"`)
)

// TestCatalogs_KeysInUse: every text a page asks for exists, and every
// text of the catalogs is used by a template or by the code.
func TestCatalogs_KeysInUse(t *testing.T) {
	t.Parallel()
	en := bundle(t).Catalog(LangEN)
	templates, code := sources(t)
	used, prefixes := map[string]bool{}, []string{}
	for name, body := range templates {
		for _, m := range reTemplateKey.FindAllStringSubmatch(body, -1) {
			if !en.Has(m[1]) {
				t.Errorf("%s asks for %q, which no catalog has", name, m[1])
			}
			used[m[1]] = true
		}
	}
	for name, body := range code {
		for _, m := range reGoCall.FindAllStringSubmatch(body, -1) {
			if !strings.HasSuffix(m[1], ".") && !en.Has(m[1]) {
				t.Errorf("%s asks for %q, which no catalog has", name, m[1])
			}
		}
		for _, m := range reGoLiteral.FindAllStringSubmatch(body, -1) {
			if strings.HasSuffix(m[1], ".") {
				prefixes = append(prefixes, m[1])
			} else {
				used[m[1]] = true
			}
		}
	}
	for _, key := range en.Keys() {
		ok := used[key]
		for _, p := range prefixes {
			ok = ok || strings.HasPrefix(key, p)
		}
		if !ok {
			t.Errorf("text %q is used nowhere", key)
		}
	}
}

var (
	reAction   = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	reAnyTag   = regexp.MustCompile(`(?s)<[^>]*>`)
	reTextAttr = regexp.MustCompile(`(?i)\b(aria-label|title|placeholder|alt|label|value)="([^"]*)"`)
)

// TestTemplates_NoVisibleStrings: a template holds no text of its own,
// every visible string comes from the catalogs (hard rule 12), and no
// inline script, style or event handler.
func TestTemplates_NoVisibleStrings(t *testing.T) {
	t.Parallel()
	templates, _ := sources(t)
	for name, body := range templates {
		webtest.CheckNoInline(t, name, body)
		plain := reAction.ReplaceAllString(body, "")
		for _, m := range reTextAttr.FindAllStringSubmatch(plain, -1) {
			if strings.EqualFold(m[1], "value") {
				continue // checked below: only machine values
			}
			if strings.TrimSpace(m[2]) != "" {
				t.Errorf("%s: attribute %s holds the text %q", name, m[1], m[2])
			}
		}
		for _, m := range regexp.MustCompile(`(?i)\bvalue="([^"]*)"`).FindAllStringSubmatch(plain, -1) {
			if strings.ContainsFunc(m[1], func(r rune) bool { return unicode.IsUpper(r) || unicode.IsSpace(r) || r > unicode.MaxASCII }) {
				t.Errorf("%s: value %q looks like a visible text", name, m[1])
			}
		}
		text := reAnyTag.ReplaceAllString(regexp.MustCompile(`(?is)<svg\b.*?</svg>`).ReplaceAllString(plain, ""), "")
		for _, word := range strings.Fields(text) {
			if strings.ContainsFunc(word, unicode.IsLetter) {
				t.Errorf("%s: visible text %q outside the catalogs", name, word)
			}
		}
	}
}

func TestCatalog_Plurals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		lang string
		n    int
		want string
	}{
		{LangEN, 0, "other"}, {LangEN, 1, "one"}, {LangEN, 2, "other"}, {LangEN, 21, "other"}, {LangEN, -1, "one"},
		{LangUK, 0, "many"}, {LangUK, 1, "one"}, {LangUK, 2, "few"}, {LangUK, 4, "few"}, {LangUK, 5, "many"},
		{LangUK, 11, "many"}, {LangUK, 12, "many"}, {LangUK, 14, "many"}, {LangUK, 21, "one"}, {LangUK, 22, "few"},
		{LangUK, 25, "many"}, {LangUK, 101, "one"}, {LangUK, 111, "many"}, {LangUK, 112, "many"}, {LangUK, 1002, "few"}, {LangUK, -3, "few"},
	}
	for _, tc := range cases {
		if got := pluralCategory(tc.lang, tc.n); got != tc.want {
			t.Errorf("%s %d: %s, want %s", tc.lang, tc.n, got, tc.want)
		}
	}
	b := bundle(t)
	en, uk := b.Catalog(LangEN), b.Catalog(LangUK)
	for n, want := range map[int]string{1: "1 хвилину тому", 3: "3 хвилини тому", 5: "5 хвилин тому", 21: "21 хвилину тому"} {
		if got := uk.N("time.ago.minutes", n); got != want {
			t.Errorf("uk %d: %q", n, got)
		}
	}
	if got := en.N("time.ago.minutes", 4); got != "4 minutes ago" {
		t.Errorf("en: %q", got)
	}
	if got := en.N("time.ago.minutes", 1); got != "1 minute ago" {
		t.Errorf("en: %q", got)
	}
}

func TestCatalog_NumbersAndPlaceholders(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	en, uk := b.Catalog(LangEN), b.Catalog(LangUK)
	for n, want := range map[int][2]string{
		0: {"0", "0"}, 999: {"999", "999"}, 1248: {"1,248", "1 248"}, 1000000: {"1,000,000", "1 000 000"}, -1500: {"−1,500", "−1 500"},
	} {
		if en.Num(n) != want[0] || uk.Num(n) != want[1] {
			t.Errorf("%d: %q %q", n, en.Num(n), uk.Num(n))
		}
	}
	// A value never fills a placeholder of another value.
	c := &Catalog{lang: LangEN, texts: map[string]string{"x": "{a} and {b}, {n}"}}
	if got := c.T("x", "a", "{b}", "b", "second", "n", 12345); got != "{b} and second, 12,345" {
		t.Errorf("fill: %q", got)
	}
	if got := c.T("x"); got != "{a} and {b}, {n}" {
		t.Errorf("no arguments: %q", got)
	}
}

func TestCatalog_MissingText(t *testing.T) {
	t.Parallel()
	var missed []string
	b, err := LoadBundle(func(lang, key string) { missed = append(missed, lang+":"+key) })
	if err != nil {
		t.Fatal(err)
	}
	c := b.Catalog("fr") // an unknown language reads as English
	if c.Lang() != LangEN {
		t.Fatalf("language %q", c.Lang())
	}
	if got := c.T("no.such.key"); got != "⟦no.such.key⟧" {
		t.Fatalf("%q", got)
	}
	if got := c.N("brand.name", 2); got != "⟦brand.name⟧" {
		t.Fatalf("a plain text as a plural: %q", got)
	}
	if b.Missing() != 2 || !reflect.DeepEqual(missed, []string{"en:no.such.key", "en:brand.name"}) {
		t.Fatalf("missing %d %v", b.Missing(), missed)
	}
}

func TestParseCatalog_Refused(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not TOML":       "a = ",
		"number":         "a = 1",
		"list":           "a = [\"x\"]",
		"half a plural":  "[a]\none = \"x\"\nname = \"y\"",
		"plural no base": "[a]\none = \"x\"",
	} {
		if _, err := parseCatalog(LangEN, []byte(body)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestCatalog_Times(t *testing.T) {
	// Not parallel: the test sets the time zone of the process.
	old := time.Local
	time.Local = time.FixedZone("EET", 2*60*60)
	defer func() { time.Local = old }()
	b := bundle(t)
	en, uk := b.Catalog(LangEN), b.Catalog(LangUK)
	now := time.Date(2026, 12, 10, 8, 45, 0, 0, time.UTC)
	at := time.Date(2026, 12, 10, 7, 41, 0, 0, time.UTC)
	jan := time.Date(2027, 1, 9, 12, 0, 0, 0, time.UTC)
	checks := []struct{ got, want string }{
		{en.Clock(at), "09:41"},
		{en.ClockOrDay(at, now), "09:41"},
		{en.ClockOrDay(at.Add(-48*time.Hour), now), "8 Dec, 09:41"},
		{en.Day(jan, now), "9 Jan 2027"},
		{uk.Day(jan, now), "9 січ. 2027"},
		{en.Day(at, now), "10 Dec"},
		{uk.Day(at, now), "10 груд."},
		{en.DayTime(at, now), "Today, 09:41"},
		{uk.DayTime(at, now), "Сьогодні, 09:41"},
		{en.DayTime(at.Add(-24*time.Hour), now), "9 Dec, 09:41"},
		{en.Ago(10 * time.Second), "just now"},
		{uk.Ago(-time.Minute), "щойно"},
		{en.Ago(4 * time.Minute), "4 minutes ago"},
		{uk.Ago(4 * time.Minute), "4 хвилини тому"},
		{en.Ago(3 * time.Hour), "3 hours ago"},
		{uk.Ago(5 * time.Hour), "5 годин тому"},
		{en.Ago(49 * time.Hour), "2 days ago"},
		{uk.Ago(24 * time.Hour), "1 день тому"},
		{ISO(at), "2026-12-10T07:41:00Z"},
		{en.Span(30 * time.Minute), "30 minutes"},
		{uk.Span(30 * time.Minute), "30 хвилин"},
		{en.Span(time.Hour), "1 hour"},
		{uk.Span(2 * time.Hour), "2 години"},
		{en.Span(90 * time.Minute), "90 minutes"},
		{en.Span(24 * time.Hour), "1 day"},
		{uk.Span(5 * 24 * time.Hour), "5 днів"},
		{en.Span(36 * time.Hour), "36 hours"},
	}
	for i, c := range checks {
		if c.got != c.want {
			t.Errorf("%d: %q, want %q", i, c.got, c.want)
		}
	}
}

// TestCatalog_OneFullStop: a short month at the end of a sentence takes no
// second full stop, in every text of both languages.
func TestCatalog_OneFullStop(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	uk := b.Catalog(LangUK)
	for _, tc := range []struct{ text, want string }{
		{"до {date}.", "до 7 груд."},
		{"до {date}. Потім {date}, {time}.", "до 7 груд. Потім 7 груд., 10:46."},
	} {
		if got := uk.fill(tc.text, []any{"date", "7 груд.", "time", "10:46"}); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.text, got, tc.want)
		}
	}
	name := regexp.MustCompile(`\{(\w+)\}`)
	for _, lang := range []string{LangEN, LangUK} {
		c := b.Catalog(lang)
		for _, text := range c.Texts() {
			var args []any
			for _, m := range name.FindAllStringSubmatch(text, -1) {
				args = append(args, m[1], "7 груд.")
			}
			if got := c.fill(text, args); strings.Contains(got, "..") {
				t.Errorf("%s: %q", lang, got)
			}
		}
	}
}
