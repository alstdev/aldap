// Package ui is the look and the texts shared by the web containers
// (SPEC §20.4, §20.5): the translation catalogs, the choice of language
// and theme, the page frame with its menu, the one stylesheet and the one
// script. No visible text lives in code or templates: every string comes
// from the catalogs in locales/.
package ui

import (
	"cmp"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/BurntSushi/toml"
)

//go:embed locales/*.toml templates/*.html static/aldap.css static/aldap.js static/portal static/console
var files embed.FS

// Languages of the interface; the first is the default (SPEC §20.4). A
// new language is a new file in locales/ and a line here.
const (
	LangEN = "en"
	LangUK = "uk"
)

// Langs lists the languages in the order of the menu.
var Langs = []string{LangEN, LangUK}

// pluralForms are the CLDR categories a language uses.
var pluralForms = map[string][]string{
	LangEN: {"one", "other"},
	LangUK: {"one", "few", "many", "other"},
}

// Catalog holds the texts of one language.
type Catalog struct {
	lang    string
	texts   map[string]string
	plurals map[string]map[string]string
	missing *atomic.Int64
	// password is what the page calls the password of the directory; ""
	// stands for passwordDefault.
	password string
	// onMissing reports a key that is not in the catalog.
	onMissing func(lang, key string)
}

// Bundle holds the catalogs of every language.
type Bundle struct {
	catalogs map[string]*Catalog
	missing  atomic.Int64
}

// LoadBundle reads the embedded catalogs. onMissing is called for a key
// a page asks for and no catalog has (nil = ignored).
func LoadBundle(onMissing func(lang, key string)) (*Bundle, error) {
	parsed, err := parsedCatalogs()
	if err != nil {
		return nil, err
	}
	b := &Bundle{catalogs: map[string]*Catalog{}}
	for lang, texts := range parsed {
		c := *texts
		c.missing, c.onMissing = &b.missing, onMissing
		b.catalogs[lang] = &c
	}
	return b, nil
}

// parsedCatalogs reads the catalogs of the program once: they do not
// change, and every bundle shares their texts.
var parsedCatalogs = sync.OnceValues(func() (map[string]*Catalog, error) {
	out := map[string]*Catalog{}
	for _, lang := range Langs {
		data, err := fs.ReadFile(files, "locales/"+lang+".toml")
		if err != nil {
			return nil, fmt.Errorf("ui: catalog %s: %w", lang, err)
		}
		if out[lang], err = parseCatalog(lang, data); err != nil {
			return nil, err
		}
	}
	return out, nil
})

// Catalog returns the catalog of a language, the default one for an
// unknown language.
func (b *Bundle) Catalog(lang string) *Catalog {
	if c, ok := b.catalogs[lang]; ok {
		return c
	}
	return b.catalogs[Langs[0]]
}

// Missing counts the lookups of keys no catalog has.
func (b *Bundle) Missing() int64 { return b.missing.Load() }

func parseCatalog(lang string, data []byte) (*Catalog, error) {
	var tree map[string]any
	if err := toml.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("ui: catalog %s: %w", lang, err)
	}
	c := &Catalog{lang: lang, texts: map[string]string{}, plurals: map[string]map[string]string{}}
	var walk func(prefix string, node map[string]any) error
	walk = func(prefix string, node map[string]any) error {
		for k, v := range node {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			switch x := v.(type) {
			case string:
				c.texts[key] = x
			case map[string]any:
				forms, plural, err := pluralTable(x)
				if err != nil {
					return fmt.Errorf("ui: catalog %s: %s: %w", lang, key, err)
				}
				if plural {
					c.plurals[key] = forms
					continue
				}
				if err := walk(key, x); err != nil {
					return err
				}
			default:
				return fmt.Errorf("ui: catalog %s: %s is not a text", lang, key)
			}
		}
		return nil
	}
	if err := walk("", tree); err != nil {
		return nil, err
	}
	return c, nil
}

// pluralTable recognizes a table of plural forms: every key is a CLDR
// category and "other" is present. A table that mixes forms with other
// keys, or lacks "other", is a mistake of the catalog.
func pluralTable(node map[string]any) (forms map[string]string, plural bool, err error) {
	forms = map[string]string{}
	others := 0
	for k, v := range node {
		switch k {
		case "zero", "one", "two", "few", "many", "other":
			s, ok := v.(string)
			if !ok {
				return nil, false, errors.New("a plural form is not a text")
			}
			forms[k] = s
		default:
			others++
		}
	}
	switch {
	case len(forms) == 0:
		return nil, false, nil
	case others > 0:
		return nil, false, errors.New("plural forms are mixed with other keys")
	case forms["other"] == "":
		return nil, false, errors.New(`a plural text needs the form "other"`)
	}
	return forms, true, nil
}

// Lang is the language of the catalog.
func (c *Catalog) Lang() string { return c.lang }

// Keys lists the keys of the catalog, plural ones included, sorted.
func (c *Catalog) Keys() []string {
	out := make([]string, 0, len(c.texts)+len(c.plurals))
	for k := range c.texts {
		out = append(out, k)
	}
	for k := range c.plurals {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Has reports whether the catalog has the key.
func (c *Catalog) Has(key string) bool {
	_, ok := c.texts[key]
	if !ok {
		_, ok = c.plurals[key]
	}
	return ok
}

// passwordDefault is the name of the password of the directory a page
// uses until it knows the one of the settings.
const passwordDefault = "work"

// passwordForms are the forms of the name of the password of the directory
// (SPEC §40.4), [password_name.<name>] in the catalogs, with the
// placeholder of each: as it is, at the start of a sentence, "from the
// password" and "with the password".
var passwordForms = [][2]string{{"{password}", "name"}, {"{password_start}", "start"}, {"{password_of}", "of"}, {"{password_with}", "with"}}

// PasswordNames lists the names of the password of the directory the
// catalog has.
func (c *Catalog) PasswordNames() []string {
	var out []string
	for key := range c.texts {
		if name, ok := strings.CutPrefix(key, "password_name."); ok && strings.HasSuffix(name, ".name") {
			out = append(out, strings.TrimSuffix(name, ".name"))
		}
	}
	sort.Strings(out)
	return out
}

// NamePassword returns the catalog with another name of the password of
// the directory: every text with one of its placeholders uses it. A name
// the catalog does not have, or none, is passwordDefault.
func (c *Catalog) NamePassword(name string) *Catalog {
	named := *c
	named.password = passwordDefault
	if _, ok := c.texts["password_name."+name+".name"]; ok {
		named.password = name
	}
	return &named
}

// passwordPairs are the placeholders of the name of the password of the
// directory with their texts, for a text that has one.
func (c *Catalog) passwordPairs(text string) []string {
	if !strings.Contains(text, "{password") {
		return nil
	}
	name := cmp.Or(c.password, passwordDefault)
	var out []string
	for _, f := range passwordForms {
		out = append(out, f[0], c.texts["password_name."+name+"."+f[1]])
	}
	return out
}

// T returns the text of a key. args are pairs of a placeholder name and
// its value: T("x.until", "time", "10:46") fills {time}. An integer value
// is written with the digit grouping of the language. The placeholders of
// passwordForms are filled without an argument.
func (c *Catalog) T(key string, args ...any) string {
	text, ok := c.texts[key]
	if !ok {
		return c.miss(key)
	}
	return c.fill(text, args)
}

// N returns the plural form of a key for n; {n} is the number.
func (c *Catalog) N(key string, n int, args ...any) string {
	forms, ok := c.plurals[key]
	if !ok {
		return c.miss(key)
	}
	text, ok := forms[pluralCategory(c.lang, n)]
	if !ok {
		text = forms["other"]
	}
	return c.fill(text, append([]any{"n", n}, args...))
}

func (c *Catalog) miss(key string) string {
	if c.missing != nil {
		c.missing.Add(1)
	}
	if c.onMissing != nil {
		c.onMissing(c.lang, key)
	}
	return "⟦" + key + "⟧"
}

func (c *Catalog) fill(text string, args []any) string {
	if !strings.Contains(text, "{") {
		return text
	}
	pairs := c.passwordPairs(text)
	for i := 0; i+1 < len(args); i += 2 {
		name, _ := args[i].(string) //nolint:errcheck // a name that is not a string fills nothing
		var value string
		switch v := args[i+1].(type) {
		case int:
			value = c.Num(v)
		case string:
			value = v
		default:
			value = fmt.Sprint(v)
		}
		if strings.HasSuffix(value, ".") {
			// An abbreviation such as "10 груд." at the end of a sentence
			// takes no second full stop.
			pairs = append(pairs, "{"+name+"}.", value)
		}
		pairs = append(pairs, "{"+name+"}", value)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// Num writes an integer with the digit grouping of the language: 1,248
// in English, 1 248 with a no-break space in Ukrainian.
func (c *Catalog) Num(n int) string {
	sep := ","
	if c.lang == LangUK {
		sep = " "
	}
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteString(sep)
		}
		b.WriteRune(r)
	}
	if neg {
		return "−" + b.String()
	}
	return b.String()
}

// pluralCategory is the CLDR plural category of an integer.
func pluralCategory(lang string, n int) string {
	if n < 0 {
		n = -n
	}
	if lang == LangUK {
		d, h := n%10, n%100
		switch {
		case d == 1 && h != 11:
			return "one"
		case d >= 2 && d <= 4 && (h < 12 || h > 14):
			return "few"
		default:
			return "many"
		}
	}
	if n == 1 {
		return "one"
	}
	return "other"
}

// PluralForms lists the plural categories a language needs in a plural
// text.
func PluralForms(lang string) []string { return pluralForms[lang] }

// PluralKeys lists the plural keys of the catalog with their forms.
func (c *Catalog) PluralKeys() map[string][]string {
	out := map[string][]string{}
	for k, forms := range c.plurals {
		for f := range forms {
			out[k] = append(out[k], f)
		}
		sort.Strings(out[k])
	}
	return out
}

// Texts returns every text of the catalog, the plural forms included.
func (c *Catalog) Texts() []string {
	var out []string
	for _, t := range c.texts {
		out = append(out, t)
	}
	for _, forms := range c.plurals {
		for _, t := range forms {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}
