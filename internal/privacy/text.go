package privacy

// This file: the texts of the documents of the section (SPEC §27) in
// English and Ukrainian. The core builds the documents itself, so that
// the notice, the copy of data and the register read the same in the
// console, the user page and the command line.

import (
	"embed"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

// Languages of the documents.
const (
	LangEN = "en"
	LangUK = "uk"
)

// Langs lists the languages of the documents.
var Langs = []string{LangEN, LangUK}

//go:embed text/*.toml
var textFiles embed.FS

// catalog holds the texts of one language.
type catalog struct {
	lang    string
	texts   map[string]string
	plurals map[string]map[string]string
}

// catalogs parses the texts of every language once.
var catalogs = sync.OnceValues(loadCatalogs)

func loadCatalogs() (map[string]*catalog, error) {
	out := map[string]*catalog{}
	for _, lang := range Langs {
		data, err := textFiles.ReadFile("text/" + lang + ".toml")
		if err != nil {
			return nil, fmt.Errorf("privacy: texts %s: %w", lang, err)
		}
		c, err := parseCatalog(lang, data)
		if err != nil {
			return nil, err
		}
		out[lang] = c
	}
	return out, nil
}

func parseCatalog(lang string, data []byte) (*catalog, error) {
	var tree map[string]any
	if err := toml.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("privacy: texts %s: %w", lang, err)
	}
	c := &catalog{lang: lang, texts: map[string]string{}, plurals: map[string]map[string]string{}}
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
				if _, ok := x["other"]; ok {
					forms := map[string]string{}
					for f, s := range x {
						text, ok := s.(string)
						if !ok {
							return fmt.Errorf("privacy: texts %s: %s.%s is not a text", lang, key, f)
						}
						forms[f] = text
					}
					c.plurals[key] = forms
					continue
				}
				if err := walk(key, x); err != nil {
					return err
				}
			default:
				return fmt.Errorf("privacy: texts %s: %s is not a text", lang, key)
			}
		}
		return nil
	}
	if err := walk("", tree); err != nil {
		return nil, err
	}
	return c, nil
}

// textsOf returns the catalog of a language, English for any other.
func textsOf(lang string) (*catalog, error) {
	all, err := catalogs()
	if err != nil {
		return nil, err
	}
	if c, ok := all[lang]; ok {
		return c, nil
	}
	return all[LangEN], nil
}

// keys lists the keys of the catalog, plural ones included, sorted.
func (c *catalog) keys() []string {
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

// t returns the text of a key with {name} placeholders filled from args
// (pairs of a name and a string).
func (c *catalog) t(key string, args ...string) string {
	text, ok := c.texts[key]
	if !ok {
		return "⟦" + key + "⟧"
	}
	return fill(text, args)
}

// has reports a text of the key.
func (c *catalog) has(key string) bool {
	_, ok := c.texts[key]
	return ok
}

// in returns the variant of a key for a mode, or the key itself when the
// text is the same in every mode.
func (c *catalog) in(mode, key string) string {
	if v := key + "_" + mode; c.has(v) {
		return v
	}
	return key
}

// n returns the plural form of a key for n; {n} is the number, args fill
// the other placeholders as in t.
func (c *catalog) n(key string, n int, args ...string) string {
	forms, ok := c.plurals[key]
	if !ok {
		return "⟦" + key + "⟧"
	}
	text, ok := forms[pluralCategory(c.lang, n)]
	if !ok {
		text = forms["other"]
	}
	return fill(text, append([]string{"n", strconv.Itoa(n)}, args...))
}

// period writes a number of days, in years when it is a whole number of
// years (1095 days are 3 years).
func (c *catalog) period(days int) string {
	if days >= 365 && days%365 == 0 {
		return c.n("period.years", days/365)
	}
	return c.n("period.days", days)
}

func fill(text string, args []string) string {
	if len(args) == 0 || !strings.Contains(text, "{") {
		return text
	}
	pairs := make([]string, 0, len(args))
	for i := 0; i+1 < len(args); i += 2 {
		pairs = append(pairs, "{"+args[i]+"}", args[i+1])
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// runs returns the text of a key as runs: the placeholders named in code
// become runs of their own shown as code (a contact address), the rest is
// filled as plain text.
func (c *catalog) runs(key string, code map[string]string, args ...string) []Run {
	text := c.t(key, args...)
	var out []Run
	for text != "" {
		at, name := -1, ""
		for n := range code {
			if i := strings.Index(text, "{"+n+"}"); i >= 0 && (at < 0 || i < at) {
				at, name = i, n
			}
		}
		if at < 0 {
			out = append(out, Run{Text: text})
			break
		}
		if at > 0 {
			out = append(out, Run{Text: text[:at]})
		}
		out = append(out, Run{Text: code[name], Code: true})
		text = text[at+len(name)+2:]
	}
	return out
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
