package ui

import (
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// This file: the look of the user page (SPEC §40.3, docs/portal-look.md).
// The colors are read from the style sheet itself, so a value changed
// there is checked without touching the test (TESTING.md 407).

// The least contrast of a text and of a border or a focus ring.
const (
	contrastText = 4.5
	contrastEdge = 3.0
)

// styleRules maps «at-rule|selector» to the declarations; a rule with a
// list of selectors is kept under each of them, a later one adds to it.
type styleRules map[string]map[string]string

func parseCSS(css string) styleRules {
	css = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(css, "")
	out := styleRules{}
	at, prelude := "", ""
	for len(css) > 0 {
		i := strings.IndexAny(css, "{}")
		if i < 0 {
			break
		}
		prelude = strings.Join(strings.Fields(css[:i]), " ")
		mark := css[i]
		css = css[i+1:]
		switch {
		case mark == '}':
			at = ""
		case strings.HasPrefix(prelude, "@"):
			at = prelude
		default:
			end := strings.IndexByte(css, '}')
			for sel := range strings.SplitSeq(prelude, ",") {
				key := at + "|" + strings.TrimSpace(sel)
				if out[key] == nil {
					out[key] = map[string]string{}
				}
				for d := range strings.SplitSeq(css[:end], ";") {
					if name, value, ok := strings.Cut(d, ":"); ok {
						out[key][strings.TrimSpace(name)] = strings.TrimSpace(value)
					}
				}
			}
			css = css[end+1:]
		}
	}
	return out
}

const darkMedia = "@media (prefers-color-scheme:dark)"

// scope is the set of custom properties that apply at one place of a page.
type scope map[string]string

func (r styleRules) scope(keys ...string) scope {
	out := scope{}
	for _, k := range keys {
		maps.Copy(out, r[k])
	}
	return out
}

func (s scope) with(more map[string]string) scope {
	out := maps.Clone(s)
	// A value refers to the properties of the place it is written at.
	for k, v := range more {
		out[k] = s.expand(v, more)
	}
	return out
}

var reVar = regexp.MustCompile(`var\((--[\w-]+)\)`)

func (s scope) expand(value string, over map[string]string) string {
	for range 8 {
		if !strings.Contains(value, "var(") {
			break
		}
		value = reVar.ReplaceAllStringFunc(value, func(m string) string {
			name := reVar.FindStringSubmatch(m)[1]
			if v, ok := over[name]; ok {
				return v
			}
			return s[name]
		})
	}
	return value
}

type rgb [3]float64

func (s scope) color(t *testing.T, name string) rgb {
	t.Helper()
	c, err := parseColor(s.expand("var("+name+")", nil))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c
}

func parseColor(v string) (rgb, error) {
	n, err := strconv.ParseUint(strings.TrimPrefix(v, "#"), 16, 32)
	if err != nil || len(v) != 7 || v[0] != '#' {
		return rgb{}, fmt.Errorf("%q is not a color of six digits", v)
	}
	return rgb{float64(n >> 16), float64(n >> 8 & 0xff), float64(n & 0xff)}, nil
}

func (c rgb) luminance() float64 {
	part := func(v float64) float64 {
		v /= 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*part(c[0]) + 0.7152*part(c[1]) + 0.0722*part(c[2])
}

func contrast(a, b rgb) float64 {
	x, y := a.luminance(), b.luminance()
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

// mixes are the colors a background made of the given ones can show: a
// gradient and the layers under it blend them, and a blend can be darker
// than each of its parts.
func mixes(colors []rgb) []rgb {
	const steps = 8
	var out []rgb
	var walk func(i, left int, sum rgb)
	walk = func(i, left int, sum rgb) {
		if i == len(colors)-1 {
			for k := range sum {
				sum[k] += colors[i][k] * float64(left) / steps
			}
			out = append(out, sum)
			return
		}
		for n := 0; n <= left; n++ {
			next := sum
			for k := range next {
				next[k] += colors[i][k] * float64(n) / steps
			}
			walk(i+1, left-n, next)
		}
	}
	walk(0, steps, rgb{})
	return out
}

var themes = map[string][2]string{
	"light":              {"|:root", ""},
	"dark by the system": {darkMedia + `|html:not([data-theme="light"])`, darkMedia + `|html:not([data-theme="light"]) .look`},
	"dark by the person": {`|html[data-theme="dark"]`, `|html[data-theme="dark"] .look`},
}

// lookProblems checks every color with every background in both themes.
func lookProblems(t *testing.T, css string) []string {
	t.Helper()
	r := parseCSS(css)
	var out []string
	least := func(where, what string, a, b rgb, want float64) {
		if c := contrast(a, b); c < want {
			out = append(out, fmt.Sprintf("%s: %s: %.2f:1, want %.1f:1", where, what, c, want))
		}
	}
	for _, theme := range slices.Sorted(maps.Keys(themes)) {
		root, look := themes[theme][0], themes[theme][1]
		for _, color := range core.PageColors {
			table := `|.look[data-color="` + color + `"]`
			if r[table] == nil {
				t.Fatalf("the style sheet has no color %q", color)
			}
			page := r.scope("|:root", root, "|.look", look, table, "|.portal")
			card := page.with(r["|.portal .column-card"])
			where := theme + ", " + color
			at := func(name string) rgb { return card.color(t, name) }
			for _, ground := range []string{"--surface", "--fill"} {
				for _, text := range []string{"--text", "--muted", "--link", "--ok", "--bad"} {
					least(where, text+" on "+ground+" of the card", at(text), at(ground), contrastText)
				}
				least(where, "border of a field on "+ground, at("--field"), at(ground), contrastEdge)
				least(where, "focus on "+ground, at("--ring"), at(ground), contrastEdge)
			}
			least(where, "main button", at("--on-accent"), at("--accent"), contrastText)
			least(where, "button of a deletion", at("--bg"), at("--bad"), contrastText)
			for _, kind := range []string{"ok", "warn", "bad"} {
				least(where, "text of a message, "+kind, at("--ink"), at("--"+kind+"-bg"), contrastText)
				least(where, "mark, "+kind, at("--"+kind), at("--"+kind+"-bg"), contrastText)
			}
			for _, background := range core.PageBackgrounds {
				rule := r[`|.look[data-background="`+background+`"]`]
				if rule == nil {
					t.Fatalf("the style sheet has no background %q", background)
				}
				outside := page.with(r[`|.portal[data-background="`+background+`"]`])
				var grounds []rgb
				for _, m := range reVar.FindAllStringSubmatch(rule["background"], -1) {
					if c := page.color(t, m[1]); !slices.Contains(grounds, c) {
						grounds = append(grounds, c)
					}
				}
				if len(grounds) == 0 {
					t.Fatalf("background %q has no color", background)
				}
				for _, need := range []struct {
					name string
					want float64
				}{{"--text", contrastText}, {"--muted", contrastText}, {"--link", contrastText}, {"--ring", contrastEdge}} {
					worst, on := math.Inf(1), rgb{}
					c := outside.color(t, need.name)
					for _, g := range mixes(grounds) {
						if v := contrast(c, g); v < worst {
							worst, on = v, g
						}
					}
					least(where+", "+background, need.name+" outside the card", c, on, need.want)
				}
			}
		}
	}
	return out
}

func styleSheet(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("static/aldap.css")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestLook_Contrast is TESTING.md 407 for the style plain.
func TestLook_Contrast(t *testing.T) {
	css := styleSheet(t)
	for _, p := range lookProblems(t, css) {
		t.Error(p)
	}
	// The dark theme is written twice: for the choice of the person and
	// for the one of the system. Both have to say the same.
	r := parseCSS(css)
	for i := range 2 {
		system, person := r[themes["dark by the system"][i]], r[themes["dark by the person"][i]]
		person = maps.Clone(person)
		delete(person, "color-scheme") // the system already chose it
		if len(person) == 0 || !maps.Equal(system, person) {
			t.Errorf("the dark theme of the system and of the person differ:\n%v\n%v", system, person)
		}
	}
	// A value that is hard to read is found, wherever it stands.
	for _, spoiled := range [][2]string{
		{"--l-accent:#2457d6", "--l-accent:#7fa0f0"},
		{"--d-on:#0a1530", "--d-on:#6f8fd0"},
		{"--quiet:#55555c", "--quiet:#8a8a92"},
		{"--field:#86868b;--ink", "--field:#c9c9ce;--ink"},
		{"--l-3:#e4d3ff", "--l-3:#7a5aa8"},
		{"--l-b:#6a35c2", "--l-b:#b79be6"},
	} {
		if strings.Count(css, spoiled[0]) != 1 {
			t.Fatalf("%q is not once in the style sheet", spoiled[0])
		}
		if len(lookProblems(t, strings.Replace(css, spoiled[0], spoiled[1], 1))) == 0 {
			t.Errorf("%s: the test does not see it", spoiled[1])
		}
	}
}

// TestLook_FollowsDocument: the colors of the style sheet are those of
// docs/portal-look.md.
func TestLook_FollowsDocument(t *testing.T) {
	data, err := os.ReadFile("../../../docs/portal-look.md")
	if err != nil {
		t.Fatal(err)
	}
	r := parseCSS(styleSheet(t))
	rows := func(heading string) map[string][]string {
		_, rest, ok := strings.Cut(string(data), heading+"\n\n")
		if !ok {
			t.Fatalf("docs/portal-look.md has no %q", heading)
		}
		table, _, _ := strings.Cut(rest, "\n\n")
		out := map[string][]string{}
		for line := range strings.SplitSeq(table, "\n") {
			var cells []string
			for c := range strings.SplitSeq(strings.Trim(line, "| "), "|") {
				cells = append(cells, strings.Trim(strings.TrimSpace(c), "`"))
			}
			if slices.Contains(core.PageColors, cells[0]) {
				out[cells[0]] = cells[1:]
			}
		}
		return out
	}
	accents, tints, tones := rows(" (`web.portal.color`)"), rows("Tints of the background, by theme:"), rows("Tones of the background `deep`, by theme:")
	for _, color := range core.PageColors {
		a, i, o := accents[color], tints[color], tones[color]
		if len(a) != 5 || len(i) != 6 || len(o) != 6 {
			t.Fatalf("%s: the document has %d, %d and %d values", color, len(a), len(i), len(o))
		}
		want := map[string]string{"--l-accent": a[1], "--l-on": a[2], "--d-accent": a[3], "--d-on": a[4],
			"--l-1": i[0], "--l-2": i[1], "--l-3": i[2], "--d-1": i[3], "--d-2": i[4], "--d-3": i[5],
			"--l-a": o[0], "--l-b": o[1], "--l-c": o[2], "--d-a": o[3], "--d-b": o[4], "--d-c": o[5]}
		if got := r[`|.look[data-color="`+color+`"]`]; !maps.Equal(got, want) {
			t.Errorf("%s:\nstyle sheet %v\ndocument    %v", color, got, want)
		}
	}
}

// TestLook_OnlyUserPage: the rules of the look apply under the classes of
// the user page and of the samples only: the style sheet is shared with
// the console (SPEC §40.2, TESTING.md 409).
func TestLook_OnlyUserPage(t *testing.T) {
	css := styleSheet(t)
	_, look, ok := strings.Cut(css, "/* User page (SPEC §40")
	if !ok {
		t.Fatal("the style sheet has no part of the user page")
	}
	for key := range parseCSS("/*" + look) {
		_, sel, _ := strings.Cut(key, "|")
		if !strings.HasPrefix(sel, ".portal") && !strings.HasPrefix(sel, ".sample") && !strings.HasPrefix(strings.TrimPrefix(strings.TrimPrefix(sel, `html[data-theme="dark"] `), `html:not([data-theme="light"]) `), ".look") {
			t.Errorf("a rule for more than the user page: %s", sel)
		}
	}
}
