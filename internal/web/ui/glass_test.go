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

// This file: the style glass of the user page (SPEC §40.2, §40.3,
// docs/portal-look.md, «Glass»). A color under a text is counted layer by
// layer from the values of the style sheet (TESTING.md 420).

const (
	glassPage   = `.portal[data-style="glass"]`
	glassLook   = `.look[data-style="glass"]`
	glassMedia  = "@supports ((-webkit-backdrop-filter:blur(1px)) or (backdrop-filter:blur(1px)))"
	glassFilter = "blur(28px) saturate(115%)"
	// glassSaturate is the saturation of glassFilter.
	glassSaturate = 1.15
	// shadowNearText is what is left of the shadow of a card, 24px lower
	// than the card and 16px smaller, 8px below its edge. Nothing stands
	// nearer to a card on the wall.
	shadowNearText = 0.5
)

// glassSurfaces are the elements that let the wall through.
var glassSurfaces = []string{".column-card", ".rows", ".panel"}

// paint is a color with an opacity.
type paint struct {
	rgb
	alpha float64
}

var reRGB = regexp.MustCompile(`^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)$`)

func parsePaint(v string) (paint, error) {
	if strings.HasPrefix(v, "#") {
		c, err := parseColor(v)
		return paint{c, 1}, err
	}
	m := reRGB.FindStringSubmatch(v)
	if m == nil {
		return paint{}, fmt.Errorf("%q is not a color", v)
	}
	p := paint{alpha: 1}
	for i := range p.rgb {
		p.rgb[i], _ = strconv.ParseFloat(m[i+1], 64)
	}
	if m[4] != "" {
		p.alpha, _ = strconv.ParseFloat(m[4], 64)
	}
	return p, nil
}

func (s scope) paint(t *testing.T, value string) paint {
	t.Helper()
	p, err := parsePaint(s.expand(value, nil))
	if err != nil {
		t.Fatalf("%s: %v", value, err)
	}
	return p
}

// over is the color of p laid on the ground.
func (p paint) over(ground rgb) rgb {
	for i := range ground {
		ground[i] = p.rgb[i]*p.alpha + ground[i]*(1-p.alpha)
	}
	return ground
}

// saturate is the filter of CSS of this name.
func (c rgb) saturate(by float64) rgb {
	gray := 0.213*c[0] + 0.715*c[1] + 0.072*c[2]
	for i := range c {
		c[i] = min(max(gray+(c[i]-gray)*by, 0), 255)
	}
	return c
}

// layer is a ground a text stands on: every color it can have.
type layer struct {
	name   string
	colors []rgb
}

func (l layer) under(name string, fill paint) layer {
	out := layer{name: name + " on " + l.name}
	for _, c := range l.colors {
		out.colors = append(out.colors, fill.over(c))
	}
	return out
}

func (l layer) worst(text rgb) float64 {
	out := math.Inf(1)
	for _, g := range l.colors {
		out = min(out, contrast(text, g))
	}
	return out
}

var reRGBA = regexp.MustCompile(`rgba\([^()]*\)`)

// glassProblems checks every color in both themes in the worst place.
func glassProblems(t *testing.T, css string) []string {
	t.Helper()
	r := parseCSS(css)
	var out []string
	for _, theme := range slices.Sorted(maps.Keys(themes)) {
		root, look := themes[theme][0], themes[theme][1]
		glass := ""
		if look != "" {
			glass = strings.TrimSuffix(look, ".look") + glassLook
			if r[glass] == nil {
				t.Fatalf("the style sheet has no rule %q", glass)
			}
		}
		for _, color := range core.PageColors {
			table := "|" + glassLook + `[data-color="` + color + `"]`
			if r[table] == nil {
				t.Fatalf("the style glass has no color %q", color)
			}
			page := r.scope("|:root", root, "|.look", look, `|.look[data-color="`+color+`"]`, "|"+glassLook, glass, table, "|.portal", "|"+glassPage)
			surface := page.with(r["|.portal .column-card"]).with(r["|"+glassPage+" .column-card"])
			plate := surface.with(r["|"+glassPage+" .note"])
			where := theme + ", " + color
			least := func(what string, text rgb, l layer, want float64) {
				if c := l.worst(text); c < want {
					out = append(out, fmt.Sprintf("%s: %s on %s: %.2f:1, want %.1f:1", where, what, l.name, c, want))
				}
			}

			// The wall and, near a card, the shadow of the card on it.
			var colors []rgb
			for _, name := range []string{"--w1", "--w2", "--w3", "--w4", "--top", "--low"} {
				if c := page.color(t, name); !slices.Contains(colors, c) {
					colors = append(colors, c)
				}
			}
			wall := layer{"the wall", mixes(colors)}
			shadow := page.paint(t, "var(--shade)")
			shadow.alpha *= shadowNearText
			shade := wall.under("the shadow", shadow)
			// The glass over the wall at its lowest and highest opacity, and
			// the opaque card.
			behind := layer{name: "the filtered wall"}
			for _, c := range wall.colors {
				behind.colors = append(behind.colors, c.saturate(glassSaturate))
			}
			steps := reRGBA.FindAllString(page.expand(r[glassMedia+"|"+glassPage+" .column-card"]["background"], nil), -1)
			if len(steps) != 2 {
				t.Fatalf("the glass has %d steps of opacity", len(steps))
			}
			surfaces := []layer{{"the opaque card", []rgb{surface.paint(t, "var(--surface)").rgb}}}
			for _, step := range steps {
				surfaces = append(surfaces, behind.under("the glass "+step, page.paint(t, step)))
			}

			fill, chosen, low := page.paint(t, "var(--fill)"), page.paint(t, "var(--fill-on)"), page.paint(t, "var(--fill-low)")
			text := func(s scope, name string) rgb { return s.paint(t, "var("+name+")").rgb }
			for _, l := range []layer{wall, shade} {
				for _, name := range []string{"--text", "--muted", "--link"} {
					least(name+" of the page", text(page, name), l, contrastText)
				}
				least("the ring", text(page, "--ring"), l, contrastEdge)
				button := l.under("a button", fill)
				least("the label of a secondary button", text(page, "--second"), button, contrastText)
				least("the icon of the menu", text(page, "--text"), button, contrastText)
			}
			for _, s := range surfaces {
				field, focused, row := s.under("a fill", fill), s.under("the fill of focus", chosen), s.under("a row", low)
				button, pressed := field.under("a button", low), field.under("the chosen of two", chosen)
				for _, l := range []layer{s, field, row, button} {
					for _, name := range []string{"--text", "--muted", "--link", "--ok", "--bad"} {
						least(name, text(surface, name), l, contrastText)
					}
				}
				for _, l := range []layer{field, row, button} {
					least("the label of a secondary button", text(plate, "--second"), l, contrastText)
				}
				// In a focused field: what is typed, the label and the ring.
				least("--text", text(surface, "--text"), focused, contrastText)
				least("--muted", text(surface, "--muted"), focused, contrastText)
				least("--text", text(surface, "--text"), pressed, contrastText)
				// The ring of a button lies around it, of a field inside it.
				for _, l := range []layer{s, field, focused, row} {
					least("the ring", text(surface, "--ring"), l, contrastEdge)
				}
			}
			for _, kind := range []string{"ok", "warn", "bad"} {
				ground := layer{"a message, " + kind, []rgb{text(surface, "--"+kind+"-bg")}}
				least("text", text(surface, "--ink"), ground, contrastText)
				least("the mark", text(surface, "--"+kind), ground, contrastText)
			}
			// With more contrast the card is opaque and a field has a border.
			for _, l := range []layer{surfaces[0], surfaces[0].under("a fill", fill)} {
				least("the border with more contrast", text(surface, "--field"), l, contrastEdge)
			}
		}
	}
	return out
}

// TestLook_GlassContrast is TESTING.md 420.
func TestLook_GlassContrast(t *testing.T) {
	css := styleSheet(t)
	for _, p := range glassProblems(t, css) {
		t.Error(p)
	}
	r := parseCSS(css)
	system, person := r[darkMedia+`|html:not([data-theme="light"]) `+glassLook], r[`|html[data-theme="dark"] `+glassLook]
	if len(person) == 0 || !maps.Equal(system, person) {
		t.Errorf("the dark glass of the system and of the person differ:\n%v\n%v", system, person)
	}
	for _, spoiled := range [][2]string{
		{"--gl-1:#c3d1ee", "--gl-1:#5a6d99"},
		{"--gd-2:#1e3432", "--gd-2:#9fd0c8"},
		{"--gl-quiet:#3a4560", "--gl-quiet:#8892aa"},
		{"--gl-far:#2b2e36", "--gl-far:#80838b"},
		{"--near:.80;--thin:.50", "--near:.80;--thin:.0"},
		{"--ok:#07592f", "--ok:#2f9b62"},
		{"--fill-low:rgba(255,255,255,.07)", "--fill-low:rgba(255,255,255,.45)"},
	} {
		if !strings.Contains(css, spoiled[0]) {
			t.Fatalf("%q is not in the style sheet", spoiled[0])
		}
		if len(glassProblems(t, strings.ReplaceAll(css, spoiled[0], spoiled[1]))) == 0 {
			t.Errorf("%s: the test does not see it", spoiled[1])
		}
	}
}

// TestLook_GlassLayers: the opaque card is the base; the glass comes only
// where the browser can blur, with the values in the rule itself, and goes
// for less transparency, more contrast and forced colors (SPEC §40.2,
// TESTING.md 423).
func TestLook_GlassLayers(t *testing.T) {
	r := parseCSS(styleSheet(t))
	for _, s := range glassSurfaces {
		sel := "|" + glassPage + " " + s
		if got := r[sel]["background"]; got != "var(--surface)" {
			t.Errorf("%s: the base is %q, want the opaque card", s, got)
		}
		for _, name := range []string{"backdrop-filter", "-webkit-backdrop-filter"} {
			if got := r[glassMedia+sel][name]; got != glassFilter {
				t.Errorf("%s: %s = %q, want %q", s, name, got, glassFilter)
			}
			for _, media := range []string{"@media (prefers-reduced-transparency:reduce)", "@media (prefers-contrast:more)", "@media (forced-colors:active)"} {
				want := "var(--surface)"
				if strings.Contains(media, "forced") {
					want = "Canvas"
				}
				if rule := r[media+sel]; rule[name] != "none" || rule["background"] != want {
					t.Errorf("%s in %s: %v, want an opaque card without a filter", s, media, rule)
				}
			}
		}
	}
	// Nothing else blurs, above all nothing inside a surface.
	for key, rule := range r {
		if v := rule["backdrop-filter"]; v != "" && v != "none" {
			at, sel, _ := strings.Cut(key, "|")
			if at != glassMedia || !slices.Contains(glassSurfaces, strings.TrimPrefix(sel, glassPage+" ")) {
				t.Errorf("%s blurs", key)
			}
		}
	}
}

// TestLook_GlassFollowsDocument: the colors of the wall, the texts and the
// surfaces are those of docs/portal-look.md.
func TestLook_GlassFollowsDocument(t *testing.T) {
	data, err := os.ReadFile("../../../docs/portal-look.md")
	if err != nil {
		t.Fatal(err)
	}
	table := func(part, theme string) map[string][]string {
		glass := strings.Index(string(data), "\n## Glass ")
		_, rest, ok := strings.Cut(string(data)[max(glass, 0):], "\n### "+part+"\n")
		mark := "\n" + theme + ":\n\n"
		if theme == "" {
			mark = "\n\n|"
		}
		_, rest, themed := strings.Cut(rest, mark)
		if !ok || !themed {
			t.Fatalf("docs/portal-look.md has no table %s, %s", part, theme)
		}
		rows, _, _ := strings.Cut(rest, "\n\n")
		out := map[string][]string{}
		for line := range strings.SplitSeq(rows, "\n") {
			var cells []string
			for c := range strings.SplitSeq(strings.Trim(line, "| "), "|") {
				cells = append(cells, strings.Trim(strings.TrimSpace(c), "`"))
			}
			out[cells[0]] = cells[1:]
		}
		return out
	}
	names := []struct {
		part, theme string
		names       []string
	}{
		{"Wall", "Light", []string{"--gl-1", "--gl-2", "--gl-3", "--gl-4", "--gl-top", "--gl-low"}},
		{"Texts and surfaces", "Light", []string{"--gl-ink", "--gl-quiet", "--gl-far", "--gl-s", "--gl-d", "--gl-l"}},
		{"Wall", "Dark", []string{"--gd-1", "--gd-2", "--gd-3", "--gd-4", "--gd-base"}},
		{"Texts and surfaces", "Dark", []string{"--gd-ink", "--gd-quiet", "--gd-far", "--gd-s"}},
	}
	r := parseCSS(styleSheet(t))
	light, dark := r["|"+glassLook], r[`|html[data-theme="dark"] `+glassLook]
	fills := table("Fills and lines", "")
	for row, name := range map[string]string{"Fill of a field, a plate, a secondary button": "--fill", "Fill of a focused field and of the chosen of two": "--fill-on",
		"Fill of a row and of a button on a plate": "--fill-low", "Line around a field, a plate, a button": "--rim", "Line between rows": "--line",
		"Slot of the strap": "--slot", "Success": "--ok", "Error": "--bad", "Border with `prefers-contrast: more": "--field"} {
		cells := fills[row]
		if len(cells) != 2 {
			t.Fatalf("the document has no row %q", row)
		}
		value := strings.NewReplacer(" ", "", "(L,", "(var(--gl-l),", "(D,", "(var(--gl-d),")
		if l, d := value.Replace(cells[0]), value.Replace(cells[1]); light[name] != l || dark[name] != d {
			t.Errorf("%s: %s = %q, %q, the document says %q, %q", row, name, light[name], dark[name], l, d)
		}
	}
	for _, color := range core.PageColors {
		want := map[string]string{}
		for _, n := range names {
			cells := table(n.part, n.theme)[color]
			if len(cells) != len(n.names) {
				t.Fatalf("%s: %s, %s: %d values, want %d", color, n.part, n.theme, len(cells), len(n.names))
			}
			for i, name := range n.names {
				want[name] = cells[i]
			}
		}
		if got := r["|"+glassLook+`[data-color="`+color+`"]`]; !maps.Equal(got, want) {
			t.Errorf("%s:\nstyle sheet %v\ndocument    %v", color, got, want)
		}
	}
}
