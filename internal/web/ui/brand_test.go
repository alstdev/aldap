package ui

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"aldap/internal/web/webtest"
)

// This file: the drawings of the pages and the icons of the tab are those
// of docs/brand.md (SPEC §41.3, §41.4, TESTING.md 434, 436).

// brandDoc is docs/brand.md: the text and its blocks of code in order.
func brandDoc(t *testing.T) (text string, blocks []string) {
	t.Helper()
	data, err := os.ReadFile("../../../docs/brand.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile("(?s)```\n(.*?)\n```").FindAllStringSubmatch(string(data), -1) {
		blocks = append(blocks, m[1])
	}
	if len(blocks) != 4 {
		t.Fatalf("docs/brand.md has %d drawings, want 4", len(blocks))
	}
	return string(data), blocks
}

var (
	reShape = regexp.MustCompile(`<(?:rect|path|circle)\b[^>]*>`)
	reFill  = regexp.MustCompile(` (?:fill|class)="([^"]*)"`)
)

// shapes lists the shapes of a drawing; the fill or the class of each is
// named by names.
func shapes(svg string, names map[string]string) string {
	found := reShape.FindAllString(svg, -1)
	out := make([]string, 0, len(found))
	for _, s := range found {
		fill := ""
		if m := reFill.FindStringSubmatch(s); m != nil {
			fill = m[1]
		}
		out = append(out, names[fill]+" "+reFill.ReplaceAllString(s, ""))
	}
	return strings.Join(out, "\n")
}

var brandPages = map[string]string{"logo": "logo", "console": "logo-console", "mark": "mark"}

// drawing renders one part of brand.html.
func drawing(t *testing.T, name string) string {
	t.Helper()
	r, _ := renderer(t, fstest.MapFS{"sample.html": {Data: []byte(`{{define "content"}}{{template "` + brandPages[name] + `" .}}{{end}}`)}})
	w := httptest.NewRecorder()
	r.Render(w, http.StatusOK, "sample", samplePage{Page: r.NewPage(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), "t")})
	webtest.CheckNoInline(t, name, w.Body.String())
	m := regexp.MustCompile(`(?s)<svg class="(?:logo|mark).*?</svg>`).FindAllString(w.Body.String(), -1)
	if len(m) != 1 {
		t.Fatalf("%s: %d drawings on the page", name, len(m))
	}
	return m[0]
}

func TestBrand_FollowsDocument(t *testing.T) {
	t.Parallel()
	doc, blocks := brandDoc(t)
	mark, insigno, aldap := blocks[0], blocks[2], blocks[3]

	got := drawing(t, "mark")
	if a, b := shapes(got, map[string]string{"mark-tile": "C", "mark-figure": "W"}), shapes(mark, map[string]string{"C": "C", "W": "W"}); a != b {
		t.Errorf("the mark:\npage     %s\ndocument %s", a, b)
	}
	if !strings.HasPrefix(got, `<svg class="mark" aria-hidden="true" viewBox="0 0 64 64">`) {
		t.Errorf("the mark is not hidden from screen readers: %.90s", got)
	}

	for name, want := range map[string]string{
		"logo": `<svg class="logo" role="img" aria-label="Insigno" viewBox="77 -807 4210 987" fill="currentColor"><path d="` + insigno + `"/></svg>`,
		"console": `<svg class="logo logo-console" role="img" aria-label="Insigno ALDAP" viewBox="77 -807 4210 1973.4" fill="currentColor"><path d="` + insigno +
			`"/><path transform="translate(73.1 1166.4) scale(0.9818)" d="` + aldap + `"/></svg>`,
	} {
		if got := drawing(t, name); got != want {
			t.Errorf("%s:\npage     %s\ndocument %s", name, got, want)
		}
		for _, attr := range regexp.MustCompile(`(?:viewBox|aria-label|transform)="[^"]*"`).FindAllString(want, -1) {
			if !strings.Contains(doc, attr) {
				t.Errorf("%s: the document does not say %s", name, attr)
			}
		}
	}

	css := parseCSS(styleSheet(t))
	for sel, row := range map[string]string{
		".portal .card-name .logo": "| user page, both steps of sign-in: first line of the card | «Insigno» | 28 px | %s × %s px |",
		".logo":                    "| user page, header of every other page | «Insigno» | 13.5 px | %s × %s px |",
		".logo-console":            "| admin panel: sign-in page and header after sign-in | two lines | 13 px | %s × %s px |",
		".mark":                    "| header of the user page after sign-in | full | %s px |",
	} {
		size := []any{css["|"+sel]["width"], css["|"+sel]["height"]}
		for i, v := range size {
			n := strings.TrimSuffix(fmt.Sprint(v), "px")
			if !strings.Contains(n, ".") && sel == ".logo-console" {
				n += ".0"
			}
			size[i] = n
		}
		if sel == ".mark" {
			if size[0] != size[1] {
				t.Errorf("the mark is %v", size)
			}
			size = size[:1]
		}
		if line := fmt.Sprintf(row, size...); !strings.Contains(doc, line) {
			t.Errorf("%s: the document does not say %s", sel, line)
		}
	}
}

// iconColors are the tiles of docs/brand.md; the figure is white.
var iconColors = map[string]string{IconsPortal: "#2457d6", IconsConsole: "#1d1d1f"}

func hexColor(hex string) color.NRGBA {
	var c color.NRGBA
	_, _ = fmt.Sscanf(hex, "#%02x%02x%02x", &c.R, &c.G, &c.B)
	c.A = 255
	return c
}

// iconAt is the color of an icon at a point of the drawing, 64 × 64.
func iconAt(img image.Image, x, y float64) color.NRGBA {
	size := float64(img.Bounds().Dx())
	return color.NRGBAModel.Convert(img.At(int(x*size/64), int(y*size/64))).(color.NRGBA) //nolint:forcetypeassert // the model gives this type
}

func TestIcons_FollowDocument(t *testing.T) {
	t.Parallel()
	doc, blocks := brandDoc(t)
	for set, tile := range iconColors {
		where := map[string]string{IconsPortal: "tab icon of the user page", IconsConsole: "tab icon of the admin panel"}[set]
		if row := "| " + where + " | simplified | see «Icons» | `" + tile + "` | `#ffffff` |"; !strings.Contains(doc, row) {
			t.Errorf("the document does not say %s", row)
		}
		read := func(name string) []byte {
			data, err := files.ReadFile("static/" + set + "/" + name)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		want := strings.NewReplacer("\n", "", `"C"`, `"`+tile+`"`, `"W"`, `"#ffffff"`).Replace(blocks[1])
		if got := strings.TrimSpace(string(read("icon.svg"))); got != want {
			t.Errorf("%s:\nfile     %s\ndocument %s", set, got, want)
		}
		for _, icon := range []struct {
			name  string
			size  int
			round bool
		}{{"icon-32.png", 32, true}, {"icon-180.png", 180, false}} {
			img, err := png.Decode(bytes.NewReader(read(icon.name)))
			if err != nil {
				t.Fatalf("%s: %s: %v", set, icon.name, err)
			}
			if b := img.Bounds(); b.Dx() != icon.size || b.Dy() != icon.size {
				t.Errorf("%s: %s is %v", set, icon.name, b)
			}
			white := hexColor("#ffffff")
			// The tile beside the arch, the arch, the head and the shoulders.
			for _, at := range []struct {
				x, y float64
				want color.NRGBA
			}{{6, 32, hexColor(tile)}, {58, 32, hexColor(tile)}, {32, 14, white}, {32, 28, hexColor(tile)}, {32, 40, white}, {32, 56, hexColor(tile)}} {
				if got := iconAt(img, at.x, at.y); got != at.want {
					t.Errorf("%s: %s at %v,%v is %v, want %v", set, icon.name, at.x, at.y, got, at.want)
				}
			}
			corner := iconAt(img, 0, 0)
			if icon.round && corner.A != 0 || !icon.round && corner != hexColor(tile) {
				t.Errorf("%s: the corner of %s is %v", set, icon.name, corner)
			}
			for y := range icon.size {
				for x := range icon.size {
					if _, _, _, a := img.At(x, y).RGBA(); !icon.round && a != 0xffff {
						t.Fatalf("%s: %s is transparent at %d,%d", set, icon.name, x, y)
					}
				}
			}
		}
	}
}

// TestAppIcons_FollowDocument: the icons of the installed application are
// the ones of docs/brand.md: the tile with round corners, and the maskable
// one with the tile to the edges and the figure in the middle 80 %.
func TestAppIcons_FollowDocument(t *testing.T) {
	t.Parallel()
	doc, _ := brandDoc(t)
	for _, row := range []string{
		"| PNG | 192 × 192 and 512 × 512 | simplified, tile with round corners | installed application (user page only, SPEC §41.5) |",
		"| PNG | 512 × 512, `maskable` | the tile fills the whole square; the figure is scaled to the middle 80 % | installed application on Android (user page only) |",
	} {
		if !strings.Contains(doc, row) {
			t.Errorf("the document does not say %s", row)
		}
	}
	tile, white := hexColor(iconColors[IconsPortal]), hexColor("#ffffff")
	for _, icon := range AppIcons {
		data, err := files.ReadFile("static/" + IconsPortal + "/" + icon.File)
		if err != nil {
			t.Fatal(err)
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", icon.File, err)
		}
		if b := img.Bounds(); fmt.Sprintf("%dx%d", b.Dx(), b.Dy()) != icon.Sizes {
			t.Errorf("%s is %v, want %s", icon.File, b, icon.Sizes)
		}
		scale := 1.0
		if icon.Purpose == "maskable" {
			scale = 0.8
		}
		// The tile beside the arch, the arch, the head and the shoulders.
		for _, at := range []struct {
			x, y float64
			want color.NRGBA
		}{{6, 32, tile}, {58, 32, tile}, {32, 14, white}, {32, 28, tile}, {32, 40, white}, {32, 56, tile}} {
			x, y := 32+(at.x-32)*scale, 32+(at.y-32)*scale
			if got := iconAt(img, x, y); got != at.want {
				t.Errorf("%s at %v,%v is %v, want %v", icon.File, x, y, got, at.want)
			}
		}
		if corner := iconAt(img, 0, 0); icon.Purpose == "" && corner.A != 0 || icon.Purpose != "" && corner != tile {
			t.Errorf("the corner of %s is %v", icon.File, corner)
		}
		// Between the shoulders the tile goes on to the edge, without a line
		// where the scaled figure ends.
		for y := 32 + 24*scale; y < 64; y += 0.1 {
			if got := iconAt(img, 32, y); got != tile {
				t.Errorf("%s at 32,%.1f is %v", icon.File, y, got)
			}
		}
	}
}

// TestIcons_OnEveryPage: each web container links its own set, and no
// page has an empty icon.
func TestIcons_OnEveryPage(t *testing.T) {
	t.Parallel()
	r, _ := renderer(t, testPages)
	w := httptest.NewRecorder()
	p := r.NewPage(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), "t")
	r.Render(w, http.StatusOK, "sample", samplePage{Page: p})
	want := `<link rel="icon" href="` + p.Icons + `/icon-32.png" sizes="32x32" type="image/png">
<link rel="icon" href="` + p.Icons + `/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="` + p.Icons + `/icon-180.png">
`
	if body := w.Body.String(); !strings.Contains(body, want) || strings.Contains(body, "data:,") || strings.Count(body, "icon.svg") != 1 {
		t.Errorf("the icons of the page:\n%.900s", body)
	}
}
