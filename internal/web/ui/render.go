package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"aldap/internal/applog"
	"aldap/internal/web"
)

// AssetsPrefix is the path of the stylesheet, the script and the icons. The next
// path segment is a hash of their content, so a browser may keep them
// for good and still gets a new version at once.
const AssetsPrefix = "/assets/"

// The sets of icons of the tab (SPEC §41.4), one for each web container.
const (
	IconsPortal  = "portal"
	IconsConsole = "console"
)

// iconFiles are the files of a set (docs/brand.md).
var iconFiles = []string{"icon.svg", "icon-32.png", "icon-180.png"}

// AppIcon is an icon of the user page as an installed application.
type AppIcon struct {
	File, Sizes string
	// Purpose is "maskable" for the icon a system cuts to its own shape;
	// empty for a usual one.
	Purpose string
}

// AppIcons are the icons of the user page as an installed application
// (docs/brand.md); the console has none.
var AppIcons = []AppIcon{
	{File: "icon-192.png", Sizes: "192x192"},
	{File: "icon-512.png", Sizes: "512x512"},
	{File: "icon-maskable-512.png", Sizes: "512x512", Purpose: "maskable"},
}

// PrefsPath receives the form of the language and theme menu.
const PrefsPath = "/preferences"

// MenuItem is one choice of the language and theme menu.
type MenuItem struct {
	Value   string
	Label   string
	Current bool
}

// Page is the part of the data every page has: the language, the theme,
// the texts and the menu. A page embeds *Page in its own data.
type Page struct {
	cat *Catalog
	// Lang is the language of the page; Theme is light, dark or empty for
	// the system theme.
	Lang  string
	Theme string
	// Title is the title of the document.
	Title string
	// Body is the class of the body element.
	Body string
	// Look is the look of the user page (SPEC §40.3), nil on the pages of
	// the console. The values come from closed lists, never from a
	// request.
	Look *Look
	CSS  string
	JS   string
	// Icons is the path the icons of the tab are under.
	Icons string
	// Manifest is the address of the description of the page as an
	// application; empty = the page has none.
	Manifest string
	// FormToken is the hidden field of the forms that need no session.
	FormToken string
	// Back is where the menu form returns to.
	Back       string
	PrefsPath  string
	LangItems  []MenuItem
	ThemeItems []MenuItem
	// Now is the moment the page is rendered at.
	Now time.Time
}

// Look names the style, the color and the background of a page; the style
// sheet has a rule for each value (docs/portal-look.md).
type Look struct{ Style, Color, Background string }

// T returns a text of the catalog (Catalog.T).
func (p *Page) T(key string, args ...any) string { return p.cat.T(key, args...) }

// N returns a plural text of the catalog (Catalog.N).
func (p *Page) N(key string, n int, args ...any) string { return p.cat.N(key, n, args...) }

// Num writes an integer with the digit grouping of the language.
func (p *Page) Num(n int) string { return p.cat.Num(n) }

// NamePassword sets what the page calls the password of the directory
// (Catalog.NamePassword).
func (p *Page) NamePassword(name string) { p.cat = p.cat.NamePassword(name) }

// Catalog is the catalog of the page.
func (p *Page) Catalog() *Catalog { return p.cat }

// Renderer renders the pages of one web container.
type Renderer struct {
	*PageSet
	bundle *Bundle
	quiet  *slog.Logger
	now    func() time.Time
}

// PageSet holds the parsed pages and the static files of one application.
// They do not change, so the renderers of the application share them.
type PageSet struct {
	pages  map[string]*template.Template
	static map[string][]byte
	hash   string
}

// NewRenderer returns a renderer of the pages of a container. quiet is the
// log of applog.EveryMinute: a page that fails does so for everybody who asks
// for it.
func NewRenderer(bundle *Bundle, pages *PageSet, quiet *slog.Logger) *Renderer {
	if quiet == nil {
		quiet = applog.EveryMinute(slog.Default(), nil)
	}
	return &Renderer{PageSet: pages, bundle: bundle, quiet: quiet, now: time.Now}
}

// ParsePages parses the pages of a container. pages holds one file per
// page (name.html defines "content"); a file whose name starts with "_"
// is shared by all of them. The frame and the icons come from this
// package; icons is the set of the icons of the tab.
func ParsePages(pages fs.FS, icons string) (*PageSet, error) {
	r := &PageSet{pages: map[string]*template.Template{}, static: map[string][]byte{}}
	sum := sha256.New()
	names := append(make([]string, 0, 2+len(iconFiles)), "aldap.css", "aldap.js")
	for _, name := range iconFiles {
		names = append(names, path.Join(icons, name))
	}
	if icons == IconsPortal {
		for _, icon := range AppIcons {
			names = append(names, path.Join(icons, icon.File))
		}
	}
	for _, name := range names {
		data, err := fs.ReadFile(files, "static/"+name)
		if err != nil {
			return nil, fmt.Errorf("ui: %s: %w", name, err)
		}
		r.static[path.Base(name)] = data
		sum.Write(data)
	}
	r.hash = hex.EncodeToString(sum.Sum(nil))[:16]
	entries, err := fs.ReadDir(pages, ".")
	if err != nil {
		return nil, fmt.Errorf("ui: pages: %w", err)
	}
	var shared, own []string
	for _, e := range entries {
		switch {
		case e.IsDir() || !strings.HasSuffix(e.Name(), ".html"):
		case strings.HasPrefix(e.Name(), "_"):
			shared = append(shared, e.Name())
		default:
			own = append(own, e.Name())
		}
	}
	for _, name := range own {
		t, err := template.New("layout").ParseFS(files, "templates/*.html")
		if err != nil {
			return nil, fmt.Errorf("ui: frame: %w", err)
		}
		if t, err = t.ParseFS(pages, append(append([]string{}, shared...), name)...); err != nil {
			return nil, fmt.Errorf("ui: page %s: %w", name, err)
		}
		r.pages[strings.TrimSuffix(name, ".html")] = t
	}
	return r, nil
}

// Asset is the address of a file the renderer serves.
func (r *Renderer) Asset(name string) string { return AssetsPrefix + r.hash + "/" + name }

// SetClock replaces the clock of the pages (tests).
func (r *Renderer) SetClock(now func() time.Time) { r.now = now }

// Bundle returns the catalogs.
func (r *Renderer) Bundle() *Bundle { return r.bundle }

// Pages lists the names of the pages in alphabetical order.
func (r *Renderer) Pages() []string {
	out := make([]string, 0, len(r.pages))
	for name := range r.pages {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// NewPage starts the data of a page for a request: the language from the
// cookie or Accept-Language, the theme from its cookie, the menu. token
// is the hidden field of the forms without a session.
func (r *Renderer) NewPage(req *http.Request, token string) *Page {
	lang := PickLang(web.Pref(req, web.CookieLang), req.Header.Get("Accept-Language"))
	theme := PickTheme(web.Pref(req, web.CookieTheme))
	cat := r.bundle.Catalog(lang)
	p := &Page{
		cat: cat, Lang: lang, FormToken: token, Back: SafeBack(req.URL.RequestURI()), PrefsPath: PrefsPath, Now: r.now(),
		CSS: AssetsPrefix + r.hash + "/aldap.css", JS: AssetsPrefix + r.hash + "/aldap.js", Icons: AssetsPrefix + r.hash,
	}
	if theme != ThemeSystem {
		p.Theme = theme
	}
	for _, l := range Langs {
		p.LangItems = append(p.LangItems, MenuItem{Value: l, Label: cat.T(langKeys[l]), Current: l == lang})
	}
	for _, t := range Themes {
		p.ThemeItems = append(p.ThemeItems, MenuItem{Value: t, Label: cat.T(themeKeys[t]), Current: t == theme})
	}
	return p
}

// Keys of the menu texts.
var (
	langKeys  = map[string]string{LangEN: "menu.lang.en", LangUK: "menu.lang.uk"}
	themeKeys = map[string]string{ThemeSystem: "menu.themes.system", ThemeLight: "menu.themes.light", ThemeDark: "menu.themes.dark"}
)

// Render writes a page. The page is built in memory first, so a failure
// never sends half of it.
func (r *Renderer) Render(w http.ResponseWriter, status int, name string, data any) {
	t, ok := r.pages[name]
	if !ok {
		r.quiet.Error("page not found", "page", name)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		r.quiet.Error("page not rendered", "page", name, "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes()) //nolint:errcheck // the browser may be gone
}

// Assets serves the stylesheet, the script and the icons under
// AssetsPrefix.
func (r *Renderer) Assets() http.Handler {
	types := map[string]string{".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png"}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hash, name, ok := strings.Cut(strings.TrimPrefix(req.URL.Path, AssetsPrefix), "/")
		data, known := r.static[name]
		if !ok || hash != r.hash || !known || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", types[path.Ext(name)])
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		_, _ = w.Write(data) //nolint:errcheck // the browser may be gone
	})
}

// ApplyPrefs stores the language and the theme a menu form chose; other
// values are ignored.
func ApplyPrefs(w http.ResponseWriter, lang, theme string) {
	if KnownLang(lang) {
		web.SetPref(w, web.CookieLang, lang)
	}
	for _, t := range Themes {
		if t == theme {
			web.SetPref(w, web.CookieTheme, theme)
		}
	}
}

// SafeBack returns a path of this site to go back to: target when it is
// a plain local path, otherwise the start page. It never leads to another
// site.
func SafeBack(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.ContainsAny(target, "\\\r\n") {
		return "/"
	}
	u, err := url.Parse(target)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	if clean := path.Clean(u.Path); clean == PrefsPath {
		return "/"
	}
	return u.RequestURI()
}

// Chip is a small state label: an icon and a text, never color alone.
type Chip struct {
	// Kind is ok, warn, bad or empty for a neutral chip.
	Kind string
	Text string
	// Icon replaces the icon of the kind: "clock" for a state that ends
	// by itself, "trash" and "warning".
	Icon string
}
