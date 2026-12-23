package ui

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/webtest"
)

func TestPickLang_Cases(t *testing.T) {
	t.Parallel()
	cases := []struct{ cookie, accept, want string }{
		{"", "", LangEN},
		{"", "uk", LangUK},
		{"", "uk-UA,uk;q=0.9,en;q=0.8", LangUK},
		{"", "ru-RU,ru;q=0.9", LangUK},
		{"", "en-US,en;q=0.9,uk;q=0.8", LangEN},
		{"", "de-DE,de;q=0.9", LangEN},
		{"", "de,uk;q=0.5", LangUK},
		{"", "de;q=0.9, en;q=0.3, UK;q=0.7", LangUK},
		{"", "uk;q=0, en", LangEN},
		{"", "uk;q=abc, en;q=0.1", LangEN},
		{"", "*", LangEN},
		{"", strings.Repeat("xx,", 5000) + "uk", LangEN},
		{"uk", "en-US", LangUK},
		{"en", "uk", LangEN},
		{"ru", "en", LangEN},
		{"<script>", "uk", LangUK},
	}
	for _, tc := range cases {
		if got := PickLang(tc.cookie, tc.accept); got != tc.want {
			t.Errorf("cookie %q, Accept-Language %.40q: %s, want %s", tc.cookie, tc.accept, got, tc.want)
		}
	}
	for cookie, want := range map[string]string{"": ThemeSystem, "light": ThemeLight, "dark": ThemeDark, "system": ThemeSystem, "blue": ThemeSystem} {
		if got := PickTheme(cookie); got != want {
			t.Errorf("theme %q: %s", cookie, got)
		}
	}
}

// TestSafeBack: the menu never sends the browser to another site.
func TestSafeBack_Cases(t *testing.T) {
	t.Parallel()
	for target, want := range map[string]string{
		"/":                          "/",
		"/users?q=a&page=2":          "/users?q=a&page=2",
		"/sign-in?notice=ended":      "/sign-in?notice=ended",
		"":                           "/",
		"users":                      "/",
		"//evil.example.org":         "/",
		"/\\evil.example.org":        "/",
		"https://evil.example.org/":  "/",
		"/ok\r\nSet-Cookie: a=b":     "/",
		"javascript:alert(1)":        "/",
		"/preferences":               "/",
		"/preferences/":              "/",
		"/x/../preferences":          "/",
		"/users#frag":                "/users",
		"/%2F%2Fevil.example.org":    "/%2F%2Fevil.example.org",
		"/a?next=//evil.example.org": "/a?next=//evil.example.org",
	} {
		if got := SafeBack(target); got != want {
			t.Errorf("%q: %q, want %q", target, got, want)
		}
	}
}

func TestApplyPrefs_KnownValuesOnly(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	ApplyPrefs(w, "uk", "dark")
	got := map[string]string{}
	for _, ck := range w.Result().Cookies() {
		got[ck.Name] = ck.Value
	}
	if got[web.CookieLang] != "uk" || got[web.CookieTheme] != "dark" || len(got) != 2 {
		t.Fatalf("cookies %v", got)
	}
	w = httptest.NewRecorder()
	ApplyPrefs(w, "fr", "blue")
	ApplyPrefs(w, "", "")
	if n := len(w.Result().Cookies()); n != 0 {
		t.Fatalf("%d cookies for unknown values", n)
	}
	w = httptest.NewRecorder()
	ApplyPrefs(w, "", "system")
	if cks := w.Result().Cookies(); len(cks) != 1 || cks[0].Name != web.CookieTheme || cks[0].Value != "system" {
		t.Fatalf("system theme: %v", cks)
	}
}

func renderer(t *testing.T, pages fstest.MapFS) (*Renderer, *strings.Builder) {
	t.Helper()
	logs := &strings.Builder{}
	r, err := NewRenderer(bundle(t), pages, IconsPortal, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r.SetClock(func() time.Time { return time.Date(2026, 12, 10, 10, 45, 0, 0, time.UTC) })
	return r, logs
}

var testPages = fstest.MapFS{
	"_part.html":  {Data: []byte(`{{define "part"}}<p>{{.T "brand.name"}}</p>{{end}}`)},
	"sample.html": {Data: []byte(`{{define "content"}}<header>{{template "menu" .}}</header>{{template "part" .}}<p>{{.Value}}</p>{{end}}`)},
	"broken.html": {Data: []byte(`{{define "content"}}{{.NoSuchField}}{{end}}`)},
}

type samplePage struct {
	*Page
	Value string
}

func TestRenderer_Page(t *testing.T) {
	t.Parallel()
	r, _ := renderer(t, testPages)
	if got := strings.Join(r.Pages(), ","); got != "broken,sample" {
		t.Fatalf("pages %s", got)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/users?q=a", nil)
	req.Header.Set("Accept-Language", "uk-UA")
	req.AddCookie(&http.Cookie{Name: web.CookieTheme, Value: "dark"})
	p := samplePage{Page: r.NewPage(req, "form-token"), Value: `<b onclick="x()">&</b>`}
	p.Title = "Title"
	w := httptest.NewRecorder()
	r.Render(w, http.StatusAccepted, "sample", p)
	body := w.Body.String()
	if w.Code != http.StatusAccepted || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("%d %q", w.Code, w.Header().Get("Content-Type"))
	}
	for _, want := range []string{
		`<html lang="uk" data-theme="dark">`, `<title>Title</title>`, `name="csrf" value="form-token"`, `name="back" value="/users?q=a"`,
		`action="/preferences"`, `name="lang" value="uk" lang="uk" aria-pressed="true">Українська`, `name="lang" value="en" lang="en" aria-pressed="false">English`,
		`name="theme" value="dark" aria-pressed="true">Темна`, `name="theme" value="system" aria-pressed="false">Системна`,
		`&lt;b onclick=&#34;x()&#34;&gt;&amp;&lt;/b&gt;`, `<link rel="stylesheet" href="` + p.CSS + `">`, `<script src="` + p.JS + `" defer></script>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	webtest.CheckNoInline(t, "sample", body)
	if !strings.HasPrefix(body, "<!doctype html>") {
		t.Errorf("no doctype: %.40q", body)
	}

	// The system theme sets no attribute; an unknown cookie is the system theme.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: web.CookieTheme, Value: "blue"})
	req.AddCookie(&http.Cookie{Name: web.CookieLang, Value: "en"})
	req.Header.Set("Accept-Language", "uk")
	w = httptest.NewRecorder()
	r.Render(w, http.StatusOK, "sample", samplePage{Page: r.NewPage(req, "t")})
	if !strings.Contains(w.Body.String(), `<html lang="en">`) {
		t.Errorf("%.80q", w.Body.String())
	}
}

func TestRenderer_Failures(t *testing.T) {
	t.Parallel()
	r, logs := renderer(t, testPages)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	for _, name := range []string{"broken", "absent"} {
		w := httptest.NewRecorder()
		r.Render(w, http.StatusOK, name, samplePage{Page: r.NewPage(req, "t")})
		if w.Code != http.StatusInternalServerError || w.Body.Len() != 0 {
			t.Errorf("%s: %d %q", name, w.Code, w.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "page not rendered") || !strings.Contains(logs.String(), "page not found") {
		t.Errorf("failures are not logged:\n%s", logs)
	}
	if _, err := NewRenderer(bundle(t), fstest.MapFS{"bad.html": {Data: []byte(`{{define "content"}}{{end`)}}, IconsPortal, nil); err == nil {
		t.Error("a broken template was accepted")
	}
}

func TestRenderer_Assets(t *testing.T) {
	t.Parallel()
	r, _ := renderer(t, testPages)
	p := r.NewPage(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil), "t")
	h := r.Assets()
	get := func(method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), method, target, nil))
		return w
	}
	for target, ctype := range map[string]string{p.CSS: "text/css; charset=utf-8", p.JS: "text/javascript; charset=utf-8",
		p.Icons + "/icon.svg": "image/svg+xml", p.Icons + "/icon-32.png": "image/png", p.Icons + "/icon-180.png": "image/png"} {
		w := get(http.MethodGet, target)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != ctype || w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || w.Body.Len() == 0 {
			t.Errorf("%s: %d %q %q", target, w.Code, w.Header().Get("Content-Type"), w.Header().Get("Cache-Control"))
		}
	}
	if !strings.HasPrefix(p.CSS, AssetsPrefix) || len(strings.Split(p.CSS, "/")) != 4 || len(strings.Split(p.CSS, "/")[2]) != 16 {
		t.Fatalf("address of the stylesheet: %s", p.CSS)
	}
	for _, target := range []string{
		AssetsPrefix + "aldap.css", AssetsPrefix + "0000000000000000/aldap.css", strings.Replace(p.CSS, "aldap.css", "other.css", 1),
		strings.Replace(p.CSS, "aldap.css", "../locales/en.toml", 1), p.CSS + "/", AssetsPrefix,
		p.Icons + "/portal/icon.svg", p.Icons + "/console/icon.svg",
	} {
		if w := get(http.MethodGet, target); w.Code != http.StatusNotFound || w.Body.Len() != 0 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := get(http.MethodPost, p.CSS); w.Code != http.StatusNotFound {
		t.Errorf("POST: %d", w.Code)
	}
	// One stylesheet, one script, the icons of the tab and, of the user
	// page, the icons of the installed application; nothing else is served
	// (SPEC §20.6, §41.4, §41.5).
	console, err := NewRenderer(bundle(t), testPages, IconsConsole, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.static) != 2+len(iconFiles)+len(AppIcons) || len(console.static) != 2+len(iconFiles) {
		t.Fatalf("%d and %d static files", len(r.static), len(console.static))
	}
}
