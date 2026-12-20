package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// ownPasswordKeys are the texts of the overview about own passwords.
var ownPasswordKeys = []string{
	"overview.store.title", "overview.apps.passwords", "overview.apps.second", "overview.apps.transition",
	"overview.apps.nopassword", "overview.apps.stored", "overview.apps.directory",
}

func TestOverview_RequiresSession(t *testing.T) {
	t.Parallel()
	// No cookies, one cookie of the two, cookies of a foreign alphabet.
	for name, cookies := range map[string]map[string]string{
		"none":         {},
		"session only": {cookieSession: testSession},
		"token only":   {cookieCSRF: testCSRF},
		"garbage":      {cookieSession: "a b", cookieCSRF: testCSRF},
	} {
		e := newEnv(t)
		e.cookies = cookies
		r := e.get(pathHome)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn || r.body != "" {
			t.Errorf("%s: %d %q", name, r.Code, r.Header().Get("Location"))
		}
		if n := e.core.called("session") + e.core.called("overview"); n != 0 {
			t.Errorf("%s: %d calls of the core", name, n)
		}
	}
	// A session the core does not know: the browser forgets it.
	e := newEnv(t)
	e.cookies = map[string]string{cookieSession: testSession, cookieCSRF: testCSRF}
	r := e.get(pathHome)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=ended" || len(e.cookies) != 0 {
		t.Fatalf("%d %q %v", r.Code, r.Header().Get("Location"), e.cookies)
	}
	if e.core.called("overview") != 0 {
		t.Fatal("the overview was asked for without a session")
	}
}

// TestOverview_SessionEndsBetweenCalls: the session ends after the check
// and before the data is read.
func TestOverview_SessionEndsBetweenCalls(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.failWith("overview", coreError(401, "session_required"))
	r := e.get(pathHome)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=ended" || e.cookies[cookieSession] != "" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
}

func TestOverview_CoreFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		call string
		err  error
		want int
		key  string
	}{
		{"core down", "session", core.ErrUnavailable, http.StatusServiceUnavailable, "error.down.title"},
		{"core down on data", "overview", core.ErrUnavailable, http.StatusServiceUnavailable, "error.down.title"},
		{"busy", "overview", coreError(503, "busy"), http.StatusServiceUnavailable, "error.down.title"},
		{"internal", "overview", coreError(500, "internal"), http.StatusServiceUnavailable, "error.down.title"},
		{"storage locked", "overview", coreError(503, "store_locked"), http.StatusInternalServerError, "error.failed.title"},
		{"forbidden", "overview", coreError(403, "forbidden"), http.StatusInternalServerError, "error.failed.title"},
		{"token mismatch", "overview", coreError(403, "csrf_failed"), http.StatusForbidden, "error.refused.title"},
		{"not found", "overview", coreError(404, "not_found"), http.StatusNotFound, "error.notfound.title"},
	}
	for _, tc := range cases {
		e := newEnv(t)
		e.signIn()
		e.core.failWith(tc.call, tc.err)
		r := e.get(pathHome)
		if r.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, r.Code, tc.want)
		}
		e.has(r, tc.key, "error.home")
		// The session stays: the failure is not a reason to sign in again.
		if e.cookies[cookieSession] == "" {
			t.Errorf("%s: the session was dropped", tc.name)
		}
		if strings.Contains(r.body, "text of the core") {
			t.Errorf("%s: the page shows the text of the core", tc.name)
		}
		webtest.CheckNoInline(t, tc.name, r.body)
	}
}

// TestOverview_SkipLink: the first link of a panel page leads past the
// header and the menu to the content.
func TestOverview_SkipLink(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	e.has(r, "top.skip")
	skip, top := strings.Index(r.body, `<a class="skip" href="#main">`), strings.Index(r.body, "<header")
	if skip < 0 || top < skip || !strings.Contains(r.body, `<main class="main" id="main">`) {
		t.Errorf("no link to the content before the header: %d %d", skip, top)
	}
	// The pages without a menu have nothing to skip.
	if r = newEnv(t).get(pathSignIn); strings.Contains(r.body, `class="skip"`) {
		t.Error("the sign-in page has a link past a menu it does not have")
	}
}

// TestOverview_Proxy: in proxy mode nothing about own passwords is shown
// (SPEC §21.3, scenario 97).
func TestOverview_Proxy(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		r := e.get(pathHome)
		e.has(r, ownPasswordKeys...)
		e.has(r, "overview.apps.ended")

		e = newEnv(t)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			f.mode = core.ModeProxy
			f.overview.Store = core.Store{Mode: core.ModeProxy, State: "none"}
			f.overview.WithPassword = nil
			for i := range f.overview.Apps {
				f.overview.Apps[i].Auth, f.overview.Apps[i].SecondFactor = "upstream", "none"
				f.overview.Apps[i].Transition, f.overview.Apps[i].NoPassword = nil, nil
			}
		})
		e.signIn()
		r = e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: status %d", lang, r.Code)
		}
		e.hasNot(r, ownPasswordKeys...)
		e.hasNot(r, "overview.store.open", "overview.store.locked", "overview.store.none", "overview.apps.on", "overview.apps.off", "overview.apps.ended")
		e.has(r, "overview.servers.title", "overview.copy.title", "overview.blocks.title", "overview.apps.name", "overview.apps.port", "overview.apps.logins", "overview.events.title")
		if !strings.Contains(r.body, "<code>proxy</code>") {
			t.Errorf("%s: the mode is not shown", lang)
		}
	}
}

func TestOverview_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) {
		f.role = core.RoleViewer
		f.overview.Upstreams = nil
		f.overview.Replicas = nil
		f.overview.Store = core.Store{Mode: core.ModeVault, Configured: true, State: "locked"}
		f.overview.WithPassword = nil
		f.overview.Apps = nil
		f.overview.Events = nil
		f.overview.Warnings = []core.SettingWarning{{Key: "vault.policy.min_length", Message: "<b>shorter</b> than 15"}}
	})
	e.signIn()
	r := e.get(pathHome)
	e.has(r, "role.viewer", "overview.servers.none", "overview.copy.unused", "overview.store.locked", "overview.store.locked_note",
		"overview.apps.none", "overview.events.none", "overview.warnings.title")
	e.hasNot(r, "overview.held.title")
	if strings.Contains(r.body, "· "+e.text("role.admin")+"<") || !strings.Contains(r.body, "· "+e.text("role.viewer")+"<") {
		t.Error("the role of the administrator is not the one of the session")
	}
	if !strings.Contains(r.body, "<code>vault.policy.min_length</code>") || !strings.Contains(r.body, "&lt;b&gt;shorter&lt;/b&gt; than 15") {
		t.Error("the warning of a setting is not shown, or not escaped")
	}

	// A copy that was never read, a server that was never asked, a storage
	// with both halves in files.
	e = newEnv(t)
	e.core.set(func(f *fakeCore) {
		f.role = core.RoleOperator
		f.overview.Replicas = []core.Replica{{Profile: "chat"}}
		f.overview.Upstreams[0].Servers = []core.UpstreamServer{{URL: "ldaps://dc1.example.org:636", State: "unknown"}, {URL: "not a url", State: "up"}, {URL: "ldaps://dc3.example.org", State: "down"}}
		f.overview.Store.Half2 = "file"
	})
	e.signIn()
	r = e.get(pathHome)
	e.has(r, "role.operator", "overview.copy.none", "overview.servers.unknown", "overview.servers.up", "overview.servers.down", "overview.store.key_file")
	if !strings.Contains(r.body, "not a url") {
		t.Error("an address that is not a URL is not shown as it is")
	}
}

// TestOverview_HeldBanner: the banner of a held update (SPEC §17.3).
func TestOverview_HeldBanner(t *testing.T) {
	t.Parallel()
	e, r := heldOverview(t, "en")
	e.has(r, "overview.held.title")
	if !strings.Contains(r.body, "312 of 1,248 users would lose access (25%); the limit is 20%") {
		t.Error("the numbers of the held update")
	}
	if e.core.called("held chat") != 1 {
		t.Errorf("%d reads of the held update", e.core.called("held chat"))
	}
	// The details cannot be read: the banner stays, without numbers.
	e.core.failWith("held", core.ErrUnavailable)
	r = e.get(pathHome)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "overview.held.title")
	if strings.Contains(r.body, "would lose access") {
		t.Error("numbers without data")
	}
	// Two applications on hold: each banner names its application.
	e.core.failWith("held", nil)
	e.core.set(func(f *fakeCore) {
		f.overview.Replicas = append(f.overview.Replicas, core.Replica{Profile: "wiki", Synced: true, Held: true})
		f.held["wiki"] = core.HeldSnapshot{Profile: "wiki", Before: 10, After: 5, Lost: 5, Percent: 50}
	})
	r = e.get(pathHome)
	if n := strings.Count(r.body, e.text("overview.held.title")); n != 2 {
		t.Errorf("%d banners", n)
	}
	if !strings.Contains(r.body, e.text("overview.held.app", "app", "wiki")) || !strings.Contains(r.body, `id="hold-1"`) {
		t.Error("the second banner does not name its application")
	}
}

func TestOverview_Events(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	at := time.Date(2026, 12, 9, 23, 30, 0, 0, time.UTC)
	e.core.set(func(f *fakeCore) {
		f.overview.Events = nil
		for i := 0; i < 14; i++ {
			f.overview.Events = append(f.overview.Events, core.Event{TS: at.Add(time.Duration(i) * time.Hour).Format(time.RFC3339), Event: "bind_fail", Account: "user" + string(rune('a'+i))})
		}
		f.overview.Events = append(f.overview.Events,
			core.Event{TS: "broken", Event: "brand_new_event", Account: `<img src=x onerror=alert(1)>`, ClientIP: `"><script>alert(2)</script>`},
			core.Event{TS: at.Format(time.RFC3339), Event: "lock", Failures: ptr(0)},
			core.Event{TS: at.Format(time.RFC3339), Event: "upstream_up", UpstreamServer: "ldaps://dc2.example.org:636"},
			core.Event{TS: at.Format(time.RFC3339), Event: "password_link_created", Data: map[string]any{"by": 7}},
		)
	})
	e.signIn()
	r := e.get(pathHome)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	// The ten latest, the newest first.
	if n := strings.Count(r.body, "<time "); n != 10 {
		t.Fatalf("%d events", n)
	}
	last, older := strings.Index(r.body, e.text("event.password_link_created")), strings.Index(r.body, "usern")
	if last < 0 || older < 0 || last > older {
		t.Error("the newest event is not the first")
	}
	if strings.Contains(r.body, "usera") || strings.Contains(r.body, "userh") || !strings.Contains(r.body, "useri") {
		t.Error("the page does not show exactly the ten latest events")
	}
	e.has(r, "event.lock", "event.bind_fail")
	if !strings.Contains(r.body, e.text("event.upstream_up_server", "server", "dc2.example.org")) {
		t.Error("the server of an event")
	}
	// An unknown type is shown by its name; values of events are escaped.
	if !strings.Contains(r.body, "brand_new_event") || strings.Contains(r.body, "<img") || strings.Contains(r.body, "<script>alert") {
		t.Error("an unknown event, or a value that is not escaped")
	}
	if !strings.Contains(r.body, `<time datetime="2026-12-09T23:30:00Z">`) || !strings.Contains(r.body, `<time datetime=""></time>`) {
		t.Error("the time of an event")
	}
	webtest.CheckNoInline(t, "events", r.body)
}

// TestEventTexts_CoverSchema: every event type of the schema has a text
// in the catalogs.
func TestEventTexts_CoverSchema(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../docs/events.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Event struct {
				Enum []string `json:"enum"`
			} `json:"event"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	types := schema.Properties.Event.Enum
	if len(types) < 40 {
		t.Fatalf("the schema lists %d event types", len(types))
	}
	e := newEnv(t)
	inSchema := map[string]bool{}
	for _, typ := range types {
		inSchema[typ] = true
		key, ok := eventKeys[typ]
		if !ok {
			t.Errorf("event %s has no text", typ)
			continue
		}
		for _, lang := range ui.Langs {
			if !e.h.Renderer().Bundle().Catalog(lang).Has(key) {
				t.Errorf("%s: no text %s", lang, key)
			}
		}
	}
	var extra []string
	for typ := range eventKeys {
		if !inSchema[typ] {
			extra = append(extra, typ)
		}
	}
	sort.Strings(extra)
	if len(extra) != 0 {
		t.Errorf("texts for event types the schema does not have: %v", extra)
	}
}

func TestPreferences(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathSignIn + "?account=emergency")
	if !strings.Contains(r.body, `<html lang="en">`) {
		t.Fatal("the default language")
	}
	r = e.post(ui.PrefsPath, url.Values{"lang": {"uk"}, "back": {"/sign-in?account=emergency"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?account=emergency" || e.cookies[web.CookieLang] != "uk" {
		t.Fatalf("%d %q %v", r.Code, r.Header().Get("Location"), e.cookies)
	}
	r = e.post(ui.PrefsPath, url.Values{"theme": {"dark"}, "back": {"https://evil.example.org/"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/" || e.cookies[web.CookieTheme] != "dark" {
		t.Fatalf("%d %q %v", r.Code, r.Header().Get("Location"), e.cookies)
	}
	r = e.get(pathSignIn)
	if !strings.Contains(r.body, `<html lang="uk" data-theme="dark">`) || !strings.Contains(r.body, "Вхід") {
		t.Fatalf("the chosen language and theme are not used: %.120q", r.body)
	}
	if !strings.Contains(r.body, `<meta name="color-scheme" content="dark">`) {
		t.Error("the color scheme of the page does not follow the chosen theme")
	}
	// The cookie wins over the language of the browser.
	e.lang = "en-US"
	if r := e.get(pathSignIn); !strings.Contains(r.body, `<html lang="uk"`) {
		t.Fatal("the browser language won over the cookie")
	}
	// Unknown values change nothing; a form without the token is refused.
	e.post(ui.PrefsPath, url.Values{"lang": {"fr"}, "theme": {"blue"}})
	if e.cookies[web.CookieLang] != "uk" || e.cookies[web.CookieTheme] != "dark" {
		t.Fatalf("unknown values were stored: %v", e.cookies)
	}
	if r := e.do(http.MethodPost, ui.PrefsPath, url.Values{"lang": {"en"}, "csrf": {"x"}}); r.Code != http.StatusForbidden || e.cookies[web.CookieLang] != "uk" {
		t.Fatalf("without the token: %d", r.Code)
	}
	// The menu works after sign-in too and returns to the page.
	e.signIn()
	r = e.post(ui.PrefsPath, url.Values{"theme": {"system"}, "lang": {"en"}, "back": {"/"}})
	if r.Code != http.StatusSeeOther || e.cookies[web.CookieTheme] != "system" || e.cookies[web.CookieLang] != "en" {
		t.Fatalf("%d %v", r.Code, e.cookies)
	}
	if r := e.get(pathHome); !strings.Contains(r.body, `<html lang="en">`) {
		t.Fatal("the system theme sets an attribute")
	}
}

func TestUnknownAddresses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, target := range []string{"/nothing", "/sign-in/", "/users/", "/users/nothing", "/users/card/x", "/user", "/.env", "/sign-in/../sign-in", "//sign-in", "/connect/confirm"} {
		r := e.get(target)
		if r.Code != http.StatusNotFound || !strings.Contains(r.body, e.text("error.notfound.title")) || !strings.Contains(r.body, e.text("error.signin")) {
			t.Errorf("GET %s: %d %.200q", target, r.Code, r.body)
			continue
		}
		webtest.CheckNoInline(t, target, r.body)
	}
	for _, target := range []string{"/assets/", "/assets/x/aldap.css", "/assets/x/../../sign-in"} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d %.80q", target, r.Code, r.body)
		}
	}
	for _, target := range []string{pathHome, "/nothing", "/assets/x/aldap.css"} {
		if r := e.post(target, nil); r.Code != http.StatusNotFound {
			t.Errorf("POST %s: %d", target, r.Code)
		}
	}
	// A signed-in administrator is led to the overview.
	e.signIn()
	e.has(e.get("/nothing"), "error.home")
	// The refusals of the server use the same page.
	r := e.do(http.MethodPut, pathHome, nil)
	if r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT: %d", r.Code)
	}
	e.has(r, "error.refused.title")
}

// TestEveryAnswer_HeadersAndCookies: the headers of SPEC §20.3 and the
// cookie attributes on every answer, and no inline script or style
// (scenarios 91, 92).
func TestEveryAnswer_HeadersAndCookies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	answers := append(make([]resp, 0, 12),
		e.get(pathSignIn), e.get(pathConnect), e.get("/nothing"), e.get(pathHome),
		e.post(pathSignIn, signInForm(testUser, "wrong password 1", testCode)),
		e.post(pathConnect, url.Values{"username": {testUser}, "link": {"0000-0000-0000"}}),
		e.post(pathConnect, url.Values{"username": {testUser}, "link": {testLink}}),
		e.post(ui.PrefsPath, url.Values{"lang": {"uk"}, "theme": {"dark"}}),
		e.post(pathSignIn, signInForm(testUser, testPassword, testCode)),
		e.get(pathHome),
		e.do(http.MethodPost, pathSignOut, url.Values{"csrf": {testCSRF}}),
		e.do(http.MethodDelete, pathHome, nil),
	)
	if len(answers) != 12 {
		t.Fatal("answers")
	}
	for i, r := range answers {
		h := r.Header()
		for name, want := range map[string]string{
			"Strict-Transport-Security":  "max-age=31536000",
			"Content-Security-Policy":    web.ConsoleContentSecurityPolicy,
			"Referrer-Policy":            "same-origin",
			"X-Content-Type-Options":     "nosniff",
			"Cross-Origin-Opener-Policy": "same-origin",
			"Cache-Control":              "no-store",
		} {
			if h.Get(name) != want {
				t.Errorf("answer %d (%d): %s = %q", i, r.Code, name, h.Get(name))
			}
		}
		for _, ck := range r.Result().Cookies() {
			if !strings.HasPrefix(ck.Name, "__Host-") || !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" || ck.SameSite == http.SameSiteNoneMode || ck.SameSite == http.SameSiteDefaultMode {
				t.Errorf("answer %d: cookie %+v", i, ck)
			}
		}
		if r.body != "" {
			if ct := h.Get("Content-Type"); ct != "text/html; charset=utf-8" {
				t.Errorf("answer %d: Content-Type %q", i, ct)
			}
			webtest.CheckNoInline(t, "answer", r.body)
		}
	}
}

func TestAssets_Served(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.get(pathSignIn).body
	for _, name := range []string{"aldap.css", "aldap.js"} {
		i := strings.Index(page, ui.AssetsPrefix)
		j := strings.Index(page, name)
		if i < 0 || j < 0 {
			t.Fatalf("%s is not linked", name)
		}
		target := page[strings.LastIndex(page[:j], ui.AssetsPrefix) : j+len(name)]
		r := e.get(target)
		if r.Code != http.StatusOK || r.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || r.Header().Get("X-Content-Type-Options") != "nosniff" || len(r.body) < 200 {
			t.Errorf("%s: %d %q", target, r.Code, r.Header().Get("Cache-Control"))
		}
	}
	if n := e.core.called("session"); n != 0 {
		t.Errorf("a static file asked the core %d times", n)
	}
	if r := e.do(http.MethodHead, pathSignIn, nil); r.Code != http.StatusOK {
		t.Errorf("HEAD: %d", r.Code)
	}
}

// TestCoreInfo_Cached: the mode of the service is asked for once in a
// while, not on every page.
func TestCoreInfo_Cached(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := 0; i < 5; i++ {
		e.get(pathSignIn)
	}
	if n := e.core.called("info"); n != 1 {
		t.Fatalf("%d calls", n)
	}
}

// TestNoSecretsInOutput: the log of the panel never holds a password, a
// 2FA code, a session, a token, a link or a 2FA key.
func TestNoSecretsInOutput(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathSignIn)
	form := e.cookies[cookieForm]
	e.post(pathSignIn, signInForm(testUser, "wrong password 1", "654321"))
	e.core.failWith("login", core.ErrUnavailable)
	e.post(pathSignIn, signInForm(testUser, testPassword, testCode))
	e.core.failWith("login", nil)
	e.post(pathConnect, url.Values{"username": {testUser}, "link": {testLink}})
	e.post(pathLinkPass, url.Values{"username": {testUser}, "link": {testLink}, "password": {consoleShort}, "repeat": {consoleShort}})
	e.post(pathLinkPass, url.Values{"username": {testUser}, "link": {testLink}, "password": {consoleNew}, "repeat": {consoleNew + "x"}})
	e.core.failWith("link-password", core.ErrUnavailable)
	e.post(pathLinkPass, url.Values{"username": {testUser}, "link": {testLink}, "password": {consoleNew}, "repeat": {consoleNew}})
	e.core.failWith("link-password", nil)
	e.post(pathLinkPass, url.Values{"username": {testUser}, "link": {testLink}, "password": {consoleNew}, "repeat": {consoleNew}})
	e.post(pathConfirm, url.Values{"username": {testUser}, "link": {testLink}, "otp": {"111111"}})
	e.core.failWith("link-check", core.ErrUnavailable)
	e.post(pathConnect, url.Values{"username": {testUser}, "link": {testLink}})
	e.signIn()
	e.act(pathAccountPassword, url.Values{"current": {"wrong console 1"}, "otp": {testCode}, "password": {consoleOther}, "repeat": {consoleOther}})
	e.core.failWith("console-password", core.ErrUnavailable)
	e.act(pathAccountPassword, url.Values{"current": {testPassword}, "otp": {testCode}, "password": {consoleOther}, "repeat": {consoleOther}})
	e.core.failWith("console-password", nil)
	e.core.failWith("overview", coreError(500, "internal"))
	e.get(pathHome)
	e.core.failWith("held", coreError(500, "internal"))
	e.core.failWith("logout", core.ErrUnavailable)
	e.do(http.MethodPost, pathSignOut, url.Values{"csrf": {testCSRF}})
	logs := e.logs.String()
	if !strings.Contains(logs, "sign-in not checked") || !strings.Contains(logs, "console link not checked") {
		t.Fatalf("the flows were not logged:\n%s", logs)
	}
	for name, secret := range map[string]string{
		"password": testPassword, "wrong password": "wrong password 1", "code": testCode, "wrong code": "654321", "enroll code": "111111",
		"session": testSession, "session token": testCSRF, "form token": form, "link": testLink, "2FA key": testSecret,
		"console password": consoleNew, "short console password": consoleShort, "other console password": consoleOther, "wrong console password": "wrong console 1",
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds the %s", name)
		}
	}
}
