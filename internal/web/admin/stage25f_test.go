package admin

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestStage25f_LinkButton_PanelRole: the card of an account with a role in
// the panel offers an operator no password link and says who creates it;
// an administrator with the role admin gets the form (SPEC §18.5,
// scenario 153). An account without a role keeps the form for operators.
func TestStage25f_LinkButton_PanelRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role, panelRole string
		form            bool
	}{
		{core.RoleOperator, core.RoleViewer, false},
		{core.RoleOperator, core.RoleAdmin, false},
		{core.RoleOperator, "", true},
		{core.RoleAdmin, core.RoleOperator, true},
	} {
		for _, lang := range []string{"en", "uk"} {
			e := actionEnv(t, tc.role)
			e.lang = langHeader[lang]
			c := e.core.cards[dnKoval]
			c.PanelRole = tc.panelRole
			e.core.cards[dnKoval] = c
			body := e.get(cardHref(dnKoval)).body
			if got := strings.Contains(body, `action="/users/link"`); got != tc.form {
				t.Errorf("%s, %s viewing an account with role %q: form %v, want %v", lang, tc.role, tc.panelRole, got, tc.form)
			}
			if got := strings.Contains(body, e.text("user.link.admin_only")); got == tc.form {
				t.Errorf("%s, %s viewing an account with role %q: note %v", lang, tc.role, tc.panelRole, got)
			}
		}
	}
}

// panelFoot is the bottom line of the panel with equal versions.
func panelFoot(e *env) string {
	return "<footer class=\"panel-foot\">\n<span>Insigno ALDAP 0.19.0</span>\n<a href=\"/licenses\">" + e.text("licenses.title") + "</a>\n</footer>"
}

// footPages are the pages after sign-in that the bottom line is checked
// on.
var footPages = []string{pathHome, pathUsers, cardHref(dnKoval), pathLocks, pathEvents, pathApps, pathAdmins, pathSettings, pathSync + "?app=chat", pathLicenses}

// TestFooter_Panel: every page after sign-in ends with the version of the
// core and the link to the licenses; the sign-in page has no bottom
// line; another version of the panel is shown next to it and the
// overview warns (SPEC §21.3, TESTING 159).
func TestFooter_Panel(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	for _, path := range footPages {
		r := e.get(path)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: status %d", path, r.Code)
		}
		want := panelFoot(e)
		if path == pathLicenses {
			want = strings.Replace(want, `href="/licenses"`, `href="/licenses" aria-current="page"`, 1)
		}
		if strings.Count(r.body, "<footer") != 1 || !strings.Contains(r.body, want) {
			t.Errorf("%s: no bottom line %q", path, want)
		}
		if strings.Contains(r.body, e.text("overview.versions.title")) {
			t.Errorf("%s: a warning about versions with equal versions", path)
		}
	}
	plain := newEnv(t)
	for _, path := range []string{pathSignIn, pathSignIn + "?account=emergency", pathConnect} {
		if r := plain.get(path); strings.Contains(r.body, "<footer") || strings.Contains(r.body, "0.19.0") {
			t.Errorf("%s before sign-in: bottom line or version", path)
		}
	}

	for _, tc := range []struct{ coreVersion, webVersion, line, banner string }{
		{"v0.19.0", "v0.18.1", "<span>Insigno ALDAP 0.19.0</span>\n<span>Admin panel 0.18.1</span>", "Service: 0.19.0. Admin panel: 0.18.1."},
		{"v0.18.1", "v0.19.0", "<span>Insigno ALDAP 0.18.1</span>\n<span>Admin panel 0.19.0</span>", "Service: 0.18.1. Admin panel: 0.19.0."},
		{"", "v0.19.0", "<footer class=\"panel-foot\">\n<span>Admin panel 0.19.0</span>", "Service: unknown. Admin panel: 0.19.0."},
	} {
		e := actionEnv(t, core.RoleAdmin)
		e.core.mu.Lock()
		e.core.version = tc.coreVersion
		e.core.mu.Unlock()
		e.h.version = shownVersion(tc.webVersion)
		for _, path := range footPages {
			if r := e.get(path); !strings.Contains(r.body, tc.line) {
				t.Errorf("%s/%s, %s: bottom line lacks %q", tc.coreVersion, tc.webVersion, path, tc.line)
			}
		}
		r := e.get(pathHome)
		if !strings.Contains(r.body, e.text("overview.versions.title")) || !strings.Contains(r.body, tc.banner) {
			t.Errorf("%s/%s: the overview does not warn %q", tc.coreVersion, tc.webVersion, tc.banner)
		}
		if r := e.get(pathUsers); strings.Contains(r.body, e.text("overview.versions.title")) {
			t.Errorf("%s/%s: the warning is on the list of users", tc.coreVersion, tc.webVersion)
		}
	}
}

// TestFooter_EveryPanelTemplate: every page template with the top bar of
// a session has the bottom line.
func TestFooter_EveryPanelTemplate(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range entries {
		data, err := os.ReadFile("templates/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(f.Name(), "_") || !strings.Contains(string(data), `{{template "top-panel" .}}`) {
			continue
		}
		n++
		if !strings.Contains(string(data), `{{template "foot" .}}`) {
			t.Errorf("%s: no bottom line", f.Name())
		}
	}
	if n < 11 {
		t.Errorf("%d page templates with a session, want at least 11", n)
	}
}

// TestLicenses_PanelPage: the page of the licenses needs a session, any
// role opens it, and it lists what the user page lists (SPEC §21.3,
// TESTING 160).
func TestLicenses_PanelPage(t *testing.T) {
	t.Parallel()
	if r := newEnv(t).get(pathLicenses); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Errorf("without a session: %d %q, want the sign-in page", r.Code, r.Header().Get("Location"))
	}
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		e := actionEnv(t, role)
		r := e.get(pathLicenses)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: status %d", role, r.Code)
		}
		e.has(r, "licenses.title", "licenses.lead.panel", "licenses.own", "licenses.third", "licenses.go")
		for _, want := range []string{
			"<span>Insigno</span>", "Copyright (c) 2026 Insigno contributors", "Permission is hereby granted, free of charge",
			`<span class="mono">github.com/BurntSushi/toml</span>`, `<span class="mono">golang.org/x/sys</span>`, `<span class="mono">rsc.io/qr</span>`, "Copyright 2009 The Go Authors.",
		} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %q", role, want)
			}
		}
		if n := strings.Count(r.body, `<details class="license">`); n != 5 {
			t.Errorf("%s: %d license texts, want 5", role, n)
		}
		if strings.Contains(r.body, `aria-current="page">`+e.text("nav.overview")) || strings.Count(r.body, `aria-current="page"`) != 1 {
			t.Errorf("%s: a menu item is current on the page of the licenses", role)
		}
		if strings.Contains(r.body, `class="link link-start"`) {
			t.Errorf("%s: a link back", role)
		}
	}
}

// TestLicenses_MatchesMockup compares the page of the licenses with its
// mockup in both languages.
func TestLicenses_MatchesMockup(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(`(?s)<pre class="license-text">.*?</pre>`)
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		r := e.get(pathLicenses)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: status %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/licenses", r.body)
		sameText(t, lang+"/admin-licenses.html", pageText(re.ReplaceAllString(r.body, ""), false), mockupText(t, lang, "admin-licenses.html"),
			nil, []string{e.text("top.skip")})
	}
}

// TestSettings_TermsURL: the form takes an https address of the terms of
// use or an empty field, marks any other value on the field and sends
// nothing to the core; the rule is the one of the core (SPEC §22.1,
// TESTING 161).
func TestSettings_TermsURL(t *testing.T) {
	t.Parallel()
	cases := []string{
		"https://example.org/terms", "https://example.org:8443/legal?lang=uk#use", "https://example.org",
		"http://example.org/terms", "HTTPS://example.org/", "javascript:alert(1)", "https://user@example.org/",
		"https://example.org/a b", "https:///terms", "https://example.org:0/", "https://example.org:/", "https://example.org/\\x",
		"//example.org/terms", "https://example.org/" + strings.Repeat("a", config.WebMaxTermsURL),
	}
	for _, c := range cases {
		if got, want := termsURL(c), config.CheckTermsURL(c) == nil; got != want {
			t.Errorf("%q: the form takes it %v, the core %v", c, got, want)
		}
	}
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		for _, bad := range []string{"http://example.org/terms", "example.org/terms"} {
			form := settingsValues()
			form.Set("terms_url", bad)
			r := e.act(pathSettings, form)
			if r.Code != http.StatusUnprocessableEntity ||
				!strings.Contains(r.body, `<span class="field-error" id="s-terms_url-error">`+e.text("settings.terms.error")+`</span>`) {
				t.Errorf("%s %q: %d, the field is not marked", lang, bad, r.Code)
			}
			if !strings.Contains(r.body, `type="url" inputmode="url"`) {
				t.Errorf("%s: the field is not an address field", lang)
			}
		}
		if e.core.called("settings-put") != 0 {
			t.Errorf("%s: a refused address reached the core", lang)
		}
		form := settingsValues()
		form.Set("terms_url", " https://example.org/terms ")
		if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
			t.Errorf("%s: an https address: %d", lang, r.Code)
		}
	}
}
