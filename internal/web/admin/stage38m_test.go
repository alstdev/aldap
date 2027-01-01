package admin

// This file: the answers and the log lines of every route of the admin console
// (SPEC §20.3, §49.3, §49.4; TESTING 650-652, 655).

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// allFields is a form with something in every field a page without a session
// reads, so that its handler goes on to the core.
func allFields(csrf string) url.Values {
	return url.Values{
		"csrf": {csrf}, "username": {testUser}, "password": {testPassword}, "otp": {testCode}, "account": {core.KindDirectory},
		"key": {testBrowserKey}, "link": {testLink}, "code": {testLink}, "new-password": {consoleNew}, "repeat-password": {consoleNew},
	}
}

// oldHeaders are the headers every answer had before SPEC §49.3: they stay.
func oldHeaders(t *testing.T, address string, h http.Header) {
	t.Helper()
	for name, want := range map[string][]string{
		"Strict-Transport-Security":  {"max-age=31536000; includeSubDomains"},
		"Content-Security-Policy":    {web.ConsoleContentSecurityPolicy},
		"Referrer-Policy":            {"same-origin"},
		"X-Content-Type-Options":     {"nosniff"},
		"Cross-Origin-Opener-Policy": {"same-origin"},
		"Cache-Control":              {"no-store"},
	} {
		if strings.Contains(address, " /assets/") && name == "Cache-Control" {
			continue
		}
		if got := h.Values(name); len(got) != 1 || got[0] != want[0] {
			t.Errorf("%s: %s = %q, want %q", address, name, got, want[0])
		}
	}
}

// TestRoutes_Headers is TESTING.md 650-652: every route of the admin console, by
// every method, without a session, with one nobody confirmed and with a real
// one, while the core works and while it does not. The browser of the test
// checks the headers that forbid what no page needs on every answer; the
// ones before them are the same as ever.
func TestRoutes_Headers(t *testing.T) {
	t.Parallel()
	patterns := newEnv(t).h.Patterns()
	routes := webtest.Routes(patterns)
	if len(routes) < 80 {
		t.Fatalf("only %d routes", len(routes))
	}
	file := newEnv(t).h.Renderer().Asset("aldap.css")
	routes = append(routes, webtest.Route{Method: "GET", Path: "/robots.txt"}, webtest.Route{Method: "GET", Path: "/no-such-page"},
		webtest.Route{Method: "GET", Path: "/.well-known/security.txt"}, webtest.Route{Method: "GET", Path: file})
	codes := map[int]int{}
	for _, state := range []struct {
		name  string
		ready func(e *env)
	}{
		{"no session", func(*env) {}},
		{"no session, no core", func(e *env) { e.core.err = core.ErrUnavailable }},
		{"a session nobody confirmed", func(e *env) { e.cookies[cookieSession], e.cookies[cookieCSRF] = "x", "x" }},
		{"a session", func(e *env) { e.signIn() }},
		{"a session, no core", func(e *env) { e.signIn(); e.core.err = core.ErrUnavailable }},
	} {
		// Sign-out ends the session: each request has the browser of
		// the start.
		e := newEnv(t)
		e.get(pathSignIn)
		state.ready(e)
		cookies := maps.Clone(e.cookies)
		csrf := cmp.Or(cookies[cookieCSRF], cookies[cookieForm])
		if csrf == "" {
			t.Fatal("no token for the forms")
		}
		for _, route := range routes {
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions} {
				e.cookies = maps.Clone(cookies)
				var form url.Values
				if method == http.MethodPost {
					form = allFields(csrf)
				}
				r := e.do(method, route.Path, form)
				codes[r.Code]++
				oldHeaders(t, state.name+": "+method+" "+route.Path, r.Header())
			}
		}
	}
	for _, code := range []int{200, 303, 400, 403, 404, 405, 503} {
		if codes[code] == 0 {
			t.Errorf("no answer %d among them: %v", code, codes)
		}
	}
}

// TestRoutes_ForeignSite: a page of another site gets no answer it may read,
// on any address, whatever it asks for (TESTING 652).
func TestRoutes_ForeignSite(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	for _, route := range webtest.Routes(e.h.Patterns()) {
		for _, method := range []string{http.MethodOptions, http.MethodGet, http.MethodPost} {
			for _, host := range []string{testHost, "evil.example.org"} {
				r := httptest.NewRequestWithContext(context.Background(), method, "https://"+host+route.Path, nil)
				r.RemoteAddr = "203.0.113.7:40000"
				r.Header.Set("Origin", "https://evil.example.org")
				r.Header.Set("Sec-Fetch-Site", "cross-site")
				r.Header.Set("Access-Control-Request-Method", route.Method)
				r.Header.Set("Access-Control-Request-Headers", "content-type")
				for name, value := range e.cookies {
					r.AddCookie(&http.Cookie{Name: name, Value: value})
				}
				w := httptest.NewRecorder()
				e.srv.ServeHTTP(w, r)
				webtest.CheckForbidden(t, "admin", route.Path, w.Header())
				if method != http.MethodGet && w.Code < http.StatusBadRequest {
					t.Errorf("%s %s from another site: %d", method, route.Path, w.Code)
				}
			}
		}
	}
}

// TestRobots is TESTING.md 651: the address of the rules for search engines
// is an unknown one.
func TestRobots(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r, other := e.get("/robots.txt"), e.get("/no-such-page")
	if r.Code != http.StatusNotFound || r.Code != other.Code {
		t.Fatalf("/robots.txt: %d, an unknown address: %d", r.Code, other.Code)
	}
	if same := strings.ReplaceAll(r.body, "/robots.txt", "/no-such-page"); same != other.body {
		t.Errorf("/robots.txt answers unlike an unknown address:\n%s\n---\n%s", r.body, other.body)
	}
}

// TestRoutes_LogWithoutSession is TESTING.md 655: whoever has no session
// asks for every route, twice, while the core fails in every way. Within one
// minute no line of the log comes twice.
func TestRoutes_LogWithoutSession(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	refusals := []error{nil, core.ErrUnavailable, core.ErrBusy, core.ErrStoreLocked, core.ErrSession, coreError(http.StatusInternalServerError, "internal"), errors.New("an answer nobody knows")}
	for i := range 2 * len(refusals) {
		// The core fails from the start, or after it told its settings.
		e, err := newEnv(t), refusals[i/2]
		if i%2 == 0 {
			e.core.err = err
		}
		e.get(pathSignIn)
		e.core.err = err
		formToken := e.cookies[cookieForm]
		if formToken == "" {
			t.Fatal("the page set no form token")
		}
		for range 2 {
			for _, session := range []string{"", "x"} {
				for _, route := range webtest.Routes(e.h.Patterns()) {
					clear(e.cookies)
					e.cookies[cookieForm] = formToken
					csrf := formToken
					if session != "" {
						csrf = session
						e.cookies[cookieSession], e.cookies[cookieCSRF] = session, session
					}
					var form url.Values
					if route.Method == http.MethodPost {
						form = allFields(csrf)
					}
					e.do(route.Method, route.Path, form)
					if route.Method == http.MethodPost && session != "" {
						e.cookies[cookieSession], e.cookies[cookieCSRF] = session, session
						e.script(route.Path, jsonBody(map[string]string{"csrf": session}))
					}
				}
			}
		}
		for text, n := range webtest.LogTexts(e.logs.String()) {
			seen[text] = true
			if n != 1 {
				t.Errorf("core: %v: %d lines %q within a minute", err, n, text)
			}
		}
	}
	// The refusals did reach the log: nothing was checked otherwise.
	for _, text := range []string{
		"the core did not say who can sign in", "the core did not serve a call", "call of the core failed", "the core did not serve a call of the script",
		"admin panel link not checked", "sign-in not checked", "sign-out not confirmed by the core",
	} {
		if !seen[text] {
			t.Errorf("no line %q: %v", text, seen)
		}
	}
}
