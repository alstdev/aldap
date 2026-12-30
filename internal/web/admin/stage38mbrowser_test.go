//go:build browser

package admin

// This file: the headers that forbid what no page needs, in a real browser
// (SPEC §49.3; TESTING 653, 654). Run it with `make browser`.

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/webtest"
)

// TestBrowser_Forbidden is TESTING.md 653: on every address of the console,
// before the sign-in and after it, the console of the browser is silent
// about the headers, and the functions they name are off.
func TestBrowser_Forbidden(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	b := webtest.StartBrowser(t, testHost, spki)
	routes := append(webtest.Routes(e.h.Patterns()), webtest.Route{Method: http.MethodGet, Path: "/robots.txt"})
	n := webtest.CheckSilent(t, b, base, routes)
	b.Open(base + pathSignIn)
	webtest.CheckFunctions(t, b, base)
	fillSignIn(b)
	b.Submit("otp")
	if n += webtest.CheckSilent(t, b, base, routes); n < 80 {
		t.Errorf("only %d pages opened", n)
	}
	b.Open(base + pathHome)
	if got := b.Eval(`location.pathname + ' ' + (document.querySelector('form[action="` + pathSignOut + `"]') !== null)`); got != pathHome+" true" {
		t.Fatalf("not on the first page of a signed-in administrator: %s", got)
	}
	webtest.CheckFunctions(t, b, base)
}

// TestBrowser_ForeignSite is TESTING.md 654 for the console.
func TestBrowser_ForeignSite(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	render := e.h.Renderer()
	style, script, image := render.Asset("aldap.css"), render.Asset("aldap.js"), render.Asset("icon.svg")
	file := func(path string) []byte {
		r := e.get(path)
		if r.Code != http.StatusOK || strings.TrimSpace(r.body) == "" {
			t.Fatalf("%s: %d", path, r.Code)
		}
		return []byte(r.body)
	}
	foreign := webtest.ServeForeign(t, file(style), file(script), file(image))
	b := webtest.StartBrowser(t, "*", spki+","+foreign.SPKI)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	foreign.CheckForeign(t, b, base, style, script, image, pathHome)
}
