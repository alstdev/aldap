//go:build browser

package portal

// This file: the headers that forbid what no page needs, in a real browser
// (SPEC §49.3; TESTING 653, 654). Run it with `make browser`.

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestBrowser_Forbidden is TESTING.md 653: on every address of the user
// page, before the sign-in and after it, the console of the browser is
// silent about the headers, and the functions they name are off.
func TestBrowser_Forbidden(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	routes := append(webtest.Routes(e.h.Patterns()), webtest.Route{Method: http.MethodGet, Path: "/robots.txt"})
	n := webtest.CheckSilent(t, b, base, routes, pathApproveChanged)
	b.Open(base + pathSignIn)
	webtest.CheckFunctions(t, b, base)
	signInPageOf(b, base)
	if n += webtest.CheckSilent(t, b, base, routes, pathApproveChanged); n < 40 {
		t.Errorf("only %d pages opened", n)
	}
	b.Open(base + pathHome)
	if got := b.Eval(`location.pathname + ' ' + (document.querySelectorAll('main .part').length > 1)`); got != pathHome+" true" {
		t.Fatalf("not on the account page of a signed-in person: %s", got)
	}
	webtest.CheckFunctions(t, b, base)

	// The page that offers to install itself loads its description and the
	// icons in it: the browser answers this when it has them.
	e.setInfo(func(i *core.PortalInfo) { i.Install = true })
	b.Open(base + pathHome)
	b.Call(b.Session(), "Page.getInstallabilityErrors", map[string]any{}, nil)
	if got := b.Eval(`String(document.querySelector('link[rel="manifest"]') !== null)`); got != "true" {
		t.Error("the page has no description of the application")
	}
	if said := b.Complaints(); len(said) != 0 {
		t.Errorf("the page with the application: the console of the browser: %q", said)
	}
}

// press presses the button q as a person does.
func press(b *webtest.Browser, q string) {
	b.Eval(`(function(){document.querySelector('` + q + `').click();return ''})()`)
}

// TestBrowser_PasswordTools is TESTING.md 653: with the headers the generator
// makes a password, the eye shows and hides it, one click copies it, and the
// code of a link fills its field.
func TestBrowser_PasswordTools(t *testing.T) {
	_, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Call("", "Browser.grantPermissions", map[string]any{"origin": base, "permissions": []string{"clipboardReadWrite", "clipboardSanitizedWrite"}}, nil)
	b.Call(b.Session(), "Emulation.setFocusEmulationEnabled", map[string]any{"enabled": true}, nil)

	for _, page := range []string{pathLink, pathAppLink} {
		b.Open(base + page + "#" + testLink)
		if got := b.Field("code") + " " + b.Eval(`location.pathname + location.hash`); got != testLink+" "+page {
			t.Errorf("%s: the code of the link: %s", page, got)
		}
	}

	signInPageOf(b, base)
	b.Open(base + pathChange)
	const (
		made  = `document.getElementById('generated').textContent`
		state = `document.getElementById('n').type + ' ' + document.querySelector('[data-eye="n"]').getAttribute('aria-pressed')`
	)
	var last string
	for _, kind := range []string{"words", "chars"} {
		press(b, `[data-kind="`+kind+`"]`)
		press(b, `[data-generate]`)
		password := b.Eval(made)
		if len(password) < 15 || password == last || b.Field("new-password") != password || b.Field("repeat-password") != password {
			t.Errorf("%s: the generator made no new password in both fields", kind)
		}
		last = password
		if got := b.Eval(state); got != "text true" {
			t.Errorf("%s: the made password is not shown: %s", kind, got)
		}
		press(b, `[data-copy="generated"]`)
		b.Wait("the password is copied", `String(document.querySelector('[data-copy="generated"]').textContent === document.querySelector('[data-copy="generated"]').getAttribute('data-copied'))`)
		if got := b.Eval(`navigator.clipboard.readText()`); got != password {
			t.Errorf("%s: another text is copied", kind)
		}
	}
	for _, want := range []string{"password false", "text true"} {
		press(b, `[data-eye="n"]`)
		if got := b.Eval(state); got != want {
			t.Errorf("the eye: %s, want %s", got, want)
		}
	}
	if said := b.Complaints(); len(said) != 0 {
		t.Errorf("the console of the browser: %q", said)
	}
}

// TestBrowser_ForeignSite is TESTING.md 654 for the user page.
func TestBrowser_ForeignSite(t *testing.T) {
	e, base, spki := signedInSite(t)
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
	signInPageOf(b, base)
	foreign.CheckForeign(t, b, base, style, script, image, pathHome)
}
