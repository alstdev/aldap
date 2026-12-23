//go:build browser

package portal

// This file: the row that installs the user page, in a real browser (SPEC
// §41.5, TESTING.md 439). Run it with `make browser`.

import (
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

const (
	// installRow describes the row: what a person sees of it.
	installRow = `(function(){var seen=function(q){var e=document.querySelector(q);return !!e&&e.getClientRects().length>0};
return [seen('[data-install]'),seen('[data-install-now]'),seen('[data-install-share]')].join(' ')})()`
	// holdReady runs before the script of every page: Chromium says that it
	// is ready to install some time after the page loads. The page gets that
	// event at once, but the account page only when the test gives it, so the
	// row is seen before it as well. The question of the browser is counted,
	// not shown.
	holdReady = `(function(){var add=window.addEventListener;
window.addEventListener=function(type,listener){if(type!=='beforeinstallprompt'){return add.apply(window,arguments)}
add.call(window,type,function(e){window.give=function(){listener(e)};if(location.pathname!=='/'){window.give()}window.kept=e.isTrusted&&e.defaultPrevented})};
window.asked=0;BeforeInstallPromptEvent.prototype.prompt=function(){window.asked++;return Promise.resolve()}})()`
	told     = `!!window.give`
	sayReady = `(window.give(),'')`
	asked    = `String(window.asked)`
)

// TestBrowser_Install is TESTING.md 439.
func TestBrowser_Install(t *testing.T) {
	e, base, spki := signedInSite(t)
	e.setInfo(func(i *core.PortalInfo) { i.Install = true })
	b := webtest.StartBrowser(t, testHost, spki)
	b.Call(b.Session(), "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": holdReady}, nil)
	row := func(where, want string) {
		t.Helper()
		if got := b.Eval(installRow); got != want {
			t.Errorf("%s: the row is %q, want %q", where, got, want)
		}
	}

	// Before the sign-in nothing is offered, whatever the browser says.
	b.Open(base + pathSignIn)
	b.Wait("the readiness on the sign-in page, kept from asking on its own", `window.kept===true`)
	row("sign-in", "false false false")

	// Chromium takes the description and finds nothing wrong with it.
	var app struct {
		URL    string
		Errors []struct{ Message string }
		Data   string
	}
	b.Call(b.Session(), "Page.getAppManifest", map[string]any{}, &app)
	if app.URL != base+pathManifest || len(app.Errors) != 0 || !strings.Contains(app.Data, `"name":"Insigno"`) {
		t.Errorf("the description in the browser: %+v", app)
	}
	var install struct {
		InstallabilityErrors []struct{ ErrorID string }
	}
	b.Call(b.Session(), "Page.getInstallabilityErrors", map[string]any{}, &install)
	for _, problem := range install.InstallabilityErrors {
		// The pages of a test are in a private window, where Chromium
		// installs nothing.
		if problem.ErrorID != "in-incognito" {
			t.Errorf("Chromium does not install the page: %s", problem.ErrorID)
		}
	}

	signInPageOf(b, base)
	b.Open(base + pathHome)
	b.Wait("the readiness on the account page", told)
	row("without the readiness", "false false false")
	b.Eval(sayReady)
	row("ready", "true true false")
	for _, width := range []int{320, 390, 1440} {
		screen(b, width, "light", "none")
		if got := b.Eval(`String(document.documentElement.scrollWidth>document.documentElement.clientWidth)`); got != "false" {
			t.Errorf("%d px: the page scrolls sideways", width)
		}
	}
	b.Eval(`(function(){var n=document.querySelector('[data-install-now]');n.click();n.click();return ''})()`)
	if got := b.Eval(asked); got != "1" {
		t.Errorf("two clicks asked the browser %s times", got)
	}
	row("asked", "false false false")
	b.Eval(sayReady)
	row("ready again", "true true false")
	b.Eval(`(function(){window.dispatchEvent(new Event('appinstalled'));return ''})()`)
	row("installed", "false false false")

	// Another page of the session has no row.
	b.Open(base + pathChange)
	b.Wait("the readiness on the password page, kept from asking on its own", `window.kept===true`)
	row("password page", "false false false")

	// An iPhone is told what to tap.
	b.Call(b.Session(), "Emulation.setUserAgentOverride", map[string]any{"platform": "iPhone",
		"userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"}, nil)
	screen(b, 390, "light", "none")
	b.Open(base + pathHome)
	row("iPhone", "true false true")
	b.Call(b.Session(), "Emulation.setUserAgentOverride", map[string]any{"userAgent": ""}, nil)

	// Without scripts the page has no row, and the rest works.
	b.Scripts(false)
	b.Open(base + pathHome)
	b.Scripts(true)
	row("without scripts", "false false false")
	if got := b.Eval(`String(document.querySelectorAll('main .part').length>1)`); got != "true" {
		t.Error("the account page without scripts is empty")
	}
	b.Other()
}
