//go:build browser

package portal

import (
	"strings"
	"testing"

	"aldap/internal/web/webtest"
)

// TestBrowser_Systems is TESTING 365: the code that connects a system is
// asked for with a signature over the name of exactly that system, is
// shown once with a button that copies it, and the connection ends without
// a signature.
func TestBrowser_Systems(t *testing.T) {
	e, base, spki := signedInSite(t)
	withSystems(e)
	b := webtest.StartBrowser(t, testHost, spki)
	signInPageOf(b, base)
	b.Open(base + pathHome)
	press := func(href string) {
		t.Helper()
		b.Loaded(func() {
			b.Eval(`(function(){document.querySelector('a[href^="` + href + `"]').click();return ''})()`)
		})
	}
	press(pathSystemNew)
	if got := b.Eval(`document.querySelector('h1').textContent`); !strings.Contains(got, systemChat) {
		t.Fatalf("the page of the connection: %q", got)
	}
	e.signedAs("system", systemChat)
	b.Fill("otp", testCode)
	b.Submit("otp")
	if got := b.Eval(`document.getElementById('system-code').textContent`); got != systemCode {
		t.Fatalf("the code: %q\n%s", got, b.Eval(`document.body.innerText`))
	}
	if got := b.Eval(`String(document.querySelector('[data-copy="system-code"]').hidden)`); got != "false" {
		t.Error("no button copies the code")
	}
	e.core.set(func(f *fakeCore) {
		if len(f.signs) != 1 {
			t.Errorf("%d signed actions", len(f.signs))
		}
	})

	b.Open(base + pathHome)
	press(pathSystemRemove)
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[action="` + pathSystemRemove + `"] button').click();return ''})()`)
	})
	if got := b.Eval(`location.pathname + ' ' + document.body.innerText`); !strings.HasPrefix(got, pathHome) || !strings.Contains(got, e.text("portal.systems.removed", "name", systemPhone)) {
		t.Errorf("after the end of the connection:\n%s", got)
	}
}
