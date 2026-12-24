//go:build browser

package portal

// «Where you are signed in» in a real browser (SPEC.md §42.14).

import (
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/webtest"
)

// TestBrowser_SessionsWithoutScripts is TESTING.md 467 without JavaScript:
// a refused password ends nothing, the right one ends the session of the
// row, and then all the others.
func TestBrowser_SessionsWithoutScripts(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Scripts(false)
	signInPageOf(b, base)
	e.core.set(func(f *fakeCore) { f.account.Sessions = openSessions() })
	b.Open(base + pathHome)
	state := func(what, path, text string, rows int) {
		t.Helper()
		got, page := b.Eval(`location.pathname+' '+document.querySelectorAll('#sessions li').length`), b.Eval(`document.body.innerText`)
		if got != path+" "+strconv.Itoa(rows) || !strings.Contains(page, e.text(text)) {
			t.Fatalf("%s: %s\n%s", what, got, page)
		}
	}
	confirm := func(link, password string) {
		b.Loaded(func() { b.Eval(`(function(){document.querySelector('` + link + `').click();return ''})()`) })
		b.Fill("current", password)
		b.Fill("otp", testCode)
		b.Submit("otp")
	}
	state("the account", pathHome, "sessions.title", 3)
	confirm(`#sessions a[href*="mark-of-phone"]`, "Wrong-Password-000")
	state("a wrong password", pathSessionsEnd, "portal.change.failed.code", 0)
	b.Open(base + pathHome)
	confirm(`#sessions a[href*="mark-of-phone"]`, testPassword)
	state("one session", pathHome, "sessions.ended", 2)
	confirm(`#sessions a[href$="/sessions/end"]`, testPassword)
	state("all the others", pathHome, "sessions.others_ended", 1)
}
