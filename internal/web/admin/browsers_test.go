package admin

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// TESTING 362: the line under the sign-in form tells in both languages
// that the browser is kept, and for how long; it is there only while the
// core keeps browsers, and not for the emergency administrator, who is not
// recorded.
func TestTrustedBrowser_SignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, lang := range []string{"en", "uk"} {
		e.lang = langHeader[lang]
		note := e.textN("signin.browsers", 90)
		if page := e.get(pathSignIn).body; !strings.Contains(page, `<span class="hint" data-browsers-note>`+note+`</span>`) || !strings.Contains(page, `data-browser-days="90"`) {
			t.Errorf("%s: the sign-in page does not tell about the browsers", lang)
		}
		if page := e.get(pathSignIn + "?account=emergency").body; strings.Contains(page, "data-browsers-note") {
			t.Errorf("%s: the page of the emergency administrator tells about the browsers", lang)
		}
	}
	e = newEnv(t)
	e.core.browserDays = 0
	if page := e.get(pathSignIn).body; strings.Contains(page, "data-browser") {
		t.Error("the page tells about browsers nobody keeps")
	}
}

// Every page after sign-in names the key of a trusted browser, once.
func TestTrustedBrowser_Pages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	if page := e.get(pathHome).body; strings.Contains(page, "data-browser-key") {
		t.Error("a key that goes with its session is named")
	}
	until := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	e.core.trusted = &core.TrustedBrowser{Key: "thumb-print_1", Until: until}
	want := fmt.Sprintf(`data-browser-key="thumb-print_1" data-browser-until="%d"`, until.UnixMilli())
	for _, pg := range panelPages {
		if page := e.get(pg.path).body; strings.Count(page, want) != 1 {
			t.Errorf("%s: the key of the browser is not named once", pg.path)
		}
	}
}
