package portal

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// The script keeps the key of a trusted browser: the sign-in form says that
// browsers are kept, and the pages a sign-in leads to name the key and until
// when it is kept (SPEC §39.2). Nothing else on the pages changes.
func TestTrustedBrowser_Pages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if page := e.get(pathSignIn).body; strings.Contains(page, "data-browser-days") {
		t.Error("the form of a core that keeps no browser")
	}
	e.set(func() { e.core.info.BrowserDays, e.now = 90, e.now.Add(infoTTL+1) })
	page := e.get(pathSignIn).body
	if !strings.Contains(page, `data-session-key="optional" data-browser-days="90" data-login-hash`) {
		t.Errorf("the sign-in form:\n%s", page)
	}
	e.signIn()
	if page := e.get(pathHome).body; strings.Contains(page, "data-browser-key") {
		t.Error("a key that goes with its session is named")
	}
	until := testNow.Add(90 * 24 * time.Hour)
	e.set(func() { e.core.trusted = &core.TrustedBrowser{Key: "thumb-print_1", Until: until} })
	want := fmt.Sprintf(`<div data-browser-key="thumb-print_1" data-browser-until="%d" data-browser-place="portal" hidden></div>`, until.UnixMilli())
	for _, path := range []string{pathHome, pathChange} {
		if page := e.get(path).body; strings.Count(page, want) != 1 {
			t.Errorf("%s lacks the key of the browser", path)
		}
	}
	for step, path := range map[string]string{core.StepSetPassword: pathNew, core.StepNotice: pathNoticeStep} {
		e.set(func() { e.core.step, e.core.notice = step, &core.Notice{Version: 1} })
		if page := e.get(path).body; !strings.Contains(page, want) {
			t.Errorf("%s lacks the key of the browser", path)
		}
	}
}
