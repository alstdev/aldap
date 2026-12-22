package portal

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

func TestAccount_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "portal.account.title", "portal.account.access.title", "portal.account.access.active", "portal.password.label",
		"portal.account.app.title", "portal.account.app.none", "top.signout")
	e.hasNot(r, "portal.account.app.on")
	for _, want := range []string{`<span class="mono muted">` + testUser + `</span>`, "Changed 12 days ago", `action="/sign-out"`,
		`name="csrf" value="` + testCSRF + `"`, "<title>Your account · Example Org</title>"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(r.body, "Access ends on") {
		t.Error("an account without an end date shows one")
	}
	call, who := e.core.lastCall()
	if who.Session != testSession || who.CSRF != testCSRF {
		t.Errorf("call %q without the session: %+v", call, who)
	}
}

func TestAccount_States(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	until := time.Date(2027, 1, 9, 0, 0, 0, 0, time.UTC)
	e.core.account = core.PortalAccount{Account: testUser, Access: "active", Expires: &until, TOTP: true}
	e.signIn()
	r := e.get(pathHome)
	e.has(r, "portal.account.app.on")
	e.hasNot(r, "portal.account.app.none")
	if !strings.Contains(r.body, "Access ends on 9 Jan 2027") || strings.Contains(r.body, "Changed ") {
		t.Errorf("the dates of the account:\n%s", r.body)
	}
}

func TestAccount_Sessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if r := e.get(pathHome); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Fatalf("without a session: %d %q", r.Code, r.Header().Get("Location"))
	}
	if n := e.core.called("session") + e.core.called("account"); n != 0 {
		t.Errorf("the core was asked %d times", n)
	}
	e.signIn()
	for name, tc := range map[string]struct {
		err    error
		status int
		key    string
	}{
		"core down":    {core.ErrUnavailable, http.StatusServiceUnavailable, "error.down.title"},
		"store locked": {coreError(http.StatusServiceUnavailable, "store_locked"), http.StatusServiceUnavailable, "portal.down"},
		"failing":      {coreError(http.StatusInternalServerError, "internal"), http.StatusServiceUnavailable, "error.down.title"},
		"unexpected":   {errors.New("unexpected answer"), http.StatusInternalServerError, "error.failed.title"},
		"not found":    {coreError(http.StatusNotFound, "not_found"), http.StatusNotFound, "error.notfound.title"},
		"token":        {coreError(http.StatusForbidden, "csrf_failed"), http.StatusForbidden, "error.refused.title"},
	} {
		e.core.failWith("account", tc.err)
		r := e.get(pathHome)
		if r.Code != tc.status {
			t.Errorf("%s: status %d", name, r.Code)
		}
		e.has(r, tc.key, "portal.error.account")
		if strings.Contains(r.body, "never shown") {
			t.Errorf("%s: the page shows a text of the core", name)
		}
	}
	e.core.failWith("account", nil)
	// The session ended in the core: the browser forgets it.
	e.core.set(func(f *fakeCore) { f.signedIn = false })
	r := e.get(pathHome)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" || e.cookies[cookieSession] != "" {
		t.Errorf("ended session: %d %q, cookie %q", r.Code, r.Header().Get("Location"), e.cookies[cookieSession])
	}
}
