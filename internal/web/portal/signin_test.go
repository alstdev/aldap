package portal

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// reTyped matches the user name a page writes back into its field.
var reTyped = regexp.MustCompile(`(name="username"[^>]*) value="[^"]*"`)

// untyped returns a page without the user name that was typed.
func untyped(body string) string { return reTyped.ReplaceAllString(body, "$1") }

func TestSignIn_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathSignIn)
	if r.Code != http.StatusOK || e.cookies[cookieForm] == "" {
		t.Fatalf("status %d, form token %q", r.Code, e.cookies[cookieForm])
	}
	e.has(r, "signin.title", "portal.sub", "signin.username.label", "portal.username.hint", "portal.password.label",
		"portal.signin.password.hint", "signin.submit", "portal.signin.first.question", "portal.signin.first.link")
	e.hasNot(r, "portal.signin.transition", "portal.signin.failed", "portal.down")
	for _, want := range []string{"<title>Sign in · Example Org</title>", `<span class="org">Example Org</span>`,
		`action="/sign-in"`, `autocomplete="current-password"`, `href="/set-password"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(r.body, `value="`+testUser) {
		t.Error("the page names an account before anything was typed")
	}
}

func TestSignIn_Transition(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.info.Transition = true
	e.has(e.get(pathSignIn), "portal.signin.transition")
}

func TestSignIn_Success(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.post(pathSignIn, signInForm("  "+testUser+" ", testPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Fatalf("%d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
	}
	if e.cookies[cookieSession] != testSession || e.cookies[cookieCSRF] != testCSRF {
		t.Errorf("cookies %v", e.cookies)
	}
	call, who := e.core.lastCall()
	if call != "login "+testUser || who.Session != "" || who.Addr.String() != "203.0.113.7" || who.Agent != "test-browser" {
		t.Errorf("call %q by %+v", call, who)
	}
	if r := e.get(pathHome); r.Code != http.StatusOK {
		t.Errorf("account page: %d", r.Code)
	}
}

// TestSignIn_RefusalsLookTheSame: a wrong password, an unknown account,
// an empty or oversized value and a refusal of the core with another
// code give the same page (SPEC §22.2, TESTING scenario 94).
func TestSignIn_RefusalsLookTheSame(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", maxPassword+1)
	cases := []struct {
		name               string
		username, password string
		fail               error
		calls              int
	}{
		{"wrong password", testUser, "Wrong-Password-000", nil, 1},
		{"unknown account", "nobody", testPassword, nil, 1},
		{"empty password", testUser, "", nil, 0},
		{"empty name", "", testPassword, nil, 0},
		{"oversized password", testUser, long, nil, 0},
		{"oversized name", strings.Repeat("u", maxName+1), testPassword, nil, 0},
		{"refused as invalid", testUser, testPassword, coreError(http.StatusBadRequest, "invalid_request"), 1},
		{"no access", testUser, testPassword, coreError(http.StatusUnauthorized, "invalid_credentials"), 1},
	}
	var first string
	for _, tc := range cases {
		e := newEnv(t)
		e.core.failWith("login", tc.fail)
		r := e.post(pathSignIn, signInForm(tc.username, tc.password))
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d", tc.name, r.Code)
		}
		if got := e.core.called("login"); got != tc.calls {
			t.Errorf("%s: %d calls of the core", tc.name, got)
		}
		if e.cookies[cookieSession] != "" {
			t.Errorf("%s: a session was set", tc.name)
		}
		if alert(r.body) == "" || strings.Contains(r.body, tc.password) && tc.password != "" {
			t.Errorf("%s: alert %q, or the password is in the page", tc.name, alert(r.body))
		}
		// The form token differs between browsers: every env has its own.
		page := strings.ReplaceAll(untyped(r.body), e.cookies[cookieForm], "")
		if first == "" {
			first = page
			e.has(r, "portal.signin.failed")
		} else if page != first {
			t.Errorf("%s: the page differs from the page of a wrong password", tc.name)
		}
	}
}

func TestSignIn_KeepsTheName(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.post(pathSignIn, signInForm(`j"smith<`, "Wrong-Password-000"))
	if !strings.Contains(r.body, `value="j&#34;smith&lt;"`) {
		t.Errorf("the typed name is not written back, or not escaped:\n%s", r.body)
	}
}

func TestSignIn_FormToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathSignIn)
	for _, token := range []string{"", "wrong", testCSRF} {
		f := signInForm(testUser, testPassword)
		f.Set("csrf", token)
		r := e.do(http.MethodPost, pathSignIn, f)
		if r.Code != http.StatusForbidden {
			t.Fatalf("token %q: status %d", token, r.Code)
		}
		e.has(r, "error.form")
	}
	if n := e.core.called("login"); n != 0 {
		t.Errorf("the core was asked %d times", n)
	}
}

func TestSignIn_CoreStates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		key  string
	}{
		{"busy", coreError(http.StatusServiceUnavailable, "busy"), "signin.busy"},
		{"unavailable", core.ErrUnavailable, "portal.down"},
		{"store locked", coreError(http.StatusServiceUnavailable, "store_locked"), "portal.down"},
		{"internal", coreError(http.StatusInternalServerError, "internal"), "portal.down"},
	}
	for _, tc := range cases {
		e := newEnv(t)
		e.core.failWith("login", tc.err)
		r := e.post(pathSignIn, signInForm(testUser, testPassword))
		if r.Code != http.StatusServiceUnavailable || e.cookies[cookieSession] != "" {
			t.Fatalf("%s: status %d", tc.name, r.Code)
		}
		e.has(r, tc.key)
		e.hasNot(r, "portal.signin.failed")
	}
}

// TestSignIn_WithoutCore: while the core does not describe the user page
// (it is down, or runs in the proxy mode) the page says so and offers no
// form.
func TestSignIn_WithoutCore(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.err = core.ErrUnavailable })
	r := e.get(pathSignIn)
	if r.Code != http.StatusOK || strings.Contains(r.body, "<form class=\"single-form\"") {
		t.Fatalf("status %d, or a form is shown", r.Code)
	}
	e.has(r, "portal.down", "signin.title")
	if r := e.do(http.MethodPost, pathSignIn, signInForm(testUser, testPassword)); r.Code != http.StatusServiceUnavailable {
		t.Errorf("form: status %d", r.Code)
	}
	if n := e.core.called("login"); n != 0 {
		t.Errorf("login was called %d times", n)
	}
	// The page comes back when the core does.
	e.core.set(func(f *fakeCore) { f.err = nil })
	if r := e.get(pathSignIn); !strings.Contains(r.body, `action="/sign-in"`) {
		t.Error("the form did not come back")
	}
}

func TestSignIn_Notices(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for notice, key := range map[string]string{"out": "signin.notice.out", "ended": "signin.notice.ended", "saved": "portal.signin.saved"} {
		e.has(e.get(pathSignIn+"?notice="+notice), key)
	}
	r := e.get(pathSignIn + "?notice=%3Cb%3Eother")
	e.hasNot(r, "signin.notice.out", "signin.notice.ended", "portal.signin.saved")
	if strings.Contains(r.body, "other") {
		t.Error("the page shows a text of the address")
	}
}

func TestSignIn_SignedInGoesOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	if r := e.get(pathSignIn); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("signed in: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.core.set(func(f *fakeCore) { f.step = core.StepSetPassword })
	if r := e.get(pathSignIn); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNew {
		t.Errorf("waiting for a password: %d %q", r.Code, r.Header().Get("Location"))
	}
	// A session the core no longer has is forgotten.
	e.core.set(func(f *fakeCore) { f.signedIn = false })
	if r := e.get(pathSignIn); r.Code != http.StatusOK || e.cookies[cookieSession] != "" {
		t.Errorf("stale session: %d, cookie %q", r.Code, e.cookies[cookieSession])
	}
}

// TestSignIn_CodeStep: an account with a connected authenticator app
// gets no session from the first step alone.
func TestSignIn_CodeStep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.step = core.StepTOTP })
	r := e.post(pathSignIn, signInForm(testUser, testPassword))
	if r.Code != http.StatusServiceUnavailable || e.cookies[cookieSession] != "" {
		t.Fatalf("status %d, cookie %q", r.Code, e.cookies[cookieSession])
	}
	call, who := e.core.lastCall()
	if call != "logout" || who.Session != testSession {
		t.Errorf("the half-open session was not ended: %q", call)
	}
	if e.core.signedIn {
		t.Error("the session lives on in the core")
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	if r := e.act(pathSignOut, map[string][]string{"csrf": {"wrong"}}); r.Code != http.StatusForbidden || e.cookies[cookieSession] == "" {
		t.Fatalf("wrong token: %d", r.Code)
	}
	r := e.act(pathSignOut, nil)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=out" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	if e.cookies[cookieSession] != "" || e.cookies[cookieCSRF] != "" || e.core.signedIn {
		t.Errorf("the session lives on: %v", e.cookies)
	}
	if r := e.act(pathSignOut, nil); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Errorf("without a session: %d %q", r.Code, r.Header().Get("Location"))
	}
	// The browser forgets the session even when the core does not answer.
	e.signIn()
	e.core.failWith("logout", core.ErrUnavailable)
	if r := e.act(pathSignOut, nil); r.Code != http.StatusSeeOther || e.cookies[cookieSession] != "" {
		t.Errorf("core down: %d, cookie %q", r.Code, e.cookies[cookieSession])
	}
}
