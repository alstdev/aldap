package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

func signInForm(username, password, code string) url.Values {
	return url.Values{"account": {core.KindDirectory}, "username": {username}, "password": {password}, "otp": {code}, "key": {testBrowserKey}}
}

func coreError(status int, code string) error {
	return &core.Error{Status: status, Code: code, Message: "text of the core, never shown"}
}

func TestSignIn_Success(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathSignIn)
	r := e.post(pathSignIn, signInForm("  "+testUser+" ", testPassword, " "+testCode+" "))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome || r.body != "" {
		t.Fatalf("%d %q %q", r.Code, r.Header().Get("Location"), r.body)
	}
	set := map[string]*http.Cookie{}
	for _, ck := range r.Result().Cookies() {
		set[ck.Name] = ck
	}
	for name, value := range map[string]string{cookieSession: testSession, cookieCSRF: testCSRF} {
		ck := set[name]
		if ck == nil || ck.Value != value || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" || ck.Domain != "" || ck.MaxAge != 0 {
			t.Errorf("cookie %s: %+v", name, ck)
		}
	}
	call, who := e.core.lastCall()
	if call != "login directory "+testUser {
		t.Fatalf("call %q", call)
	}
	if who.Addr.String() != "203.0.113.7" || who.Agent != "test-browser" || who.Session != "" || who.CSRF != "" {
		t.Fatalf("caller %+v", who)
	}
	// The panel opens, and the sign-in page now leads to it.
	if r := e.get(pathHome); r.Code != http.StatusOK {
		t.Fatalf("overview: %d", r.Code)
	}
	if r := e.get(pathSignIn); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Fatalf("sign-in page of a signed-in browser: %d", r.Code)
	}
}

// TestSignIn_RefusalsLookTheSame: whatever is wrong, the answer is the
// same page with the same text (SPEC §21.2).
func TestSignIn_RefusalsLookTheSame(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		form  url.Values
		calls int
	}{
		{"wrong password", signInForm(testUser, "another password 1", testCode), 1},
		{"wrong code", signInForm(testUser, testPassword, "000000"), 1},
		{"no password", signInForm(testUser, "", testCode), 0},
		{"no code", signInForm(testUser, testPassword, ""), 0},
		{"code of spaces", signInForm(testUser, testPassword, "   "), 0},
		{"unknown kind", url.Values{"account": {"root"}, "username": {testUser}, "password": {testPassword}, "otp": {testCode}}, 0},
	}
	var first string
	for _, tc := range cases {
		e := newEnv(t)
		e.get(pathSignIn)
		token := e.cookies[cookieForm]
		r := e.post(pathSignIn, tc.form)
		if r.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", tc.name, r.Code)
		}
		if n := e.core.called("login"); n != tc.calls {
			t.Errorf("%s: %d calls of the core", tc.name, n)
		}
		if e.cookies[cookieSession] != "" || len(r.Result().Cookies()) != 0 {
			t.Errorf("%s: cookies were set: %v", tc.name, r.Result().Cookies())
		}
		e.has(r, "signin.failed")
		for _, secret := range []string{testPassword, "another password 1", testCode, "000000"} {
			if strings.Contains(r.body, secret) {
				t.Errorf("%s: the page repeats %q", tc.name, secret)
			}
		}
		webtest.CheckNoInline(t, tc.name, r.body)
		body := strings.ReplaceAll(r.body, token, "TOKEN")
		if first == "" {
			first = body
		} else if body != first {
			t.Errorf("%s: the page differs from the page of another refusal", tc.name)
		}
	}
	// An unknown name and no name differ from the cases above only by the
	// name the form shows again.
	for _, name := range []string{"nobody", ""} {
		e := newEnv(t)
		e.get(pathSignIn)
		r := e.post(pathSignIn, signInForm(name, testPassword, testCode))
		body := strings.ReplaceAll(r.body, e.cookies[cookieForm], "TOKEN")
		if r.Code != http.StatusUnauthorized || strings.ReplaceAll(body, `value="`+name+`"`, `value="`+testUser+`"`) != first {
			t.Errorf("name %q: status %d or another page", name, r.Code)
		}
	}
}

func TestSignIn_FormToken(t *testing.T) {
	t.Parallel()
	for name, token := range map[string][]string{
		"no token":      {},
		"empty token":   {""},
		"foreign token": {strings.Repeat("A", 43)},
	} {
		e := newEnv(t)
		e.get(pathSignIn)
		form := signInForm(testUser, testPassword, testCode)
		form["csrf"] = token
		r := e.do(http.MethodPost, pathSignIn, form)
		if r.Code != http.StatusForbidden || e.core.called("login") != 0 || e.cookies[cookieSession] != "" {
			t.Errorf("%s: %d, %d calls", name, r.Code, e.core.called("login"))
		}
		e.has(r, "error.form")
		// The name stays in the form; the password does not.
		if !strings.Contains(r.body, `value="`+testUser+`"`) || strings.Contains(r.body, testPassword) {
			t.Errorf("%s: the form lost the name or repeats the password", name)
		}
	}
	// A browser without the cookie of the form (the first request is the form).
	e := newEnv(t)
	form := signInForm(testUser, testPassword, testCode)
	form.Set("csrf", strings.Repeat("A", 43))
	if r := e.do(http.MethodPost, pathSignIn, form); r.Code != http.StatusForbidden || e.core.called("login") != 0 {
		t.Errorf("no cookie: %d", r.Code)
	}
}

func TestSignIn_CoreStates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want int
		key  string
	}{
		{"busy", coreError(503, "busy"), http.StatusServiceUnavailable, "signin.busy"},
		{"core down", core.ErrUnavailable, http.StatusServiceUnavailable, "error.unavailable"},
		{"token refused", coreError(401, "unauthorized"), http.StatusServiceUnavailable, "error.unavailable"},
		{"store locked", coreError(503, "store_locked"), http.StatusServiceUnavailable, "error.unavailable"},
		{"bad request", coreError(400, "bad_request"), http.StatusUnauthorized, "signin.failed"},
	}
	for _, tc := range cases {
		e := newEnv(t)
		e.get(pathSignIn)
		e.core.failWith("login", tc.err)
		r := e.post(pathSignIn, signInForm(testUser, testPassword, testCode))
		if r.Code != tc.want || e.cookies[cookieSession] != "" {
			t.Errorf("%s: %d", tc.name, r.Code)
		}
		e.has(r, tc.key)
		if strings.Contains(r.body, "text of the core") {
			t.Errorf("%s: the page shows the text of the core", tc.name)
		}
	}
}

func TestSignIn_Kinds(t *testing.T) {
	t.Parallel()
	// Both kinds: a choice, the directory account first.
	e := newEnv(t)
	r := e.get(pathSignIn)
	e.has(r, "signin.kind.directory", "signin.kind.emergency", "signin.password.label.console", "signin.password.hint.console", "signin.first.question_console", "signin.first.link_console")
	if !strings.Contains(r.body, `href="/sign-in?account=emergency"`) || !strings.Contains(r.body, `name="account" value="directory"`) {
		t.Error("the choice of the account kind is not on the page")
	}
	r = e.get(pathSignIn + "?account=emergency")
	e.has(r, "signin.password.label.emergency", "signin.username.hint.emergency")
	e.hasNot(r, "signin.first.link_console", "signin.password.label.console")
	if !strings.Contains(r.body, `name="account" value="emergency"`) || !strings.Contains(r.body, `name="back" value="/sign-in?account=emergency"`) {
		t.Error("the form of the emergency administrator")
	}
	// An unknown kind in the address is the first kind.
	if r := e.get(pathSignIn + "?account=%3Cscript%3E"); !strings.Contains(r.body, `name="account" value="directory"`) || strings.Contains(r.body, "<script>") {
		t.Error("an unknown kind")
	}

	// One kind: no choice.
	e = newEnv(t)
	e.core.kinds = []string{core.KindEmergency}
	r = e.get(pathSignIn)
	e.hasNot(r, "signin.kind.directory", "signin.account", "signin.first.link_console")
	e.has(r, "signin.password.label.emergency")
	if r := e.get(pathSignIn + "?account=directory"); !strings.Contains(r.body, `name="account" value="emergency"`) {
		t.Error("a kind that cannot sign in was offered")
	}
	// A form for a kind that cannot sign in is refused without a call.
	if r := e.post(pathSignIn, signInForm(testUser, testPassword, testCode)); r.Code != http.StatusUnauthorized || e.core.called("login") != 0 {
		t.Errorf("form of another kind: %d", r.Code)
	}

	// Proxy mode: the work password.
	e = newEnv(t)
	e.core.mode = core.ModeProxy
	r = e.get(pathSignIn)
	e.has(r, "signin.password.label.directory", "signin.password.hint.directory", "signin.first.question", "signin.first.link")
	e.hasNot(r, "signin.password.label.console", "signin.first.link_console")

	// Nobody can sign in: the page says so and has no form.
	e = newEnv(t)
	e.core.kinds = nil
	r = e.get(pathSignIn)
	e.has(r, "signin.none")
	if strings.Contains(r.body, `name="password"`) {
		t.Error("a form nobody can use")
	}
	if r := e.post(pathSignIn, signInForm(testUser, testPassword, testCode)); r.Code != http.StatusServiceUnavailable || e.core.called("login") != 0 {
		t.Errorf("form when nobody can sign in: %d", r.Code)
	}

	// The core is down: the page opens and says so.
	e = newEnv(t)
	e.core.err = core.ErrUnavailable
	r = e.get(pathSignIn)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "error.unavailable")
	if strings.Contains(r.body, `name="password"`) {
		t.Error("a form while the core is down")
	}
}

func TestSignIn_Notices(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for notice, key := range noticeKeys {
		e.has(e.get(pathSignIn+"?notice="+notice), key)
	}
	r := e.get(pathSignIn + "?notice=%3Cb%3Ehello")
	e.hasNot(r, "signin.notice.out", "signin.notice.ended", "signin.notice.connected")
	if strings.Contains(r.body, "hello") {
		t.Error("the page repeats a value of the address")
	}
}

func TestSignIn_Limits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathSignIn)
	// A name longer than any account is not sent to the core.
	r := e.post(pathSignIn, signInForm(strings.Repeat("a", 257), testPassword, testCode))
	if r.Code != http.StatusUnauthorized || e.core.called("login") != 0 || strings.Contains(r.body, strings.Repeat("a", 257)) {
		t.Errorf("long name: %d", r.Code)
	}
	// A body over the limit gets the page of the refusal.
	r = e.post(pathSignIn, signInForm(testUser, strings.Repeat("p", 70<<10), testCode))
	if r.Code != http.StatusRequestEntityTooLarge || e.core.called("login") != 0 {
		t.Errorf("large body: %d", r.Code)
	}
	e.has(r, "error.toolarge.title")
}

func TestSignIn_StaleSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.set(func(f *fakeCore) { f.signedIn = false })
	// The sign-in page opens and the browser forgets the session.
	r := e.get(pathSignIn)
	if r.Code != http.StatusOK || e.cookies[cookieSession] != "" || e.cookies[cookieCSRF] != "" {
		t.Fatalf("%d, cookies %v", r.Code, e.cookies)
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	// Without the token of the session, or with the token of the forms.
	for name, form := range map[string]url.Values{
		"no token":   {"csrf": {""}},
		"form token": {"csrf": {e.cookies[cookieForm]}},
		"other":      {"csrf": {strings.Repeat("B", len(testCSRF))}},
	} {
		if r := e.do(http.MethodPost, pathSignOut, form); r.Code != http.StatusForbidden || e.core.called("logout") != 0 || e.cookies[cookieSession] == "" {
			t.Fatalf("%s: %d", name, r.Code)
		}
	}
	// A link cannot sign out.
	if r := e.get(pathSignOut); r.Code != http.StatusNotFound || e.core.called("logout") != 0 {
		t.Fatalf("GET: %d", r.Code)
	}
	r := e.do(http.MethodPost, pathSignOut, url.Values{"csrf": {testCSRF}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=out" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	if e.cookies[cookieSession] != "" || e.cookies[cookieCSRF] != "" {
		t.Fatalf("cookies stay: %v", e.cookies)
	}
	if call, who := e.core.lastCall(); call != "logout" || who.Session != testSession || who.CSRF != testCSRF {
		t.Fatalf("call %q %+v", call, who)
	}
	// Back in the browser: the panel does not open.
	if r := e.get(pathHome); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Fatalf("after sign-out: %d", r.Code)
	}
	// A second sign-out (double click, another tab) leads to the sign-in page.
	if r := e.do(http.MethodPost, pathSignOut, url.Values{"csrf": {testCSRF}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Fatalf("second sign-out: %d", r.Code)
	}
}

// TestSignOut_CoreDown: the browser forgets the session even when the
// core cannot confirm.
func TestSignOut_CoreDown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.failWith("logout", core.ErrUnavailable)
	r := e.do(http.MethodPost, pathSignOut, url.Values{"csrf": {testCSRF}})
	if r.Code != http.StatusSeeOther || e.cookies[cookieSession] != "" {
		t.Fatalf("%d %v", r.Code, e.cookies)
	}
	if !strings.Contains(e.logs.String(), "sign-out not confirmed") {
		t.Error("the failure is not logged")
	}
}
