package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web"
	"aldap/internal/webapi"
)

// TestSessionKey_SignInNeedsKey: a sign-in form without the key of the
// browser (no JavaScript, a browser that cannot keep the key) does not
// sign in and says why; a key the core refuses says the same (SPEC §33.7).
func TestSessionKey_SignInNeedsKey(t *testing.T) {
	t.Parallel()
	for name, key := range map[string][]string{
		"no key":    nil,
		"empty key": {""},
		"long key":  {strings.Repeat("k", maxSessionKeyLen+1)},
		"refused":   {"BGFub3RoZXIta2V5"},
	} {
		e := newEnv(t)
		e.get(pathSignIn)
		form := signInForm(testUser, testPassword, testCode)
		form["key"] = key
		r := e.post(pathSignIn, form)
		if r.Code != http.StatusBadRequest || e.cookies[cookieSession] != "" {
			t.Errorf("%s: %d, session %q", name, r.Code, e.cookies[cookieSession])
		}
		e.has(r, "signin.key_failed")
		e.hasNot(r, "signin.failed")
		calls := 0
		if name == "refused" {
			calls = 1
		}
		if n := e.core.called("login"); n != calls {
			t.Errorf("%s: %d calls of the core", name, n)
		}
		if strings.Contains(r.body, testPassword) {
			t.Errorf("%s: the page repeats the password", name)
		}
	}
}

// TestSessionKey_Pages: the sign-in form asks the script for the key and
// explains what happens without JavaScript; every page after sign-in
// carries the time of the next signature (SPEC §33.7).
func TestSessionKey_Pages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathSignIn)
	for _, want := range []string{`<form class="single-form" method="post" action="/sign-in" data-session-key data-browser-days="90">`, `<input type="hidden" name="key">`,
		`<noscript><div class="alert" role="alert">`, `<div class="alert" role="alert" data-key-error hidden>`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("sign-in page lacks %s", want)
		}
	}
	e.has(r, "signin.noscript", "signin.key_failed")
	e.signIn()
	for _, pg := range panelPages {
		r := e.get(pg.path)
		if !strings.Contains(r.body, `action="/sign-out" data-proof="`+strconv.Itoa(testProofIn)+`"`) {
			t.Errorf("%s: no time of the next signature", pg.path)
		}
	}
}

// scriptCall sends a call of the script as the browser does.
func (e *env) script(path string, body string) (resp, scriptAnswer) {
	e.t.Helper()
	r := e.send(http.MethodPost, path, "application/json", strings.NewReader(body))
	var a scriptAnswer
	if strings.HasPrefix(r.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal([]byte(r.body), &a); err != nil {
			e.t.Fatalf("%s: %v %q", path, err, r.body)
		}
	}
	return r, a
}

func jsonBody(fields map[string]string) string {
	b, _ := json.Marshal(fields)
	return string(b)
}

// TestSessionKey_ScriptCalls: the console passes the challenge and the
// signature between the script and the core and replaces the session
// cookie on success; it checks the session token, the type and the size
// of the body and leads an ended session to the sign-in page.
func TestSessionKey_ScriptCalls(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Without a session.
	r, a := e.script(pathChallenge, `{}`)
	if r.Code != http.StatusUnauthorized || a.Signin != "/sign-in?notice=ended" || e.core.called("challenge") != 0 {
		t.Fatalf("without a session: %d %+v", r.Code, a)
	}
	e.signIn()
	csrf := e.cookies[cookieCSRF]
	for name, tc := range map[string]struct {
		ct, body string
		status   int
	}{
		"form":          {"application/x-www-form-urlencoded", "csrf=" + url.QueryEscape(csrf), http.StatusUnsupportedMediaType},
		"no token":      {"application/json", `{}`, http.StatusForbidden},
		"wrong token":   {"application/json", jsonBody(map[string]string{"csrf": "x" + csrf[1:]}), http.StatusForbidden},
		"unknown field": {"application/json", jsonBody(map[string]string{"csrf": csrf, "session": "x"}), http.StatusForbidden},
		"huge":          {"application/json", jsonBody(map[string]string{"csrf": csrf, "action": strings.Repeat("a", maxScriptBody)}), http.StatusForbidden},
		"not JSON":      {"application/json", "csrf=" + csrf, http.StatusForbidden},
	} {
		r := e.send(http.MethodPost, pathChallenge, tc.ct, strings.NewReader(tc.body))
		if r.Code != tc.status {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if n := e.core.called("challenge"); n != 0 {
		t.Fatalf("refused calls reached the core %d times", n)
	}
	if r := e.get(pathChallenge); r.Code != http.StatusMethodNotAllowed && r.Code != http.StatusNotFound {
		t.Errorf("GET: %d", r.Code)
	}
	// A challenge.
	r, a = e.script(pathChallenge, jsonBody(map[string]string{"csrf": csrf}))
	if r.Code != http.StatusOK || a.Challenge != "challenge-1" || a.Key != "key-id" || a.ProofIn != 0 {
		t.Fatalf("challenge: %d %+v", r.Code, a)
	}
	for header, want := range map[string]string{"Cache-Control": "no-store", "Content-Security-Policy": web.ConsoleContentSecurityPolicy, "X-Content-Type-Options": "nosniff"} {
		if got := r.Header().Get(header); got != want {
			t.Errorf("%s = %q", header, got)
		}
	}
	// A signature the core does not take now leaves the cookie.
	r, _ = e.script(pathProof, jsonBody(map[string]string{"csrf": csrf, "challenge": "challenge-1", "signature": "signature-2"}))
	if r.Code != http.StatusConflict || e.cookies[cookieSession] != testSession {
		t.Fatalf("refused proof: %d, cookie %q", r.Code, e.cookies[cookieSession])
	}
	// The signature replaces the session cookie; the token stays.
	r, a = e.script(pathProof, jsonBody(map[string]string{"csrf": csrf, "challenge": "challenge-1", "signature": "signature-1"}))
	if r.Code != http.StatusOK || a.ProofIn != 150 || e.cookies[cookieSession] != testNewSession || e.cookies[cookieCSRF] != csrf {
		t.Fatalf("proof: %d %+v, cookies %v", r.Code, a, e.cookies)
	}
	if strings.Contains(r.body, testNewSession) {
		t.Error("the answer repeats the session identifier")
	}
	if !e.core.calledWith("proof challenge-1 signature-1") {
		t.Error("the core did not get the signature")
	}
}

// TestSessionKey_ScriptRefusals: an ended session clears the cookies and
// leads to the sign-in page; a core that does not answer is a wait.
func TestSessionKey_ScriptRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		status int
		signin bool
	}{
		"ended":       {coreError(http.StatusUnauthorized, "session_required"), http.StatusUnauthorized, true},
		"challenge":   {coreError(http.StatusForbidden, "challenge_invalid"), http.StatusConflict, false},
		"old cookie":  {coreError(http.StatusConflict, "old_cookie"), http.StatusConflict, false},
		"token":       {coreError(http.StatusForbidden, "csrf_failed"), http.StatusForbidden, false},
		"unavailable": {coreError(http.StatusServiceUnavailable, "unavailable"), http.StatusServiceUnavailable, false},
	} {
		e := newEnv(t)
		e.signIn()
		e.core.failWith("challenge", tc.err)
		r, a := e.script(pathChallenge, jsonBody(map[string]string{"csrf": e.cookies[cookieCSRF]}))
		if r.Code != tc.status || (a.Signin != "") != tc.signin {
			t.Errorf("%s: %d %+v", name, r.Code, a)
		}
		if _, ok := e.cookies[cookieSession]; ok == tc.signin {
			t.Errorf("%s: session cookie kept %v", name, ok)
		}
	}
}

// TestSessionKey_MessageOfTheScript: the script signs the message the core
// checks, apart from the message of an action (SPEC §33.7).
func TestSessionKey_MessageOfTheScript(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile(filepath.Join("..", "ui", "static", "aldap.js"))
	if err != nil {
		t.Fatal(err)
	}
	const written = `'aldap console proof\n' + challenge`
	if got := string(webapi.ProofMessage("c")); got != "aldap console proof\nc" {
		t.Fatalf("the core checks %q", got)
	}
	if !strings.Contains(string(script), written) {
		t.Errorf("the script does not sign %s", written)
	}
	if strings.HasPrefix(string(webapi.ActionMessage("c", "a", "d")), "aldap console proof\n") {
		t.Error("the message of an action reads as a proof")
	}
}
