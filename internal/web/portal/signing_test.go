package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// sessionCookies returns the values of the session cookie an answer sets.
func sessionCookies(r resp) []string {
	var out []string
	for _, ck := range r.Result().Cookies() {
		if ck.Name == cookieSession {
			out = append(out, ck.Value)
		}
	}
	return out
}

// TestPage_ReplacesCookie: every page of a signed-in person gives the
// browser a new cookie, without any script, and the next page is asked for
// with it (SPEC §36.6, TESTING 358). The token of the forms does not
// change, so a form that is open already still works.
func TestPage_ReplacesCookie(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	seen := map[string]bool{e.cookies[cookieSession]: true}
	for _, page := range []string{pathHome, pathChange, pathHome, pathSignIn} {
		before := e.cookies[cookieSession]
		r := e.get(page)
		got := sessionCookies(r)
		if len(got) != 1 || seen[got[0]] || got[0] == "" {
			t.Fatalf("%s: session cookies %q", page, got)
		}
		seen[got[0]] = true
		if _, who := e.core.lastCall(); who.Session != before {
			t.Errorf("%s: the calls of one page use %q, want the cookie it came with", page, who.Session)
		}
		ck := r.Result().Cookies()[0]
		if !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.MaxAge != 0 {
			t.Errorf("%s: the new cookie is weaker: %+v", page, ck)
		}
	}
	if e.cookies[cookieCSRF] != testCSRF {
		t.Error("the token of the forms changed")
	}
	// The session ends: one answer never sets the cookie and clears it.
	e.core.failWith("account", core.ErrSession)
	r := e.get(pathHome)
	if got := sessionCookies(r); r.Code != http.StatusSeeOther || len(got) != 1 || got[0] != "" {
		t.Errorf("ended session: %d, session cookies %q", r.Code, got)
	}
}

// TestApps_Unsigned: without a signature of the browser no password of an
// application is made; the page says what to do and keeps no password in
// the form (SPEC §36.6, TESTING 359).
func TestApps_Unsigned(t *testing.T) {
	t.Parallel()
	for _, app := range []struct {
		profile string
		form    url.Values
	}{
		{"chat", url.Values{"profile": {"chat"}, "current": {testPassword}, "otp": {testCode}}},
		{"mail", url.Values{"profile": {"mail"}, "current": {testPassword}, "otp": {testCode},
			"new-password": {"Mail-staple-battery-5"}, "repeat-password": {"Mail-staple-battery-5"}}},
	} {
		form := func(challenge, signature string) url.Values {
			f := url.Values{"challenge": {challenge}, "signature": {signature}}
			for k, v := range app.form {
				f[k] = v
			}
			return f
		}
		e := newEnv(t)
		e.core.account.TOTP = true
		e.signIn()
		withApps(e)
		page := e.get(pathAppPasswordNew + "?profile=" + app.profile)
		for _, want := range []string{`data-page-sign="app_password" data-sign-digest="` + app.profile + `" data-sign-key="` + testKeyID + `"`,
			`name="challenge" value="` + testChallenge, `<input type="hidden" name="signature">`, `<div class="group" data-sign-error hidden>`, "<noscript>"} {
			if !strings.Contains(page.body, want) {
				t.Errorf("%s: the page has no %s", app.profile, want)
			}
		}
		webtest.CheckNoInline(t, app.profile, page.body)
		for _, tc := range []struct {
			name, challenge, signature, text string
		}{
			{"no signature", testChallenge + "900", "", "portal.sign.unsigned"},
			{"a challenge that is no longer valid", "another", testSigned, "portal.sign.stale"},
			{"a value that is too long", strings.Repeat("a", maxChallenge+1), testSigned, "portal.sign.stale"},
		} {
			r := e.act(pathAppPasswordNew, form(tc.challenge, tc.signature))
			if r.Code != http.StatusForbidden || appsCalled(e) != 0 {
				t.Fatalf("%s, %s: %d", app.profile, tc.name, r.Code)
			}
			if got := alert(r.body); got != e.text(tc.text) {
				t.Errorf("%s, %s: %q", app.profile, tc.name, got)
			}
			if strings.Contains(r.body, testPassword) || strings.Contains(r.body, "Mail-staple") {
				t.Errorf("%s, %s: the form repeats a password", app.profile, tc.name)
			}
			if !strings.Contains(r.body, `name="challenge" value="`+testChallenge) {
				t.Errorf("%s, %s: no new challenge to try again with", app.profile, tc.name)
			}
		}
		// The network changed, or the browser signed in without scripts:
		// what to do in place of the form, before anything is typed.
		for err, text := range map[error]string{core.ErrAddress: "portal.sign.address", core.ErrSessionKey: "portal.sign.nokey"} {
			e.core.failWith("challenge", err)
			for name, r := range map[string]resp{"page": e.get(pathAppPasswordNew + "?profile=" + app.profile), "form": e.act(pathAppPasswordNew, form("a", "b"))} {
				if r.Code != http.StatusForbidden || alert(r.body) != e.text(text) || strings.Contains(r.body, `type="password"`) || !strings.Contains(r.body, e.text("portal.sign.again")) {
					t.Errorf("%s, %v, %s: %d %q", app.profile, err, name, r.Code, alert(r.body))
				}
			}
			e.core.failWith("challenge", nil)
			e.core.set(func(f *fakeCore) { f.browserSigns = func(core.ActionProof) error { return err } })
			if r := e.actSigned(pathAppPasswordNew, form("", "")); r.Code != http.StatusForbidden || alert(r.body) != e.text(text) || strings.Contains(r.body, `type="password"`) {
				t.Errorf("%s, %v at the last moment: %d %q", app.profile, err, r.Code, alert(r.body))
			}
			e.core.set(func(f *fakeCore) { f.browserSigns = nil })
		}
		// A signature the key did not make ends the session.
		if r := e.act(pathAppPasswordNew, form(testChallenge+"901", "forged")); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" || e.cookies[cookieSession] != "" {
			t.Errorf("%s, a forged signature: %d %q", app.profile, r.Code, r.Header().Get("Location"))
		}
		if appsCalled(e) != 0 {
			t.Errorf("%s: a password was asked for: %v", app.profile, e.core.calls)
		}
	}
}

// TestSignIn_Key: the form carries the key of the browser to the core; the
// sign-in works without one.
func TestSignIn_Key(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if page := e.get(pathSignIn).body; !strings.Contains(page, `data-session-key="optional"`) || !strings.Contains(page, `<input type="hidden" name="key">`) {
		t.Fatal("the form has no place for the key")
	}
	e.signIn()
	if e.core.key != "" {
		t.Errorf("key %q", e.core.key)
	}
	e = newEnv(t)
	form := signInForm(testUser, testPassword)
	form.Set("key", "example-key")
	if r := e.post(pathSignIn, form); r.Code != http.StatusSeeOther || e.core.key != "example-key" {
		t.Errorf("with a key: %d, key %q", r.Code, e.core.key)
	}
	e = newEnv(t)
	e.core.failWith("login", core.ErrSessionKey)
	if r := e.post(pathSignIn, signInForm(testUser, testPassword)); r.Code != http.StatusBadRequest || alert(r.body) != e.text("error.form") {
		t.Errorf("a malformed key: %d %q", r.Code, alert(r.body))
	}
}
