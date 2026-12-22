package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// directoryEnv returns a browser of a page whose people sign in with the
// password of the directory and a 2FA code (SPEC §35.4); own marks a core
// where some people also have own passwords, totp an account with a
// connected app.
func directoryEnv(t *testing.T, own, totp bool) *env {
	t.Helper()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) {
		f.info.DirectoryCode, f.info.OwnPasswords = true, own
		f.account.DirectoryPassword, f.account.TOTP = true, totp
	})
	return e
}

func codeForm(username, password, code string) url.Values {
	f := signInForm(username, password)
	f.Set("otp", code)
	return f
}

// TestOneScreen_Page: the name, the password and the code are on one
// screen, and each kind of page tells when the code stays empty and
// where to connect an app.
func TestOneScreen_Page(t *testing.T) {
	t.Parallel()
	const field = `name="otp" type="text" placeholder=" " inputmode="numeric" autocomplete="one-time-code"`
	for _, tc := range []struct {
		name           string
		own, window    bool
		required       bool
		has, hasNot    []string
		setPasswordURL bool
	}{
		{name: "own passwords too", own: true, has: []string{"portal.signin.password.either", "portal.signin.code.optional", "portal.signin.first.link"},
			hasNot: []string{"portal.signin.password.hint", "portal.signin.code.window"}, setPasswordURL: true},
		{name: "the directory only", required: true, has: []string{"portal.applink.password.hint", "signin.otp.hint"},
			hasNot: []string{"portal.signin.first.question", "portal.signin.code.optional", "portal.signin.code.window"}},
		{name: "the directory only, in the window", window: true, has: []string{"portal.applink.password.hint", "portal.signin.code.window"},
			hasNot: []string{"portal.signin.first.question", "portal.signin.code.optional"}},
	} {
		for _, lang := range []string{"en", "uk"} {
			t.Run(tc.name+"/"+lang, func(t *testing.T) {
				t.Parallel()
				e := directoryEnv(t, tc.own, true)
				e.lang = lang
				e.core.set(func(f *fakeCore) { f.info.SelfEnroll = tc.window })
				r := e.get(pathSignIn)
				if r.Code != http.StatusOK || !strings.Contains(r.body, field) {
					t.Fatalf("status %d, or no field of the code\n%s", r.Code, r.body)
				}
				e.has(r, "signin.otp.label", "portal.signin.app.question", "portal.signin.app.link")
				e.has(r, tc.has...)
				e.hasNot(r, tc.hasNot...)
				if got := strings.Contains(r.body, `aria-describedby="c-hint" required`); got != tc.required {
					t.Errorf("the code is required: %v, want %v", got, tc.required)
				}
				if !strings.Contains(r.body, `href="/connect-app"`) || strings.Contains(r.body, `href="/set-password"`) != tc.setPasswordURL {
					t.Error("the links under the form")
				}
			})
		}
	}
}

// TestOneScreen_SignIn: the form sends the code with the password; every
// refusal is one page that names all three fields and repeats neither the
// password nor the code; the account opens without a second step.
func TestOneScreen_SignIn(t *testing.T) {
	t.Parallel()
	e := directoryEnv(t, false, true)
	var first string
	for name, f := range map[string]url.Values{
		"wrong code":     codeForm(testUser, testPassword, "654321"),
		"no code":        codeForm(testUser, testPassword, ""),
		"wrong password": codeForm(testUser, "Wrong-Password-000", testCode),
		"unknown name":   codeForm(testUser+"x", testPassword, testCode),
	} {
		r := e.post(pathSignIn, f)
		if r.Code != http.StatusUnauthorized || e.cookies[cookieSession] != "" {
			t.Fatalf("%s: %d", name, r.Code)
		}
		e.has(r, "portal.signin.failed_code")
		for _, secret := range []string{testPassword, "Wrong-Password-000", "654321", testCode} {
			if strings.Contains(r.body, secret) {
				t.Errorf("%s: the page holds %q", name, secret)
			}
		}
		if first == "" {
			first = alert(r.body)
		} else if alert(r.body) != first {
			t.Errorf("%s: %q, want %q", name, alert(r.body), first)
		}
	}
	// What is not a code is told at once and asks the core nothing.
	calls := e.core.called("login")
	for _, code := range []string{"12345", "1234567", "abcdef"} {
		r := e.post(pathSignIn, codeForm(testUser, testPassword, code))
		if r.Code != http.StatusBadRequest {
			t.Fatalf("code %q: %d", code, r.Code)
		}
		e.has(r, "portal.signin.code.format")
	}
	if n := e.core.called("login"); n != calls {
		t.Errorf("a malformed code reached the core %d times", n-calls)
	}
	r := e.post(pathSignIn, codeForm(testUser, testPassword, " "+testCode+" "))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome || e.core.code != testCode {
		t.Fatalf("%d %q, code %q", r.Code, r.Header().Get("Location"), e.core.code)
	}
}

// TestOneScreen_TwoSteps: elsewhere the form has no field of the code and
// never sends one.
func TestOneScreen_TwoSteps(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.account.TOTP = true })
	if r := e.get(pathSignIn); strings.Contains(r.body, `name="otp"`) || strings.Contains(r.body, `href="/connect-app"`) {
		t.Error("the page asks for a code")
	}
	r := e.post(pathSignIn, codeForm(testUser, testPassword, testCode))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathCode || e.core.code != "" {
		t.Errorf("%d %q, code %q", r.Code, r.Header().Get("Location"), e.core.code)
	}
}

// TestDirectorySession_Pages: a session of the password of the directory
// shows its 2FA and nothing of own passwords, and their pages do not
// exist for it.
func TestDirectorySession_Pages(t *testing.T) {
	t.Parallel()
	e := directoryEnv(t, true, true)
	e.post(pathSignIn, codeForm(testUser, testPassword, testCode))
	r := e.get(pathHome)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.account.app.on")
	e.hasNot(r, "portal.account.password.change", "portal.account.app.connect")
	if strings.Contains(r.body, `href="/password"`) {
		t.Error("the page leads to the change of a password")
	}
	for _, target := range []string{pathChange, pathNew, pathApp, pathCode, pathAppPasswordNew + "?profile=chat"} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", target, r.Code)
		}
	}
	calls := len(e.core.calls)
	for _, target := range []string{pathChange, pathNew, pathApp, pathAppConfirm, pathAppPasswordNew} {
		if r := e.act(target, nil); r.Code != http.StatusNotFound {
			t.Errorf("POST %s: %d", target, r.Code)
		}
	}
	for _, c := range e.core.calls[calls:] {
		if c != "session" && c != "info" {
			t.Errorf("a refused page asked the core for %q", c)
		}
	}
	if r := e.act(pathSignOut, nil); r.Code != http.StatusSeeOther || e.cookies[cookieSession] != "" {
		t.Errorf("sign-out: %d", r.Code)
	}
}

// TestDirectoryOnly_NoPasswordLinks: where nobody has an own password the
// pages of a password link do not exist, and the core is not asked.
func TestDirectoryOnly_NoPasswordLinks(t *testing.T) {
	t.Parallel()
	e := directoryEnv(t, false, true)
	if r := e.get(pathLink); r.Code != http.StatusNotFound {
		t.Errorf("GET: %d", r.Code)
	}
	for target, f := range map[string]url.Values{pathLink: linkForm(testUser, testLink), pathLinkNew: linkPasswordForm(testUser, testLink, newPassword), pathLinkNotice: linkForm(testUser, testLink)} {
		if r := e.post(target, f); r.Code != http.StatusNotFound {
			t.Errorf("POST %s: %d", target, r.Code)
		}
	}
	for _, name := range []string{"link-check", "link-password", "link-notice"} {
		if e.core.called(name) != 0 {
			t.Errorf("%s was asked", name)
		}
	}
	if r := e.get(pathAppLink); r.Code != http.StatusOK {
		t.Errorf("the link for connecting 2FA: %d", r.Code)
	}
}

// TestWindow_Connect: a sign-in without a code in the window leads to the
// connection of an app and to nothing else; after the first code the
// person signs in again, with a code.
func TestWindow_Connect(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			t.Parallel()
			e := directoryEnv(t, false, false)
			e.lang = lang
			e.core.set(func(f *fakeCore) { f.info.SelfEnroll = true })
			r := e.post(pathSignIn, codeForm(testUser, testPassword, ""))
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathApp {
				t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
			}
			for _, target := range []string{pathHome, pathChange, pathNew, pathSignIn} {
				if r := e.get(target); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathApp {
					t.Errorf("%s before the app: %d %q", target, r.Code, r.Header().Get("Location"))
				}
			}
			r = e.get(pathApp)
			e.has(r, "portal.app.title", "portal.app.first", "portal.account.app.connect", "portal.code.another")
			e.hasNot(r, "portal.app.step1", "portal.password.label")
			if r.Code != http.StatusOK || strings.Contains(r.body, "JBSW") || e.core.called("first-start") != 0 {
				t.Fatalf("the first page: %d, or a secret was made", r.Code)
			}
			r = e.act(pathApp, nil)
			e.has(r, "portal.app.step1", "portal.app.step2", "portal.applink.step3", "portal.app.once", "portal.code.another")
			e.hasNot(r, "portal.app.step3", "portal.password.label", "portal.back")
			if r.Code != http.StatusOK || !strings.Contains(r.body, `class="qr"`) || strings.Contains(r.body, `name="password"`) {
				t.Fatalf("the page of the secret: %d", r.Code)
			}
			for _, code := range []string{"", "654321"} {
				r = e.act(pathAppConfirm, otpForm(code))
				e.has(r, "portal.app.failed.code", "portal.app.again")
				if r.Code != http.StatusUnauthorized || strings.Contains(r.body, "JBSW") || strings.Contains(r.body, "654321") {
					t.Fatalf("code %q: %d", code, r.Code)
				}
			}
			r = e.act(pathAppConfirm, otpForm(testCode))
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=app-connected" || e.cookies[cookieSession] != "" {
				t.Fatalf("a right code: %d %q", r.Code, r.Header().Get("Location"))
			}
			e.has(e.get(pathSignIn+"?notice=app-connected"), "portal.applink.connected")
			if e.core.called("totp-start")+e.core.called("totp-confirm") != 0 {
				t.Error("the step used the calls of a signed-in session")
			}
			r = e.post(pathSignIn, codeForm(testUser, testPassword, testCode))
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
				t.Errorf("the next sign-in: %d %q", r.Code, r.Header().Get("Location"))
			}
		})
	}
}

// TestWindow_Closed: a window that closes between the steps sends the
// person back to the sign-in.
func TestWindow_Closed(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]string{"first-start": pathApp, "first-confirm": pathAppConfirm} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := directoryEnv(t, false, false)
			e.post(pathSignIn, codeForm(testUser, testPassword, ""))
			e.core.failWith(name, core.ErrSession)
			r := e.act(target, otpForm(testCode))
			if r.Code != http.StatusSeeOther || !strings.HasPrefix(r.Header().Get("Location"), pathSignIn) || e.core.called(name) != 1 {
				t.Errorf("%d %q", r.Code, r.Header().Get("Location"))
			}
		})
	}
}
