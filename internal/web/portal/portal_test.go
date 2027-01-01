package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// everyAnswer walks through the pages and the forms of the user page,
// refusals included.
func everyAnswer(e *env) []resp {
	e.t.Helper()
	out := append(make([]resp, 0, 20),
		e.get(pathSignIn), e.get(pathLink), e.get("/nothing"), e.get(pathHome), e.get(pathNew),
		e.post(pathSignIn, signInForm(testUser, "Wrong-Password-000")),
		e.post(pathLink, linkForm(testUser, "0000-0000-0000")),
		e.post(pathLink, linkForm(testUser, testLink)),
		e.post(pathLinkNew, linkPasswordForm(testUser, testLink, "short")),
		e.post(ui.PrefsPath, url.Values{"lang": {"uk"}, "theme": {"dark"}}),
		e.post(pathSignIn, signInForm(testUser, testPassword)),
		e.get(pathHome), e.get(pathSignIn),
		e.act(pathSignOut, url.Values{"csrf": {"wrong"}}),
		e.act(pathSignOut, nil),
		e.do(http.MethodDelete, pathHome, nil),
		e.do(http.MethodPost, pathSignIn, url.Values{"csrf": {"wrong"}}),
	)
	e.core.set(func(f *fakeCore) { f.step = core.StepSetPassword })
	out = append(out, e.post(pathSignIn, signInForm(testUser, testPassword)), e.get(pathNew),
		e.act(pathNew, firstForm("short", "other")), e.act(pathNew, firstForm(newPassword, newPassword)))
	// The pages of a signed-in person: an authenticator app, the code of
	// the next sign-in and a change of the password.
	out = append(out, e.post(pathSignIn, signInForm(testUser, newPassword)), e.get(pathApp), e.act(pathApp, nil),
		e.act(pathAppConfirm, confirmForm(newPassword, "654321")), e.act(pathAppConfirm, confirmForm(newPassword, testCode)),
		e.get(pathHome+"?notice=connected"), e.act(pathSignOut, url.Values{"then": {"sign-in"}}),
		e.post(pathSignIn, signInForm(testUser, newPassword)), e.get(pathCode), e.act(pathCode, otpForm("654321")),
		e.act(pathCode, otpForm(testCode)), e.get(pathChange),
		e.act(pathChange, changeForm(newPassword, "654321", testPassword)),
		e.act(pathChange, changeForm(newPassword, testCode, testPassword)))
	return out
}

func TestEveryAnswer_HeadersAndCookies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	answers := everyAnswer(e)
	if len(answers) != 35 {
		t.Fatalf("%d answers", len(answers))
	}
	for i, r := range answers {
		h := r.Header()
		for name, want := range map[string]string{
			"Strict-Transport-Security":  "max-age=31536000; includeSubDomains",
			"Content-Security-Policy":    web.ContentSecurityPolicy,
			"Referrer-Policy":            "same-origin",
			"X-Content-Type-Options":     "nosniff",
			"Cross-Origin-Opener-Policy": "same-origin",
			"Cache-Control":              "no-store",
		} {
			if h.Get(name) != want {
				t.Errorf("answer %d (%d): %s = %q", i, r.Code, name, h.Get(name))
			}
		}
		for _, ck := range r.Result().Cookies() {
			if !strings.HasPrefix(ck.Name, "__Host-") || !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" || ck.SameSite == http.SameSiteNoneMode || ck.SameSite == http.SameSiteDefaultMode {
				t.Errorf("answer %d: cookie %+v", i, ck)
			}
			if strings.Contains(ck.Name, "admin") {
				t.Errorf("answer %d: cookie of the admin panel %s", i, ck.Name)
			}
		}
		if r.body != "" {
			if ct := h.Get("Content-Type"); ct != "text/html; charset=utf-8" {
				t.Errorf("answer %d: Content-Type %q", i, ct)
			}
			webtest.CheckNoInline(t, "answer", r.body)
			// The user page names no product (SPEC §20.4).
			if strings.Contains(r.body, "ALDAP") {
				t.Errorf("answer %d names the product", i)
			}
		}
	}
}

func TestUnknownAddresses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, target := range []string{"/nothing", "/sign-in/", "/sign-in/code/", "/password/", "/app/start", "/users", "//sign-in", "/set-password/new", "/sign-out"} {
		r := e.get(target)
		if r.Code != http.StatusNotFound {
			t.Errorf("%s: status %d", target, r.Code)
			continue
		}
		e.has(r, "error.notfound.title", "error.notfound.text", "error.signin")
		if !strings.Contains(r.body, `href="/sign-in"`) {
			t.Errorf("%s: no way to the sign-in page", target)
		}
	}
	if r := e.post("/nothing", nil); r.Code != http.StatusNotFound {
		t.Errorf("form to an unknown address: %d", r.Code)
	}
	if n := len(e.core.calls) - e.core.called("info"); n != 0 {
		t.Errorf("unknown addresses asked the core %d times", n)
	}
	// A signed-in person is led to the account page.
	e.signIn()
	if r := e.get("/nothing"); !strings.Contains(r.body, `href="/"`) {
		t.Error("no way to the account page")
	}
}

func TestPrefs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathLink)
	r := e.post(ui.PrefsPath, url.Values{"lang": {"uk"}, "theme": {"dark"}, "back": {pathLink}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathLink {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(pathLink)
	if !strings.Contains(r.body, `<html lang="uk" data-theme="dark">`) || !strings.Contains(r.body, "Встановлення пароля") {
		t.Errorf("the page did not change:\n%s", r.body)
	}
	if r := e.post(ui.PrefsPath, url.Values{"lang": {"en"}, "back": {"https://evil.example.org/"}}); r.Header().Get("Location") != "/" {
		t.Errorf("back to another site: %q", r.Header().Get("Location"))
	}
	if r := e.do(http.MethodPost, ui.PrefsPath, url.Values{"lang": {"uk"}, "csrf": {"wrong"}}); r.Code != http.StatusForbidden {
		t.Errorf("without the token: %d", r.Code)
	}
}

func TestAssets_Served(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.get(pathSignIn).body
	for _, name := range []string{"aldap.css", "aldap.js"} {
		j := strings.Index(page, name)
		if j < 0 {
			t.Fatalf("%s is not linked", name)
		}
		target := page[strings.LastIndex(page[:j], ui.AssetsPrefix) : j+len(name)]
		r := e.get(target)
		if r.Code != http.StatusOK || r.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || len(r.body) < 200 {
			t.Errorf("%s: %d %q", target, r.Code, r.Header().Get("Cache-Control"))
		}
	}
	if n := e.core.called("session"); n != 0 {
		t.Errorf("a static file asked the core %d times", n)
	}
}

// TestCoreInfo_Cached: the texts and the rules of the core are asked for
// once in a while, not on every page, and a change of the settings shows
// after that while.
func TestCoreInfo_Cached(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := 0; i < 5; i++ {
		e.get(pathSignIn)
	}
	if n := e.core.called("info"); n != 1 {
		t.Fatalf("%d calls", n)
	}
	e.core.set(func(f *fakeCore) { f.info.OrgName = "Other Org" })
	if r := e.get(pathSignIn); strings.Contains(r.body, "Other Org") {
		t.Error("the answer was not kept")
	}
	e.set(func() { e.now = e.now.Add(infoTTL + 1) })
	if r := e.get(pathSignIn); !strings.Contains(r.body, "Other Org") || e.core.called("info") != 2 {
		t.Errorf("the answer was not renewed: %d calls", e.core.called("info"))
	}
	// A name with markup is shown as text.
	e.core.set(func(f *fakeCore) { f.info.OrgName = `<b>"Org"</b>`; f.info.SupportContacts = "<a href=x>help</a>" })
	e.set(func() { e.now = e.now.Add(infoTTL + 1) })
	r := e.get(pathLink)
	if strings.Contains(r.body, "<b>") || strings.Contains(r.body, "<a href=x>") || !strings.Contains(r.body, "&lt;b&gt;") {
		t.Errorf("markup of the settings reached the page:\n%s", r.body)
	}
}

// TestNoSecretsInOutput: the log of the user page holds no password, no
// code of a link, no session and no token (hard rule 2).
func TestNoSecretsInOutput(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.step = time.Minute
	e.get(pathSignIn)
	form := e.cookies[cookieForm]
	everyAnswer(e)
	for _, call := range []string{"login", "link-check", "link-password", "set-password", "account", "session", "logout", "info"} {
		for _, err := range []error{core.ErrUnavailable, coreError(http.StatusInternalServerError, "internal")} {
			e.core.failWith(call, err)
			e.set(func() { e.now = e.now.Add(2 * infoTTL) })
			var current string
			e.core.set(func(f *fakeCore) { current, f.step, f.linkUsed = f.password, "", false })
			e.post(pathSignIn, signInForm(testUser, current))
			e.get(pathHome)
			e.core.set(func(f *fakeCore) { f.step = core.StepSetPassword })
			e.act(pathNew, firstForm(newPassword, newPassword))
			e.act(pathSignOut, nil)
			e.post(pathLink, linkForm(testUser, testLink))
			e.post(pathLinkNew, linkPasswordForm(testUser, testLink, testPassword))
			e.core.failWith(call, nil)
		}
	}
	logs := e.wholeLog()
	for _, want := range []string{"sign-in not checked", "link not checked", "the core did not describe the user page", "the core did not serve a call"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("the flows were not logged (%q):\n%s", want, logs)
		}
	}
	for name, secret := range map[string]string{
		"password": testPassword, "new password": newPassword, "wrong password": "Wrong-Password-000", "link": testLink,
		"wrong link": "0000-0000-0000", "session": testSession, "session token": testCSRF, "form token": form,
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds the %s", name)
		}
	}
}
