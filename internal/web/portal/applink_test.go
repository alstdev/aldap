package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// appLinkForms are the forms of the steps of a link for connecting 2FA.
func appLinkPasswordForm(link, password string) url.Values {
	f := linkForm(testUser, link)
	f.Set("password", password)
	return f
}

func appLinkCodeForm(link, code string) url.Values {
	f := linkForm(testUser, link)
	f.Set("otp", code)
	return f
}

func TestAppLink_Flow(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.lang = lang
			r := e.get(pathAppLink)
			e.has(r, "portal.app.title", "portal.link.lead", "portal.link.none")
			if r.Code != http.StatusOK || !strings.Contains(r.body, `data-link-code="c-got"`) {
				t.Fatalf("the first page: %d", r.Code)
			}
			r = e.post(pathAppLink, linkForm(testUser, testLink))
			e.has(r, "portal.applink.password.lead", "portal.applink.password.hint")
			if r.Code != http.StatusOK || !strings.Contains(r.body, `autocomplete="current-password"`) {
				t.Fatalf("the page of the password: %d", r.Code)
			}

			r = e.post(pathAppLinkPassword, appLinkPasswordForm(testLink, "Wrong-Password-000"))
			if r.Code != http.StatusUnauthorized || alert(r.body) == "" || strings.Contains(r.body, "Wrong-Password-000") {
				t.Fatalf("a wrong password: %d %q", r.Code, alert(r.body))
			}
			e.has(r, "portal.applink.password.failed", "portal.applink.password.lead")

			r = e.post(pathAppLinkPassword, appLinkPasswordForm(testLink, testPassword))
			e.has(r, "portal.app.step1", "portal.app.step2", "portal.applink.step3", "portal.app.once", "portal.app.write")
			if r.Code != http.StatusOK || !strings.Contains(r.body, `class="qr"`) || strings.Contains(r.body, testPassword) {
				t.Fatalf("the page of the key: %d", r.Code)
			}

			r = e.post(pathAppLinkConfirm, appLinkCodeForm(testLink, "654321"))
			e.has(r, "portal.app.failed.code", "portal.app.again")
			if r.Code != http.StatusUnauthorized || strings.Contains(r.body, `class="qr"`) || strings.Contains(r.body, "654321") {
				t.Fatalf("a wrong code: %d", r.Code)
			}
			r = e.post(pathAppLinkConfirm, appLinkCodeForm(testLink, testCode))
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=app-connected" {
				t.Fatalf("a right code: %d %q", r.Code, r.Header().Get("Location"))
			}
			e.has(e.get(pathSignIn+"?notice=app-connected"), "portal.applink.connected")

			// The second click on «Connect»: the link is used up, and the page
			// says what is true.
			r = e.post(pathAppLinkConfirm, appLinkCodeForm(testLink, testCode))
			e.has(r, "portal.applink.used")
			if r.Code != http.StatusUnauthorized {
				t.Errorf("a second click: %d", r.Code)
			}
		})
	}
}

// TestAppLink_Refusals: every refusal of a step has one text and leaves
// the person at the step to repeat.
func TestAppLink_Refusals(t *testing.T) {
	t.Parallel()
	wrongPair := coreError(http.StatusForbidden, "invalid_link")
	for _, c := range []struct {
		name, call, path string
		form             url.Values
		err              error
		status           int
		texts            []string
	}{
		{"a wrong pair", "", pathAppLink, linkForm(testUser, "0000-0000-0000"), nil, http.StatusUnauthorized, []string{"portal.link.invalid", "portal.link.lead"}},
		{"an empty code", "", pathAppLink, linkForm(testUser, ""), nil, http.StatusUnauthorized, []string{"portal.link.invalid"}},
		{"too many checks at once", "app-link-check", pathAppLink, linkForm(testUser, testLink), core.ErrBusy, http.StatusServiceUnavailable, []string{"signin.busy"}},
		{"the core is down", "app-link-check", pathAppLink, linkForm(testUser, testLink), core.ErrUnavailable, http.StatusServiceUnavailable, []string{"portal.down"}},
		{"an empty password", "", pathAppLinkPassword, appLinkPasswordForm(testLink, ""), nil, http.StatusUnauthorized, []string{"portal.applink.password.failed"}},
		{"the directory is down", "app-link-start", pathAppLinkPassword, appLinkPasswordForm(testLink, testPassword),
			coreError(http.StatusServiceUnavailable, "directory_unavailable"), http.StatusServiceUnavailable, []string{"portal.applink.password.down", "portal.applink.password.lead"}},
		{"the page is locked at the password", "app-link-start", pathAppLinkPassword, appLinkPasswordForm(testLink, testPassword), wrongPair, http.StatusUnauthorized, []string{"portal.applink.refused"}},
		{"an empty 2FA code", "", pathAppLinkConfirm, appLinkCodeForm(testLink, ""), nil, http.StatusUnauthorized, []string{"portal.app.failed.code"}},
		{"the secret waited too long", "", pathAppLinkConfirm, appLinkCodeForm(testLink, testCode), nil, http.StatusConflict, []string{"portal.app.failed.expired", "portal.applink.password.lead"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			if c.call != "" {
				e.core.failWith(c.call, c.err)
			}
			r := e.post(c.path, c.form)
			if r.Code != c.status || alert(r.body) == "" {
				t.Errorf("%d %q, want %d", r.Code, alert(r.body), c.status)
			}
			e.has(r, c.texts...)
			if strings.Contains(r.body, testPassword) {
				t.Error("the page repeats the password")
			}
		})
	}
}

// TestAppLink_Token: no step works without the token of the form, and the
// core is not asked.
func TestAppLink_Token(t *testing.T) {
	t.Parallel()
	for _, path := range []string{pathAppLink, pathAppLinkNotice, pathAppLinkPassword, pathAppLinkConfirm} {
		e := newEnv(t)
		f := appLinkPasswordForm(testLink, testPassword)
		f.Set("otp", testCode)
		f.Set("version", "1")
		f.Set("csrf", "wrong")
		if r := e.do(http.MethodPost, path, f); r.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, r.Code)
		}
		for _, call := range []string{"app-link-check", "app-link-notice", "app-link-start", "app-link-confirm"} {
			if n := e.core.called(call); n != 0 {
				t.Errorf("%s: %d calls of %s", path, n, call)
			}
		}
	}
}

// TestAppLink_Notice: the notice comes before the password, also when a
// version was published between the steps, and the link goes on after it.
func TestAppLink_Notice(t *testing.T) {
	t.Parallel()
	e := noticeEnv(t, "en")
	r := e.post(pathAppLink, linkForm(testUser, testLink))
	e.has(r, "portal.notice.lead.app", "portal.notice.next_app", "portal.notice.read")
	if !strings.Contains(r.body, `action="/connect-app/notice"`) || strings.Contains(r.body, `type="password"`) {
		t.Fatalf("the notice: %d\n%s", r.Code, r.body)
	}
	r = e.post(pathAppLinkPassword, appLinkPasswordForm(testLink, testPassword))
	e.has(r, "portal.notice.lead.app")

	ack := linkForm(testUser, testLink)
	ack.Set("version", "x")
	if r = e.post(pathAppLinkNotice, ack); r.Code != http.StatusBadRequest {
		t.Errorf("a version that is not a number: %d", r.Code)
	}
	ack.Set("version", "99")
	r = e.post(pathAppLinkNotice, ack)
	e.has(r, "portal.notice.lead.app") // another version is in force: read it
	ack.Set("version", "4")
	r = e.post(pathAppLinkNotice, ack)
	e.has(r, "portal.applink.password.lead")
	r = e.post(pathAppLinkPassword, appLinkPasswordForm(testLink, testPassword))
	e.has(r, "portal.applink.step3")
	if n := e.core.called("app-link-notice"); n != 2 {
		t.Errorf("%d acknowledgements, want 2", n)
	}
	if n := e.core.called("link-notice"); n != 0 {
		t.Errorf("the notice of a password link was asked for %d times", n)
	}
}

// TestAppLink_Script: the code after "#" fills the field and leaves the
// address, as on the page of a password link.
func TestAppLink_Script(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := e.run(webtest.ScriptCase{HTML: e.get(pathAppLink).body, URL: pathAppLink + "#" + testLink,
		Steps: []webtest.Step{{"get", "#c", "value"}, {"get", "#c-got", "shown"}, {"location"}}})
	same(t, got, []any{testLink, true, pathAppLink})
}

// TestAppLink_NoSecretsInLogs: failures of the core at every step log no
// password, code or secret (hard rule 2).
func TestAppLink_NoSecretsInLogs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.step = time.Minute
	for _, call := range []string{"app-link-check", "app-link-start", "app-link-confirm"} {
		e.core.failWith(call, coreError(http.StatusInternalServerError, "internal"))
		e.post(pathAppLink, linkForm(testUser, testLink))
		e.post(pathAppLinkPassword, appLinkPasswordForm(testLink, testPassword))
		e.post(pathAppLinkConfirm, appLinkCodeForm(testLink, testCode))
		e.core.failWith(call, nil)
	}
	logs := e.wholeLog()
	if !strings.Contains(logs, "link not checked") || !strings.Contains(logs, "work password not checked") {
		t.Fatalf("the failures were not logged:\n%s", logs)
	}
	for _, secret := range []string{testPassword, testLink, testCode, testKey} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}
